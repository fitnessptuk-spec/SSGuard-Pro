"""Context for a socket: who is on the other end and which program is talking.

Everything here stays on this machine:
  * peer      – address scope (Internet / LAN / …), service name of the port,
                reverse DNS, country / city and network owner (ASN) from the
                local DB-IP Lite databases (see geoupdate.py), first seen;
  * process   – executable, user, parent chain, start time, systemd unit,
                the package that owns the binary and, for warnings and
                alerts only, the command line with secrets masked.

Slow lookups (reverse DNS, package owner) run in a small thread pool and are
cached, so the monitoring loop never waits for them: the answer shows up on
a later refresh.

The state file is readable by every local user, so the command line – which
can carry passwords and tokens – is only included for rows at WARN or above,
and even then secret-looking values are replaced with "•••".
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .mmdb import MmdbError, Reader

MASK = "•••"
CITY_DB = "dbip-city-lite.mmdb"
ASN_DB = "dbip-asn-lite.mmdb"

_HOST_RE = re.compile(r"^[A-Za-z0-9_.-]{1,253}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _clean(text, limit: int) -> str:
    return _CTRL_RE.sub("", str(text or ""))[:limit]


class _Lru(OrderedDict):
    def __init__(self, size: int):
        super().__init__()
        self.size = size

    def put(self, key, value):
        self[key] = value
        self.move_to_end(key)
        while len(self) > self.size:
            self.popitem(last=False)


# ───────────────────────── addresses ─────────────────────────

def scope(addr: str) -> str:
    """internet | lan | loopback | link-local | multicast | any | other."""
    if addr in ("", "*", "0.0.0.0", "::"):
        return "any"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "other"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    if ip.is_unspecified:
        return "any"
    if ip.is_global:
        return "internet"
    if ip.is_private:
        return "lan"
    return "other"


_SERVICES: dict = {}


def service_name(port: int, proto: str) -> str:
    """'https' for 443/tcp – from /etc/services."""
    if not port:
        return ""
    key = (port, proto)
    if key not in _SERVICES:
        try:
            _SERVICES[key] = socket.getservbyport(port, proto)
        except (OSError, OverflowError):
            _SERVICES[key] = ""
    return _SERVICES[key]


def _name(obj) -> str:
    names = obj.get("names") if isinstance(obj, dict) else None
    if isinstance(names, dict):
        return _clean(names.get("en", ""), 80)
    return ""


def geo_fields(city_rec, asn_rec) -> dict:
    """The few fields SSGuard Pro shows, from DB-IP city / ASN records."""
    out = {}
    if isinstance(city_rec, dict):
        country = city_rec.get("country") or {}
        cc = _clean(country.get("iso_code", ""), 2).upper() if isinstance(country, dict) else ""
        if re.fullmatch(r"[A-Z]{2}", cc):
            out["cc"] = cc
        if _name(country):
            out["country"] = _name(country)
        if _name(city_rec.get("city")):
            out["city"] = _name(city_rec.get("city"))
        subs = city_rec.get("subdivisions")
        if isinstance(subs, list) and subs and _name(subs[0]):
            out["region"] = _name(subs[0])
    if isinstance(asn_rec, dict):
        num = asn_rec.get("autonomous_system_number")
        if isinstance(num, int) and 0 < num < 2 ** 32:
            out["asn"] = num
        org = _clean(asn_rec.get("autonomous_system_organization", ""), 100)
        if org:
            out["org"] = org
    return out


# ───────────────────────── command lines ─────────────────────────

_SECRET_WORD = (r"pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|apikey|auth(?:orization)?"
                r"|bearer|cookie|session|credential|private[-_]?key|access[-_]?key|sig(?:nature)?")
_SECRET_KEY_RE = re.compile(rf"(?i)({_SECRET_WORD})")
_KV_RE = re.compile(r"^(-{0,2}[A-Za-z0-9_.-]*?)([=:])(.+)$", re.S)
_URL_CRED_RE = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*):[^/\s@]+@")
_URL_PARAM_RE = re.compile(rf"(?i)([?&;](?:[^=&\s]*(?:{_SECRET_WORD})[^=&\s]*)=)[^&\s#]+")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9+/_=.-]{32,}$")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def _opaque(arg: str) -> bool:
    """A long random-looking string (a key or token), not a path or a word."""
    if "/" in arg[:1] or not _OPAQUE_RE.match(arg):
        return False
    return bool(re.search(r"[A-Za-z]", arg) and re.search(r"[0-9]", arg))


def redact_args(args) -> list:
    """Mask values that look like secrets – best effort, never complete."""
    out = []
    mask_next = False
    for raw in args:
        arg = str(raw)
        if mask_next:
            out.append(MASK)
            mask_next = False
            continue
        arg = _URL_CRED_RE.sub(lambda m: m.group(1) + ":" + MASK + "@", arg)
        arg = _URL_PARAM_RE.sub(lambda m: m.group(1) + MASK, arg)
        arg = _JWT_RE.sub(MASK, arg)
        kv = _KV_RE.match(arg)
        if kv and _SECRET_KEY_RE.search(kv.group(1)) and "://" not in arg:
            sep_value = kv.group(3)
            # "Authorization: Bearer xyz" → keep the scheme word, mask the rest
            arg = kv.group(1) + kv.group(2) + (" " if sep_value.startswith(" ") else "") + MASK
        elif arg.startswith("-") and _SECRET_KEY_RE.search(arg):
            mask_next = True
        elif _opaque(arg):
            arg = MASK
        out.append(arg)
    return out


def read_cmdline(pid: int, limit: int = 600) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()[:16384]
    except OSError:
        return ""
    args = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
    text = " ".join(redact_args(args))
    text = _CTRL_RE.sub(" ", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ───────────────────────── processes ─────────────────────────

def _stat(pid: int):
    """(comm, ppid, starttime ticks) from /proc/<pid>/stat."""
    try:
        data = Path(f"/proc/{pid}/stat").read_text(errors="replace")
    except OSError:
        return None
    head, _, tail = data.rpartition(")")
    comm = head.partition("(")[2]
    fields = tail.split()
    try:
        return comm, int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None


_BOOT = None


def _boot_time() -> float:
    global _BOOT
    if _BOOT is None:
        _BOOT = 0.0
        try:
            for line in Path("/proc/stat").read_text().splitlines():
                if line.startswith("btime "):
                    _BOOT = float(line.split()[1])
                    break
        except (OSError, ValueError):
            pass
    return _BOOT


def _unit(pid: int) -> str:
    """The systemd unit (or scope) the process runs in."""
    try:
        text = Path(f"/proc/{pid}/cgroup").read_text(errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        path = line.rpartition(":")[2]
        for part in reversed(path.split("/")):
            if part.endswith((".service", ".scope")):
                return _clean(part, 120)
    return ""


def _package_owner(exe: str) -> str:
    """The package that installed exe: '' = none (or no package manager)."""
    if not exe or not exe.startswith("/"):
        return ""
    for tool, args in (("pacman", ["-Qqo"]), ("dpkg-query", ["-S"]), ("rpm", ["-qf", "--qf", "%{NAME}"])):
        path = shutil.which(tool)
        if not path:
            continue
        try:
            res = subprocess.run([path, *args, exe], capture_output=True, text=True, timeout=8,
                                 env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        except (OSError, subprocess.TimeoutExpired):
            return ""
        if res.returncode != 0:
            return ""
        out = res.stdout.strip().splitlines()
        name = out[0] if out else ""
        if tool == "dpkg-query":
            name = name.partition(":")[0]
        return _clean(name, 80)
    return ""


# ───────────────────────── the collector ─────────────────────────

class Intel:
    """Caches and background lookups shared by all rows and events."""

    GEO_CHECK_EVERY = 300          # s – pick up a freshly downloaded database
    GEO_WAIT_EVERY = 30            # s – while no database is loaded yet
    RDNS_TTL = 3600

    def __init__(self, cfg, background: bool = True):
        self.cfg = cfg
        self.geo_dir = Path(os.path.expanduser(getattr(cfg, "geo_dir", "") or "")) if getattr(cfg, "geo", True) else None
        self.rdns_on = bool(getattr(cfg, "reverse_dns", True))
        self.pkg_on = bool(getattr(cfg, "packages", True))
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="ssguard-pro-intel") if background else None
        self._pending: set = set()
        self._hosts = _Lru(4096)          # ip -> (host, ts)
        self._geo = _Lru(4096)            # ip -> dict
        self._pkgs: dict = {}             # exe -> package ('' = none)
        self._procs = _Lru(2048)          # (pid, start) -> dict
        self.first_seen = _Lru(8192)      # ip -> [ts, new connections]
        self._readers = {}                # name -> (Reader, mtime)
        self._geo_checked = 0.0
        self.geo_info = {}

    def close(self) -> None:
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)
        for reader, _ in self._readers.values():
            reader.close()
        self._readers.clear()

    # ---- background jobs ----
    def _submit(self, key, fn, *args) -> None:
        if not self._pool:
            return
        with self._lock:
            if key in self._pending or len(self._pending) > 256:
                return
            self._pending.add(key)

        def job():
            try:
                fn(*args)
            finally:
                with self._lock:
                    self._pending.discard(key)
        try:
            self._pool.submit(job)
        except RuntimeError:          # pool shut down
            with self._lock:
                self._pending.discard(key)

    def _resolve(self, ip: str) -> None:
        host = ""
        try:
            name = socket.gethostbyaddr(ip)[0].rstrip(".")
            if _HOST_RE.match(name) and name != ip:
                host = name.lower()
        except (OSError, UnicodeError):
            pass
        with self._lock:
            self._hosts.put(ip, (host, time.time()))

    def _lookup_pkg(self, exe: str) -> None:
        pkg = _package_owner(exe)
        with self._lock:
            self._pkgs[exe] = pkg

    # ---- geolocation databases ----
    def _refresh_geo(self) -> None:
        now = time.time()
        # until a database is there (e.g. the first download is still running)
        # look for it often; after that, a monthly refresh needs no hurry
        every = self.GEO_CHECK_EVERY if self._readers else self.GEO_WAIT_EVERY
        if self.geo_dir is None or now - self._geo_checked < every:
            return
        self._geo_checked = now
        changed = False
        for name in (CITY_DB, ASN_DB):
            path = self.geo_dir / name
            try:
                mtime = path.stat().st_mtime
            except OSError:
                mtime = None
            old = self._readers.get(name)
            if old and old[1] == mtime:
                continue
            if old:
                old[0].close()
                del self._readers[name]
                changed = True
            if mtime is None:
                continue
            try:
                self._readers[name] = (Reader(path), mtime)
                changed = True
            except (OSError, MmdbError):
                pass
        if changed:
            self._geo.clear()
        self.geo_info = {
            "city": CITY_DB in self._readers,
            "asn": ASN_DB in self._readers,
            "built": max((r.build_epoch for r, _ in self._readers.values()), default=0),
            "source": "DB-IP Lite (CC BY 4.0)" if self._readers else "",
        }

    def _geo_for(self, ip: str) -> dict:
        if ip in self._geo:
            return self._geo[ip]
        recs = {}
        for name in (CITY_DB, ASN_DB):
            entry = self._readers.get(name)
            if not entry:
                continue
            try:
                recs[name] = entry[0].get(ip)
            except (MmdbError, ValueError, IndexError, UnicodeError):
                recs[name] = None
        info = geo_fields(recs.get(CITY_DB), recs.get(ASN_DB))
        self._geo.put(ip, info)
        return info

    # ---- public API ----
    def note_new_connection(self, addr: str) -> None:
        if not addr or addr == "*":
            return
        entry = self.first_seen.get(addr)
        if entry is None:
            self.first_seen.put(addr, [time.time(), 1])
        else:
            entry[1] += 1

    def peer(self, addr: str, port: int, proto: str) -> dict:
        """What we know about a remote endpoint."""
        self._refresh_geo()
        sc = scope(addr)
        info = {"scope": sc}
        svc = service_name(port, proto)
        if svc:
            info["service"] = _clean(svc, 32)
        if sc in ("internet", "lan", "other"):
            if self.rdns_on:
                with self._lock:
                    hit = self._hosts.get(addr)
                if hit and time.time() - hit[1] < self.RDNS_TTL:
                    if hit[0]:
                        info["host"] = hit[0]
                else:
                    self._submit(("dns", addr), self._resolve, addr)
            if sc == "internet":
                info.update(self._geo_for(addr))
        seen = self.first_seen.get(addr)
        if seen:
            info["first_seen"] = round(seen[0], 1)
            info["seen"] = seen[1]
        return info

    def process(self, p, detailed: bool) -> dict:
        """What we know about the process behind a socket."""
        st = _stat(p.pid)
        key = (p.pid, st[2] if st else 0)
        base = self._procs.get(key)
        if base is None:
            base = {"pid": p.pid, "name": _clean(p.name, 64)}
            if st:
                boot = _boot_time()
                if boot:
                    base["started"] = round(boot + st[2] / os.sysconf("SC_CLK_TCK"), 1)
                parents, ppid = [], st[1]
                for _ in range(4):
                    if ppid <= 1:
                        break
                    pst = _stat(ppid)
                    if not pst:
                        break
                    parents.append(f"{_clean(pst[0], 32)}({ppid})")
                    ppid = pst[1]
                base["parents"] = parents
            unit = _unit(p.pid)
            if unit:
                base["unit"] = unit
            self._procs.put(key, base)
        # the cached command line is only handed out for detailed (WARN+) rows
        info = {k: v for k, v in base.items() if k != "cmdline"}
        if p.exe:
            info["exe"] = _clean(p.exe, 300)
        if p.exe_deleted:
            info["deleted"] = True
        if p.user:
            info["user"] = _clean(p.user, 32)
        if self.pkg_on and p.exe and not p.exe_deleted:
            with self._lock:
                pkg = self._pkgs.get(p.exe)
            if pkg is None:
                self._submit(("pkg", p.exe), self._lookup_pkg, p.exe)
            else:
                info["package"] = pkg      # '' = not from any package
        if detailed:
            if "cmdline" not in base:
                base["cmdline"] = read_cmdline(p.pid)
            if base["cmdline"]:
                info["cmdline"] = base["cmdline"]
        return info

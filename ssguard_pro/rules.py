"""Firewall rules: load, check, match – and write (for `ssguard-pro rules`).

Rules live in JSON files in rules.d (as root: /etc/ssguard-pro/rules.d), read
in file-name order. A file holds {"rules": [ … ]}, a list, or a single rule:

    {"id": "ollama-registry", "action": "allow",
     "app":  {"exe": "/usr/bin/ollama"},
     "dest": {"cidr": "104.18.0.0/16", "port": 443, "proto": "tcp"},
     "until": "2027-01-31T00:00:00Z", "note": "model downloads"}

app  – one of exe (a path, * and ? allowed), unit (systemd unit), user (name or
       uid); left out or "any": every program
dest – cidr/ip (one or a list) or host (a name or a list: "registry.ollama.ai",
       "*.githubusercontent.com" for every name under it), port (443,
       "8000-8100" or a list), proto (tcp | udp); every part optional.
       A host matches when the DNS answers this machine received named it for
       the address (see dns.py); unseen answers (DNS over TLS/HTTPS) never match.
until – optional end (ISO 8601); without it the rule never expires

Precedence when several rules match: more conditions win; then exe over unit
over user; then the narrower network; on a full tie deny beats allow.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import pwd
import secrets
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ACTIONS = ("allow", "deny")
PROTOS = ("tcp", "udp")
LOCAL_FILE = "50-local.json"     # where `ssguard-pro rules add` writes
BACKUP_FILE = LOCAL_FILE + ".bak"  # what `rules reset` keeps for `rules restore` (not loaded: not *.json)


class RuleError(ValueError):
    pass


def default_rules_dir() -> str:
    if os.geteuid() == 0:
        return "/etc/ssguard-pro/rules.d"
    xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return f"{xdg}/ssguard-pro/rules.d"


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    exe: str | None = None
    unit: str | None = None
    uid: int | None = None
    nets: tuple = ()
    hosts: tuple = ()            # "name" or "*.suffix"
    ports: tuple = ()            # ((lo, hi), …)
    proto: str | None = None
    until: float | None = None
    note: str = ""
    source: str = ""
    raw: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def conditions(self) -> int:
        return sum(1 for c in ((self.exe or self.unit or self.uid is not None), self.nets or self.hosts,
                               self.ports, self.proto) if c)

    @property
    def app_rank(self) -> int:
        return 3 if self.exe else 2 if self.unit else 1 if self.uid is not None else 0

    def expired(self, now: float | None = None) -> bool:
        return self.until is not None and (now if now is not None else time.time()) >= self.until

    def match(self, flow, now: float | None = None):
        """None when the rule does not apply, else its precedence key."""
        if self.expired(now):
            return None
        if self.proto and flow.proto != self.proto:
            return None
        if self.ports and not any(lo <= flow.dport <= hi for lo, hi in self.ports):
            return None
        width = 0.0
        if self.nets:
            try:
                addr = ipaddress.ip_address(flow.daddr)
            except ValueError:
                return None
            hits = [n for n in self.nets if addr.version == n.version and addr in n]
            if not hits:
                return None
            width = max(n.prefixlen / n.max_prefixlen for n in hits)
        if self.hosts:
            names = getattr(flow, "names", ()) or ()
            if not any(host_matches(h, n) for h in self.hosts for n in names):
                return None
            width = 1.0                # a name is as narrow as an address
        if self.exe:
            exe = flow.exe or ""
            if not exe or not (exe == self.exe or fnmatch.fnmatchcase(exe, self.exe)):
                return None
        if self.unit and flow.unit != self.unit:
            return None
        if self.uid is not None and flow.uid != self.uid:
            return None
        return (self.conditions, self.app_rank, width, self.action == "deny")

    @property
    def broad(self) -> bool:
        """Every program of a user (or every program at all), to any destination."""
        return not self.exe and not self.unit and not self.nets and not self.hosts

    def describe(self) -> str:
        app = (f"exe {self.exe}" if self.exe else f"unit {self.unit}" if self.unit
               else f"user {_user(self.uid)}" if self.uid is not None else "any program")
        dest = ", ".join([str(n) for n in self.nets] + list(self.hosts)) or "anywhere"
        ports = ",".join(f"{lo}" if lo == hi else f"{lo}-{hi}" for lo, hi in self.ports)
        where = dest + (f" port {ports}" if ports else "") + (f" {self.proto}" if self.proto else "")
        return f"{self.action} {app} → {where}"


def _user(uid) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError):
        return str(uid)


def _uid(value) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    if isinstance(value, str) and value.strip():
        v = value.strip()
        if v.isdigit():
            return int(v)
        try:
            return pwd.getpwnam(v).pw_uid
        except KeyError:
            raise RuleError(f"unknown user '{v}'") from None
    raise RuleError("app.user must be a user name or uid")


def _ports(value) -> tuple:
    items = value if isinstance(value, list) else [value]
    out = []
    for it in items:
        if isinstance(it, bool):
            raise RuleError(f"bad port {it!r}")
        if isinstance(it, int):
            lo = hi = it
        elif isinstance(it, str) and it.strip():
            a, _, b = it.strip().partition("-")
            try:
                lo, hi = int(a), int(b or a)
            except ValueError:
                raise RuleError(f"bad port {it!r}") from None
        else:
            raise RuleError(f"bad port {it!r}")
        if not (0 < lo <= hi <= 65535):
            raise RuleError(f"port out of range: {it!r}")
        out.append((lo, hi))
    return tuple(out)


def _time(value) -> float:
    if not isinstance(value, str):
        raise RuleError("until must be an ISO 8601 time")
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise RuleError(f"bad time {value!r}") from None
    if dt.tzinfo is None:
        dt = dt.astimezone()          # local time
    return dt.timestamp()


def _host(value, rid: str) -> str:
    from .dns import clean_name
    if not isinstance(value, str):
        raise RuleError(f"{rid}: dest.host must be text")
    wild = value.strip().startswith("*.")
    name = clean_name(value.strip()[2:] if wild else value)
    if not name or (wild and "." not in name):
        raise RuleError(f"{rid}: {value!r} is not a host name (a name, or *.example.com)")
    return ("*." + name) if wild else name


def host_matches(pattern: str, name: str) -> bool:
    """registry.ollama.ai matches itself; *.example.com matches every name under example.com."""
    if pattern.startswith("*."):
        return name.endswith(pattern[1:])
    return name == pattern


def parse_rule(d, source: str = "") -> Rule:
    if not isinstance(d, dict):
        raise RuleError("a rule must be a JSON object")
    rid = d.get("id")
    if not isinstance(rid, str) or not rid.strip() or len(rid) > 80:
        raise RuleError("every rule needs an id (text, at most 80 characters)")
    action = d.get("action")
    if action not in ACTIONS:
        raise RuleError(f"{rid}: action must be allow or deny")
    unknown = set(d) - {"id", "action", "app", "dest", "until", "note", "created", "by"}
    if unknown:
        raise RuleError(f"{rid}: unknown field(s) {', '.join(sorted(unknown))}")

    exe = unit = uid = None
    app = d.get("app", "any")
    if app != "any":
        if not isinstance(app, dict) or len(app) != 1 or next(iter(app)) not in ("exe", "unit", "user"):
            raise RuleError(f'{rid}: app must be "any" or one of {{"exe"}}, {{"unit"}}, {{"user"}}')
        (k, v), = app.items()
        if k == "user":
            uid = _uid(v)
        elif not isinstance(v, str) or not v.strip():
            raise RuleError(f"{rid}: app.{k} must be text")
        elif k == "exe":
            if not v.startswith("/"):
                raise RuleError(f"{rid}: app.exe must be an absolute path")
            exe = v
        else:
            unit = v.strip()

    nets, ports, proto = (), (), None
    dest = d.get("dest", {})
    if not isinstance(dest, dict):
        raise RuleError(f"{rid}: dest must be an object")
    extra = set(dest) - {"cidr", "ip", "host", "port", "proto"}
    if extra:
        raise RuleError(f"{rid}: unknown dest field(s) {', '.join(sorted(extra))}")
    addrs = []
    for key in ("cidr", "ip"):
        if key in dest:
            val = dest[key]
            addrs += val if isinstance(val, list) else [val]
    try:
        nets = tuple(ipaddress.ip_network(a, strict=False) for a in addrs)
    except (TypeError, ValueError) as e:
        raise RuleError(f"{rid}: bad address: {e}") from None
    hosts = ()
    if "host" in dest:
        if addrs:
            raise RuleError(f"{rid}: dest takes host or cidr/ip, not both")
        val = dest["host"]
        hosts = tuple(_host(h, rid) for h in (val if isinstance(val, list) else [val]))
        if not hosts or len(hosts) > 64:
            raise RuleError(f"{rid}: dest.host needs 1 to 64 names")
    if "port" in dest:
        try:
            ports = _ports(dest["port"])
        except RuleError as e:
            raise RuleError(f"{rid}: {e}") from None
    if "proto" in dest:
        proto = dest["proto"]
        if proto not in PROTOS:
            raise RuleError(f"{rid}: proto must be tcp or udp")

    until = None
    if d.get("until") is not None:
        try:
            until = _time(d["until"])
        except RuleError as e:
            raise RuleError(f"{rid}: {e}") from None
    note = d.get("note", "")
    return Rule(id=rid.strip(), action=action, exe=exe, unit=unit, uid=uid, nets=nets, hosts=hosts, ports=ports,
                proto=proto, until=until, note=note if isinstance(note, str) else "",
                source=source, raw=d)


def _items(doc):
    if isinstance(doc, dict) and "rules" in doc:
        doc = doc["rules"]
    if isinstance(doc, dict):
        return [doc]
    if isinstance(doc, list):
        return doc
    raise RuleError('expected {"rules": [...]}, a list, or one rule')


def load_rules(directory: str, root_only: bool | None = None):
    """(rules, errors). Bad files and rules are skipped and reported, never fatal.

    As root, a file (and every directory above it) must be owned by root and not
    writable by others – the same rule as for the config file.
    """
    from .config import unsafe_for_root
    if root_only is None:
        root_only = os.geteuid() == 0
    rules, errors, ids = [], [], set()
    d = Path(directory).expanduser()
    try:
        files = sorted(p for p in d.iterdir() if p.suffix == ".json" and p.is_file())
    except FileNotFoundError:
        return [], []
    except OSError as e:
        return [], [f"{d}: {e}"]
    for f in files:
        if root_only:
            why = unsafe_for_root(f)
            if why:
                errors.append(f"{f.name}: ignored – {why}")
                continue
        try:
            items = _items(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError, RuleError) as e:
            errors.append(f"{f.name}: {e}")
            continue
        for item in items:
            try:
                r = parse_rule(item, f.name)
            except RuleError as e:
                errors.append(f"{f.name}: {e}")
                continue
            if r.id in ids:
                errors.append(f"{f.name}: duplicate id {r.id} – skipped")
                continue
            ids.add(r.id)
            rules.append(r)
    return rules, errors


def dir_signature(directory: str):
    """Changes whenever a rules file is added, removed or rewritten."""
    d = Path(directory).expanduser()
    try:
        return tuple(sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size)
                            for p in d.iterdir() if p.suffix == ".json"))
    except OSError:
        return None


@dataclass
class Decision:
    action: str               # allow | deny | ask (no rule, default_action = ask)
    rule: Rule | None = None  # the rule that decided, if any
    how: str = ""             # "" (rule or default) | user | timeout | no-client
    scope: str = ""           # for how == user: once | session | forever

    @property
    def source(self) -> str:
        if self.how:
            return self.how if self.rule is None or self.how != "user" else f"user:{self.rule.id}"
        return self.rule.id if self.rule else "default"


def decide(rules, flow, default_action: str = "allow", now: float | None = None) -> Decision:
    now = time.time() if now is None else now
    best, best_key = None, None
    for r in rules:
        key = r.match(flow, now)
        if key is not None and (best_key is None or key > best_key):
            best, best_key = r, key
    if best is None:
        return Decision(default_action)
    return Decision(best.action, best)


# ───────────────────────── writing (CLI) ─────────────────────────

def new_id() -> str:
    return f"r-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def _read_doc(path: Path) -> list:
    try:
        return list(_items(json.loads(path.read_text(encoding="utf-8"))))
    except FileNotFoundError:
        return []


def _write_doc(path: Path, items: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    data = json.dumps({"rules": items}, indent=2, ensure_ascii=False) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fd, 0o644)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def add_rule(directory: str, rule: dict) -> Rule:
    """Check a rule and append it to 50-local.json (written atomically)."""
    path = Path(directory).expanduser() / LOCAL_FILE
    items = _read_doc(path)
    existing, _ = load_rules(directory, root_only=False)
    parsed = parse_rule(rule, LOCAL_FILE)
    if any(r.id == parsed.id for r in existing):
        raise RuleError(f"a rule with id {parsed.id} already exists")
    items.append(rule)
    _write_doc(path, items)
    return parsed


def _same_target(a: dict, b: dict) -> bool:
    """Do two raw rules cover the same program and destination (whatever their action)?"""
    norm = lambda v: json.dumps(v, sort_keys=True)
    return norm(a.get("app", "any")) == norm(b.get("app", "any")) and \
        norm(a.get("dest", {})) == norm(b.get("dest", {}))


def replace_rule(directory: str, rule: dict):
    """Set the decision for a program → destination: drop the local rules for exactly the
    same program and destination (an allow next to a deny of equal weight would lose
    to the deny), then add this one. Returns (the parsed rule, how many were dropped)."""
    path = Path(directory).expanduser() / LOCAL_FILE
    parsed = parse_rule(rule, LOCAL_FILE)
    items = _read_doc(path)
    keep = [it for it in items if not (isinstance(it, dict) and _same_target(it, rule))]
    existing, _ = load_rules(directory, root_only=False)
    dropped = {it.get("id") for it in items if it not in keep}
    if any(r.id == parsed.id and r.id not in dropped for r in existing):
        raise RuleError(f"a rule with id {parsed.id} already exists")
    _write_doc(path, keep + [rule])
    return parsed, len(items) - len(keep)


def update_rule(directory: str, rule_id: str, action: str | None = None, note: str | None = None) -> Rule:
    """Change a rule of 50-local.json in place: its action and/or note."""
    path = Path(directory).expanduser() / LOCAL_FILE
    items = _read_doc(path)
    for i, it in enumerate(items):
        if isinstance(it, dict) and it.get("id") == rule_id:
            new = dict(it)
            if action is not None:
                new["action"] = action
            if note is not None:
                if note:
                    new["note"] = note
                else:
                    new.pop("note", None)
            parsed = parse_rule(new, LOCAL_FILE)
            items[i] = new
            _write_doc(path, items)
            return parsed
    raise RuleError(f"no rule with id {rule_id} in {LOCAL_FILE}")


def reset_local(directory: str) -> int:
    """Empty 50-local.json, keeping its rules in 50-local.json.bak; returns how many.
    The system files (00-system.json and any other) are left alone."""
    d = Path(directory).expanduser()
    items = _read_doc(d / LOCAL_FILE)
    if not items:
        return 0
    _write_doc(d / BACKUP_FILE, items)          # the copy first: a failure loses nothing
    _write_doc(d / LOCAL_FILE, [])
    return len(items)


def has_backup(directory: str) -> bool:
    return bool(directory) and (Path(directory).expanduser() / BACKUP_FILE).is_file()


def restore_local(directory: str) -> int:
    """Bring back what reset_local kept. Rules added since stay; one for the same program
    and destination is replaced by the restored one. Returns how many came back."""
    d = Path(directory).expanduser()
    if not (d / BACKUP_FILE).is_file():
        raise RuleError("nothing to restore (no 50-local.json.bak)")
    saved = _read_doc(d / BACKUP_FILE)
    for it in saved:
        parse_rule(it, BACKUP_FILE)             # a damaged copy is refused, not half-loaded
    ids = {it.get("id") for it in saved}
    kept = [it for it in _read_doc(d / LOCAL_FILE)
            if isinstance(it, dict) and it.get("id") not in ids
            and not any(_same_target(it, s) for s in saved)]
    _write_doc(d / LOCAL_FILE, saved + kept)
    (d / BACKUP_FILE).unlink()
    return len(saved)


def delete_rule(directory: str, rule_id: str, only: str | None = None) -> str:
    """Remove a rule by id from whichever file holds it (or only from file `only`);
    returns the file name."""
    d = Path(directory).expanduser()
    for f in sorted(d.glob("*.json")):
        if only is not None and f.name != only:
            continue
        try:
            items = _read_doc(f)
        except (OSError, ValueError, RuleError):
            continue
        keep = [it for it in items if not (isinstance(it, dict) and it.get("id") == rule_id)]
        if len(keep) != len(items):
            _write_doc(f, keep)
            return f.name
    raise RuleError(f"no rule with id {rule_id}")


def warn(errors) -> None:
    for e in errors:
        print(f"[!] SSGuard Pro rules: {e}", file=sys.stderr)

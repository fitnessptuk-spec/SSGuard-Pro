"""Fetching and parsing a socket snapshot from `ss -tunap`.

The parser works on the plain-text output of `ss`, so it supports every
iproute2 version (many builds lack the --json option).
"""
from __future__ import annotations

import os
import pwd
import re
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache

# users:(("name",pid=123,fd=4)) – several processes separated by commas
_PROC_RE = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=\d+')


class SsError(RuntimeError):
    """Failed to run `ss` or parse its output."""


@dataclass
class Process:
    pid: int
    name: str = ""
    exe: str = ""
    exe_deleted: bool = False
    cwd: str = ""
    uid: int | None = None
    user: str = ""


@dataclass
class Socket:
    proto: str          # "tcp" | "udp"
    state: str          # ESTAB / LISTEN / UNCONN / ...
    laddr: str
    lport: int
    raddr: str
    rport: int
    inode: str = ""
    processes: list = field(default_factory=list)

    @property
    def key(self):
        """Connection identity (key used to diff snapshots)."""
        return (self.proto, self.laddr, self.lport, self.raddr, self.rport)

    @property
    def is_listener(self) -> bool:
        """Listening/bound: TCP LISTEN and UDP UNCONN (peer without a port)."""
        return self.rport == 0 or self.state in ("LISTEN", "UNCONN")


def _parse_endpoint(tok: str):
    """'192.168.1.20:22' / '[fe80::1%wlan0]:546' / '*:*' -> (addr, port)."""
    tok = tok.strip()
    if tok.startswith("["):
        addr, _, rest = tok[1:].partition("]")
        port_s = rest.lstrip(":")
        addr = addr.split("%", 1)[0]
    else:
        addr, _, port_s = tok.rpartition(":")
        addr = addr.split("%", 1)[0]
    if port_s in ("", "*"):
        return (addr or "*", 0)
    try:
        port = int(port_s)
    except ValueError:
        port = 0
    return (addr or "*", port)


def _extract_processes(rest: str):
    """Extract ('name', pid) pairs from the Process column of ss output."""
    found = []
    seen = set()
    for m in _PROC_RE.finditer(rest or ""):
        name, pid = m.group(1), int(m.group(2))
        if pid in seen:
            continue
        seen.add(pid)
        found.append((pid, name))
    return found


def enrich_process(pid: int, name: str) -> Process:
    """Fill in process details from /proc (exe, cwd, uid) – without root only for your own processes."""
    p = Process(pid=pid, name=name)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if exe.endswith(" (deleted)"):
            p.exe_deleted = True
            exe = exe[: -len(" (deleted)")]
        p.exe = exe
    except OSError:
        pass
    try:
        p.cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        pass
    try:
        p.uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        pass
    if p.uid is not None:
        p.user = _user_name(p.uid)
    return p


@lru_cache(maxsize=256)
def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def parse_ss_output(text: str, enrich: bool = True) -> list:
    """Parse `ss -Htunap` output into a list of Socket objects."""
    sockets = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        netid, state, _rq, _sq, local_tok, peer_tok = parts[:6]
        rest = parts[6] if len(parts) > 6 else ""

        # older ss versions may not print the State column for udp
        if state.isdigit():
            state, local_tok, peer_tok = "UNKNOWN", peer_tok, parts[6] if len(parts) > 6 else "*:*"
            rest = ""
            if len(parts) < 6:
                continue

        proto = netid.rstrip("6").lower()   # tcp6/tcp -> tcp, udp6/udp -> udp
        if proto not in ("tcp", "udp"):
            continue

        laddr, lport = _parse_endpoint(local_tok)
        raddr, rport = _parse_endpoint(peer_tok)
        sock = Socket(
            proto=proto,
            state=str(state).upper(),
            laddr=laddr, lport=lport,
            raddr=raddr, rport=rport,
            inode="",
        )
        for pid, name in _extract_processes(rest):
            sock.processes.append(
                enrich_process(pid, name) if enrich else Process(pid=pid, name=name)
            )
        sockets.append(sock)
    return sockets


def run_snapshot(enrich: bool = True) -> list:
    """Run `ss -tunap` and return a list of Socket objects."""
    try:
        proc = subprocess.run(
            ["ss", "-Htunap"],
            capture_output=True, text=True, timeout=15,
        )
    except FileNotFoundError as e:
        raise SsError("command 'ss' not found (package iproute2)") from e
    except subprocess.TimeoutExpired as e:
        raise SsError("command 'ss' did not respond within 15 s") from e
    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()
        raise SsError(f"ss returned code {proc.returncode}: {err[0][:200] if err else 'unknown error'}")
    return parse_ss_output(proc.stdout, enrich=enrich)

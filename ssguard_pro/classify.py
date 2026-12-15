"""Classification rules: connection direction and threat score (0-10+ points).

The score has two parts:
  * network  – what we know about the remote address/port and direction,
  * process  – process red flags (these survive the whitelist!).

Whitelisting clears the network part but NEVER hides process red flags
(deleted binary / temp directory / suspicious tool).
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

# Remote ports often used by C2 / backdoors: port -> description
SUSPECT_REMOTE_PORTS = {
    4444: "metasploit/meterpreter",
    4443: "alternate C2 channel",
    31337: "classic backdoor (back orifice)",
    1337: "common backdoor port",
    9001: "backdoor / control channel",
    6667: "IRC (common botnet C2)",
    12345: "netbus / classic backdoor",
    54321: "backdoor / remote control",
}

# Process names typical of attacker tooling
SUSPECT_PROCESS_NAMES = {
    "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "cryptcat",
    "xmrig", "minerd", "cpuminer", "kdevtmpfsi", "kinsing", "cryptominer",
    "masscan", "zmap", "hydra",
}

# A process with a socket running from here = a big red flag
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/run/user/")

# Directories where the package manager replaces binaries on upgrade
SYSTEM_PREFIXES = ("/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/lib64/",
                   "/nix/store/", "/snap/", "/var/lib/flatpak/")

_EPH = None


def ephemeral_range():
    """The kernel's ephemeral port range (heuristic for connection direction)."""
    global _EPH
    if _EPH is None:
        try:
            lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[:2]
            _EPH = (int(lo), int(hi))
        except Exception:
            _EPH = (32768, 60999)
    return _EPH


@dataclass
class Assessment:
    score: int = 0
    reasons: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    whitelisted: bool = False
    known: bool = False          # signature is in the baseline (learning mode)
    proc_score: int = 0          # process part (red flags)
    # why the score is what it is: [code, points, reason] – code is stable
    # (for translations and explanations), reason is the English text
    breakdown: list = field(default_factory=list)

    def add(self, code: str, points: int, reason: str) -> int:
        self.reasons.append(reason)
        self.breakdown.append([code, points, reason])
        return points

    @property
    def level(self) -> str:
        return level_for(self.score)


def level_for(score: int) -> str:
    if score >= 6:
        return "CRITICAL"
    if score >= 3:
        return "WARN"
    return "INFO"


def exe_name(p) -> str:
    """Program name: from the full exe path (reliable), or from comm (spoofable) if unknown."""
    if p.exe:
        return os.path.basename(p.exe).lower()
    return (p.name or "").lower()


def is_memfd(p) -> bool:
    return (p.exe or "").startswith(("/memfd:", "memfd:"))


def replaced_by_update(p) -> bool:
    """The binary is "deleted", but a new file already sits at the same system path.

    That's what a process started before `pacman -Syu` / `apt upgrade` looks like.
    """
    exe = p.exe or ""
    if not exe.startswith(SYSTEM_PREFIXES):
        return False
    try:
        return os.path.isfile(exe)
    except OSError:
        return False


def process_trusted(p, cfg) -> bool:
    """Is the process whitelisted?

    An entry starting with "/" is compared with the full exe path. A name entry
    must match comm AND (when exe is known) the executable's file name – a
    process can set its own comm to anything (prctl PR_SET_NAME).
    A process running from memfd or a temp directory is never trusted.
    """
    if not cfg.whitelist_processes:
        return False
    exe = p.exe or ""
    exe_l = exe.lower()
    if is_memfd(p) or p.exe_deleted and not replaced_by_update(p):
        return False
    if any(exe_l.startswith(d) for d in TEMP_DIRS):
        return False
    comm = (p.name or "").lower()
    base = os.path.basename(exe_l)
    for entry in cfg.whitelist_processes:
        if entry.startswith("/"):
            if exe and exe == entry:
                return True
            continue
        if comm != entry and comm != entry[:15]:
            continue
        if not exe or base == entry or base.startswith(comm):
            return True
    return False


def signature(sock, direction: str) -> str:
    """Fingerprint of "normal" behaviour for the baseline (learning mode).

    process | direction | protocol | service port (local for in/listen, remote for out).
    No remote address – CDNs and clouds change it all the time.
    """
    proc = exe_name(sock.processes[0]) if sock.processes else "?"
    port = sock.lport if direction in ("in", "listen") else sock.rport
    return f"{proc}|{direction}|{sock.proto}|{port}"


def to_ip(addr: str):
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def _remote_allowed(ip, cfg) -> bool:
    if ip is None:
        return False
    return any(ip in net for net in cfg.whitelist_cidrs)


def classify_direction(sock, listen_ports: set, listen_keys: set) -> str:
    """'in' / 'out' / 'listen' – from known listeners + the ephemeral port range."""
    if sock.is_listener:
        return "listen"
    if sock.lport in listen_ports or (sock.laddr, sock.lport) in listen_keys:
        return "in"
    if sock.rport in listen_ports and (sock.raddr, sock.rport) in listen_keys:
        return "out"
    lo, hi = ephemeral_range()
    l_eph = lo <= sock.lport <= hi
    r_eph = lo <= sock.rport <= hi
    if r_eph and not l_eph:
        return "in"
    if l_eph and not r_eph:
        return "out"
    return "out"


# reasons belonging to the network part (removed for whitelisted/known sockets)
NET_CODES = ("internet", "inbound_internet", "suspect_port", "lan")
NET_REASONS = ("public remote address", "inbound connection from the Internet",
               "suspicious remote port", "local network/LAN traffic")


def assess(sock, direction: str, cfg) -> Assessment:
    """Threat assessment of a single socket."""
    a = Assessment()
    net_score = 0
    proc_score = 0
    ip = to_ip(sock.raddr)

    # ---------------- network part ----------------
    if ip is not None:
        if ip.is_global:
            net_score += a.add("internet", 2, "public remote address (Internet)")
            if direction == "in" and sock.lport not in cfg.whitelist_ports:
                net_score += a.add("inbound_internet", 2,
                                   f"inbound connection from the Internet to port {sock.lport}")
            desc = SUSPECT_REMOTE_PORTS.get(sock.rport)
            if desc:
                net_score += a.add("suspect_port", 3, f"suspicious remote port {sock.rport} ({desc})")
        elif cfg.paranoid and not ip.is_loopback:
            net_score += a.add("lan", 1, "local network/LAN traffic (paranoid mode)")

    # ---------------- process part ----------------
    for p in sock.processes:
        exe_l = (p.exe or "").lower()
        cwd_l = (p.cwd or "").lower()
        if is_memfd(p):
            proc_score += a.add(
                "memfd", 6,
                f"process running from memory (memfd, pid {p.pid}, {p.name}) – fileless malware technique")
        elif p.exe_deleted:
            if replaced_by_update(p):
                a.tags.append("updated")
                a.add("updated", 0,
                      f"binary replaced on disk – probably a package upgrade (pid {p.pid}, {p.name}); "
                      f"restart the program")
            else:
                proc_score += a.add(
                    "deleted", 5,
                    f"binary deleted from disk while running (pid {p.pid}, {p.name}) – typical of malware")
        if any(exe_l.startswith(d) or cwd_l.startswith(d) for d in TEMP_DIRS):
            hit = next((d for d in TEMP_DIRS if exe_l.startswith(d)), None)
            shown = p.exe if (p.exe or "").lower().startswith(hit or "\0") else (p.cwd or p.exe)
            proc_score += a.add("tempdir", 4, f"process running from a temp directory ({shown}, pid {p.pid})")
        names = {(p.name or "").lower(), exe_name(p)}
        hit_name = next((n for n in names if n in SUSPECT_PROCESS_NAMES), None)
        if hit_name:
            proc_score += a.add("tool", 4, f"suspicious tool as a process: {hit_name} (pid {p.pid})")

    if not sock.processes and os.geteuid() == 0:
        proc_score += a.add("noproc", 2, "could not determine the process owning this socket")
    # without root, missing processes are normal – just a hint in the UI

    # ---------------- whitelist / baseline (network part) ----------------
    wl_proc = any(process_trusted(p, cfg) for p in sock.processes)
    if _remote_allowed(ip, cfg) or sock.lport in cfg.whitelist_ports or wl_proc:
        a.whitelisted = True
        a.tags.append("trusted")
    elif (cfg.use_baseline and sock.processes
          and signature(sock, direction) in cfg.baseline):
        a.known = True
        a.tags.append("known")
    if a.whitelisted or a.known:
        net_score = 0
        a.reasons = [r for r in a.reasons if not r.startswith(NET_REASONS)]
        a.breakdown = [b for b in a.breakdown if b[0] not in NET_CODES]

    a.proc_score = proc_score
    a.score = net_score + proc_score
    return a

"""Loading the SSGuard Pro configuration (INI format).

Search order:
  * regular user: --config > ./ssguard-pro.conf >
    $XDG_CONFIG_HOME/ssguard-pro/ssguard-pro.conf > /etc/ssguard-pro/ssguard-pro.conf
  * root: --config > /etc/ssguard-pro/ssguard-pro.conf

As root the config file (and the hook) must be owned by root and must not be
writable by group/others – otherwise anyone who can write to the directory
`sudo ssguard-pro` was started in could plant a hook that runs as root.
"""
from __future__ import annotations

import configparser
import ipaddress
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path


def _is_root() -> bool:
    return os.geteuid() == 0


def default_log_file() -> str:
    return "/var/log/ssguard-pro/events.jsonl" if _is_root() else "~/.local/state/ssguard-pro/events.jsonl"


def default_state_file() -> str:
    if _is_root():
        return "/run/ssguard-pro/state.json"
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return f"{runtime}/ssguard-pro/state.json"


def default_state_group() -> str:
    # the service's state file is readable only by members of this group
    return "ssguard-pro" if _is_root() else ""


def default_geo_dir() -> str:
    return "/var/lib/ssguard-pro/geo" if _is_root() else "~/.local/state/ssguard-pro/geo"


def default_control_socket() -> str:
    from .control import default_control_socket as _d
    return _d()


def default_rules_dir() -> str:
    from .rules import default_rules_dir as _d
    return _d()


def default_baseline_file() -> str:
    return "/var/lib/ssguard-pro/baseline.json" if _is_root() else "~/.local/state/ssguard-pro/baseline.json"


@dataclass
class Config:
    interval: float = 2.0
    alert_threshold: int = 3
    whitelist_ports: set = field(default_factory=set)
    whitelist_cidrs: list = field(default_factory=list)
    whitelist_processes: set = field(default_factory=set)
    paranoid: bool = False
    terminal_bell: bool = True
    notify: bool = True
    notify_threshold: int = 4
    notify_cooldown: int = 120
    notify_blocked: bool = True          # a desktop note when the firewall blocks a program (30 min each)
    log_file: str = field(default_factory=default_log_file)
    log_max_mb: float = 10.0
    log_keep: int = 3
    state_file: str = field(default_factory=default_state_file)
    state_group: str = field(default_factory=default_state_group)
    baseline_file: str = field(default_factory=default_baseline_file)
    use_baseline: bool = True
    learn: bool = False
    baseline: set = field(default_factory=set)   # filled in at runtime
    hook: str = ""
    # context for sockets and events (intel.py)
    geo: bool = True              # country/city/ASN from the local DB-IP Lite databases
    geo_dir: str = field(default_factory=default_geo_dir)
    reverse_dns: bool = True      # host names of remote addresses (PTR)
    packages: bool = True         # which package installed the program
    # application firewall (firewall.py): off | shadow (rules as a dry run) | enforce
    firewall: str = "off"
    firewall_queue: int = 4242
    firewall_default: str = "allow"      # when no rule matches: allow | deny | ask
    firewall_fail_closed: bool = False   # enforce only: block when SSGuard Pro cannot answer
    ask_timeout: float = 60.0            # s a prompt waits for an answer
    ask_fallback: str = "allow"          # ask, but no bar is connected to ask
    timeout_action: str = "deny"         # ask, and nobody answered in time
    control_socket: str = field(default_factory=lambda: default_control_socket())
    firewall_dns: bool = True            # learn names from DNS answers (host rules, prompts)
    rules_dir: str = field(default_factory=lambda: default_rules_dir())


def _split(raw: str):
    return [x.strip() for x in (raw or "").replace(";", ",").split(",") if x.strip()]


def _truthy(raw: str, default: bool) -> bool:
    v = (raw or "").strip().lower()
    if not v:
        return default
    return v in ("1", "true", "yes", "on")


def _candidates(explicit):
    if explicit:
        return [Path(explicit).expanduser()]
    system = Path("/etc/ssguard-pro/ssguard-pro.conf")
    if _is_root():
        # no ./ssguard-pro.conf and no $XDG_CONFIG_HOME – a regular user can control both
        return [system]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return [
        Path.cwd() / "ssguard-pro.conf",
        (Path(xdg) / "ssguard-pro" / "ssguard-pro.conf") if xdg
        else (Path.home() / ".config" / "ssguard-pro" / "ssguard-pro.conf"),
        system,
    ]


def unsafe_for_root(path: Path) -> str | None:
    """Return why a file is NOT safe for root to use (or None if it is).

    Checks the file and every directory above it: owned by root and not
    writable by group/others (a sticky directory such as /tmp fails too –
    a file in it would still have to be root's, but we don't rely on that).
    """
    try:
        p = Path(path).resolve(strict=True)
    except (OSError, RuntimeError):
        return "file does not exist"
    for node in [p, *p.parents]:
        try:
            st = node.stat()
        except OSError as e:
            return f"cannot check {node}: {e}"
        if st.st_uid != 0:
            return f"{node} is not owned by root"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{node} is writable by group/others"
    return None


def load_config(explicit=None) -> Config:
    cfg = Config()
    cp = configparser.ConfigParser()
    used = None
    for cand in _candidates(explicit):
        try:
            if not cand.is_file():
                continue
        except OSError:
            continue
        if _is_root():
            why = unsafe_for_root(cand)
            if why:
                print(f"[!] SSGuard Pro: ignoring config {cand} – {why} "
                      f"(as root only root-owned files not writable by others are read)",
                      file=sys.stderr)
                continue
        try:
            cp.read(cand, encoding="utf-8")
        except (OSError, configparser.Error) as e:
            print(f"[!] SSGuard Pro: error in config {cand}: {e}", file=sys.stderr)
            continue
        used = cand
        break
    if used:
        print(f"[i] SSGuard Pro: config from {used}", file=sys.stderr)

    def sec(name):
        return cp[name] if cp.has_section(name) else {}

    def num(section, key, cast, current):
        try:
            return cast(section.get(key, current))
        except (TypeError, ValueError):
            return current

    w = sec("watch")
    cfg.interval = max(0.5, num(w, "interval", float, cfg.interval))
    cfg.alert_threshold = num(w, "alert_threshold", int, cfg.alert_threshold)
    cfg.state_file = (w.get("state_file", cfg.state_file) or "").strip()
    cfg.state_group = (w.get("state_group", cfg.state_group) or "").strip()

    wl = sec("whitelist")
    cfg.whitelist_ports = {int(x) for x in _split(wl.get("ports", "")) if x.isdigit()}
    for c in _split(wl.get("remote_cidrs", "")):
        try:
            cfg.whitelist_cidrs.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            print(f"[!] SSGuard Pro: skipping invalid network in config: {c}", file=sys.stderr)
    cfg.whitelist_processes = {x.lower() for x in _split(wl.get("processes", ""))}

    r = sec("rules")
    cfg.paranoid = _truthy(r.get("paranoid"), cfg.paranoid)

    b = sec("baseline")
    cfg.use_baseline = _truthy(b.get("enabled"), cfg.use_baseline)
    cfg.baseline_file = (b.get("file", cfg.baseline_file) or "").strip()

    i = sec("intel")
    cfg.geo = _truthy(i.get("geo"), cfg.geo)
    cfg.geo_dir = (i.get("geo_dir", cfg.geo_dir) or "").strip() or default_geo_dir()
    cfg.reverse_dns = _truthy(i.get("reverse_dns"), cfg.reverse_dns)
    cfg.packages = _truthy(i.get("packages"), cfg.packages)

    fw = sec("firewall")
    mode = (fw.get("mode", cfg.firewall) or "").strip().lower()
    if mode in ("off", "shadow", "enforce"):
        cfg.firewall = mode
    else:
        print(f"[!] SSGuard Pro: unknown firewall mode '{mode}' – using off", file=sys.stderr)
        cfg.firewall = "off"
    cfg.firewall_queue = min(65535, max(0, num(fw, "queue", int, cfg.firewall_queue)))
    default = (fw.get("default_action", cfg.firewall_default) or "").strip().lower()
    if default in ("allow", "deny", "ask"):
        cfg.firewall_default = default
    else:
        print("[!] SSGuard Pro: default_action must be allow, deny or ask – using allow", file=sys.stderr)
        cfg.firewall_default = "allow"
    cfg.ask_timeout = min(300.0, max(5.0, num(fw, "ask_timeout", float, cfg.ask_timeout)))
    for key, attr in (("ask_fallback", "ask_fallback"), ("timeout_action", "timeout_action")):
        val = (fw.get(key, getattr(cfg, attr)) or "").strip().lower()
        if val in ("allow", "deny"):
            setattr(cfg, attr, val)
        else:
            print(f"[!] SSGuard Pro: {key} must be allow or deny – keeping {getattr(cfg, attr)}",
                  file=sys.stderr)
    cfg.control_socket = (fw.get("control_socket", cfg.control_socket) or "").strip()
    cfg.firewall_dns = _truthy(fw.get("dns"), cfg.firewall_dns)
    cfg.firewall_fail_closed = _truthy(fw.get("fail_closed"), cfg.firewall_fail_closed)
    cfg.rules_dir = (fw.get("rules_dir", cfg.rules_dir) or "").strip() or default_rules_dir()

    a = sec("alerts")
    cfg.terminal_bell = _truthy(a.get("terminal_bell"), cfg.terminal_bell)
    cfg.notify = _truthy(a.get("notify"), cfg.notify)
    cfg.notify_threshold = num(a, "notify_threshold", int, cfg.notify_threshold)
    cfg.notify_cooldown = num(a, "notify_cooldown", int, cfg.notify_cooldown)
    cfg.notify_blocked = _truthy(a.get("notify_blocked"), cfg.notify_blocked)
    cfg.log_file = (a.get("log_file", cfg.log_file) or "").strip()
    cfg.log_max_mb = max(0.0, num(a, "log_max_mb", float, cfg.log_max_mb))
    cfg.log_keep = max(0, num(a, "log_keep", int, cfg.log_keep))
    cfg.hook = (a.get("hook", "") or "").strip()
    return cfg

"""Alert channels: terminal bell, desktop notifications, JSONL log, hook."""
from __future__ import annotations

import html
import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path

from .config import unsafe_for_root


def context_line(peer: dict) -> str:
    """'DE · Frankfurt am Main · AS60729 Stiftung …' – where the other end is."""
    peer = peer or {}
    parts = [peer.get("cc", ""), peer.get("city", "")]
    if peer.get("asn") or peer.get("org"):
        parts.append((f"AS{peer['asn']} " if peer.get("asn") else "") + peer.get("org", ""))
    parts.append(peer.get("host", ""))
    return " · ".join(str(p).strip() for p in parts if p)[:160]


def program_line(proc: dict) -> str:
    """'/tmp/.x/kworkerd (not from any package)' – what is talking."""
    proc = proc or {}
    exe = proc.get("exe", "")
    if not exe:
        return ""
    pkg = proc.get("package")
    if pkg == "":
        return f"{exe} (not from any package)"[:200]
    return f"{exe} ({pkg})"[:200] if pkg else exe[:200]


def desktop_sessions() -> list:
    """Sessions that receive notifications: [(uid, gid, dbus_address)].

    Regular user: their own session (environment unchanged).
    root via sudo: the session of the user who ran sudo (SUDO_UID).
    root as a service: every logged-in user with /run/user/<uid>/bus.
    """
    if os.geteuid() != 0:
        return [(None, None, None)]
    uids = []
    sudo_uid = os.environ.get("SUDO_UID", "")
    if sudo_uid.isdigit() and int(sudo_uid) != 0:
        uids = [int(sudo_uid)]
    else:
        try:
            uids = sorted(int(d.name) for d in Path("/run/user").iterdir()
                          if d.name.isdigit() and int(d.name) >= 1000)
        except OSError:
            uids = []
    out = []
    for uid in uids:
        bus = Path(f"/run/user/{uid}/bus")
        if not bus.exists():
            continue
        try:
            gid = pwd.getpwuid(uid).pw_gid
        except KeyError:
            continue
        out.append((uid, gid, f"unix:path={bus}"))
    return out


class Alerter:
    def __init__(self, cfg, log_file=None):
        self.cfg = cfg
        self.log_file = log_file if log_file is not None else cfg.log_file
        self._fh = None
        self._log_broken = False
        self._last_by_key = {}
        self._last_global = 0.0
        self._blocked_seen = {}               # program → when its last "blocked" note went out
        self._hook_checked = False
        self._hook_ok = False

    # ---------- JSONL log (with rotation) ----------
    def _path(self) -> Path:
        return Path(self.log_file).expanduser()

    def _rotate(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        path = self._path()
        keep = self.cfg.log_keep
        try:
            if keep <= 0:
                path.unlink(missing_ok=True)
                return
            for i in range(keep - 1, 0, -1):
                src = path.with_name(f"{path.name}.{i}")
                if src.exists():
                    src.replace(path.with_name(f"{path.name}.{i + 1}"))
            path.replace(path.with_name(f"{path.name}.1"))
        except OSError as e:
            print(f"[!] SSGuard Pro: log rotation failed: {e}", file=sys.stderr)

    def _log(self, ev) -> None:
        if not self.log_file or self._log_broken:
            return
        limit = int(self.cfg.log_max_mb * 1024 * 1024)
        if self._fh is not None and limit and self._fh.tell() >= limit:
            self._rotate()
        if self._fh is None:
            try:
                path = self._path()
                path.parent.mkdir(parents=True, exist_ok=True)
                self._fh = path.open("a", encoding="utf-8")
                if limit and self._fh.tell() >= limit:
                    self._rotate()
                    self._fh = path.open("a", encoding="utf-8")
            except OSError as e:
                self._log_broken = True
                print(f"[!] SSGuard Pro: cannot write log {self.log_file}: {e}", file=sys.stderr)
                return
        try:
            self._fh.write(json.dumps(ev.to_dict(), ensure_ascii=False) + "\n")
            self._fh.flush()
        except OSError:
            self._log_broken = True

    # ---------- notify-send ----------
    def _should_notify(self, ev) -> bool:
        if not self.cfg.notify or ev.score < self.cfg.notify_threshold:
            return False
        now = time.monotonic()
        key = (ev.kind, ev.raddr, ev.rport, ev.lport)
        if now - self._last_by_key.get(key, -1e9) < self.cfg.notify_cooldown:
            return False
        if now - self._last_global < 3.0:
            return False
        self._last_by_key[key] = now
        self._last_global = now
        return True

    def _notify(self, ev) -> None:
        if not self._should_notify(ev):
            return
        title = "🚨 SSGuard Pro: possible intruder!" if ev.level == "CRITICAL" else "⚠️ SSGuard Pro: alert"
        body = f"{ev.process}\n{ev.raddr}:{ev.rport} → {ev.laddr}:{ev.lport}"
        where = context_line(ev.peer_info)
        if where:
            body += f"\n📍 {where}"
        prog = program_line(ev.proc_info)
        if prog:
            body += f"\n⚙ {prog}"
        if ev.reasons:
            body += "\n" + "\n".join(ev.reasons[:3])
        # the process name comes from a potential intruder – notification daemons
        # interpret markup, so escape everything
        body = html.escape(body, quote=False)
        urgency = "critical" if ev.level == "CRITICAL" else "normal"
        self._send_note(title, body, urgency, "dialog-warning")

    def _send_note(self, title: str, body: str, urgency: str, icon: str) -> None:
        cmd = ["notify-send", "-a", "SSGuard Pro", "-u", urgency, "-i", icon, "--", title, body]
        for uid, gid, bus in desktop_sessions():
            kwargs = {}
            if uid is not None:
                # root → the notification is sent by a process with the user's identity, on their DBus
                kwargs = dict(user=uid, group=gid, extra_groups=[],
                              env={"DBUS_SESSION_BUS_ADDRESS": bus,
                                   "XDG_RUNTIME_DIR": f"/run/user/{uid}",
                                   "PATH": "/usr/local/bin:/usr/bin:/bin"})
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL, start_new_session=True, **kwargs)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    BLOCKED_COOLDOWN = 1800.0              # per program and rule: a blocked app retries often

    def _should_notify_blocked(self, ev, now: float | None = None) -> bool:
        if not self.cfg.notify or not getattr(self.cfg, "notify_blocked", True):
            return False
        fw = ev.fw or {}
        if fw.get("how") == "user":           # you just clicked Block: you know
            return False
        prog = ((ev.proc_info or {}).get("exe") or ev.process.split("(")[0] or "?", fw.get("rule", ""))
        now = time.monotonic() if now is None else now
        if now - self._blocked_seen.get(prog, -1e9) < self.BLOCKED_COOLDOWN:
            return False
        if len(self._blocked_seen) > 2000:
            self._blocked_seen.clear()
        self._blocked_seen[prog] = now
        return True

    def _notify_blocked(self, ev) -> None:
        if not self._should_notify_blocked(ev):
            return
        title = "🛡 SSGuard Pro: connection blocked"
        body = f"{ev.process} → {ev.raddr}:{ev.rport}"
        where = context_line(ev.peer_info)
        if where:
            body += f"\n📍 {where}"
        if ev.reasons:
            body += "\n" + ev.reasons[0]
        body += "\nRules: console → Rules"
        self._send_note(title, html.escape(body, quote=False), "normal", "security-high")

    # ---------- external hook ----------
    def _hook_allowed(self) -> bool:
        if self._hook_checked:
            return self._hook_ok
        self._hook_checked = True
        path = Path(self.cfg.hook).expanduser()
        if not path.is_file():
            print(f"[!] SSGuard Pro: hook {path} does not exist – skipping", file=sys.stderr)
            return False
        if os.geteuid() == 0:
            why = unsafe_for_root(path)
            if why:
                print(f"[!] SSGuard Pro: hook {path} disabled – {why}", file=sys.stderr)
                return False
        self._hook_ok = True
        return True

    def _hook(self, ev) -> None:
        if not self.cfg.hook or not self._hook_allowed():
            return
        try:
            proc = subprocess.Popen(
                [str(Path(self.cfg.hook).expanduser())], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            proc.stdin.write(json.dumps(ev.to_dict(), ensure_ascii=False).encode("utf-8"))
            proc.stdin.close()
        except (OSError, BrokenPipeError):
            pass

    def emit(self, ev) -> None:
        self._log(ev)
        if ev.kind == "BLOCKED":
            self._notify_blocked(ev)
        if ev.kind == "ALERT":
            self._notify(ev)
            self._hook(ev)
            if self.cfg.terminal_bell and sys.stdout.isatty():
                sys.stdout.write("\a")
                sys.stdout.flush()

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None

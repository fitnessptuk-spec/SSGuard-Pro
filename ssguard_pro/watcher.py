"""Monitoring loop: diff consecutive ss snapshots → events → render."""
from __future__ import annotations

import grp
import json
import os
import shutil
import signal
import sys
import time
from collections import deque
from pathlib import Path

from . import __version__
from .alerts import Alerter
from .baseline import Baseline
from .classify import assess, classify_direction, level_for, signature
from .events import Event
from .intel import Intel
from .snapshot import run_snapshot
from .ui import UI, firewall_line

_SCOPE_TEXT = {"once": "this connection", "session": "until restart", "forever": "always"}


def decision_event(d, enforcing: bool, ask_timeout: float = 60):
    """(event kind, reason) for a firewall decision."""
    scope = _SCOPE_TEXT.get(d.scope, d.scope)
    if d.action in ("allow", "ask"):
        if d.how == "user":
            return "ALLOWED", f"allowed by you – {scope}"
        if d.how == "timeout":
            return "ALLOWED", f"no answer in {ask_timeout:g} s – timeout_action = allow"
        if d.how == "no-client":
            return "WOULD_ASK", "no rule and no bar connected to ask – allowed (ask_fallback)"
        if d.action == "ask":
            return "WOULD_ASK", "no rule – the firewall would ask (shadow mode: allowed)"
        return "WOULD_ASK", "no rule – allowed by default"
    if d.how == "user":
        why = f"blocked by you – {scope}"
    elif d.how == "timeout":
        why = f"no answer in {ask_timeout:g} s – timeout_action = deny"
    elif d.how == "no-client":
        why = "no rule and no bar connected to ask – ask_fallback = deny"
    elif d.rule is not None:
        why = f"rule {d.rule.id}: {d.rule.describe()}"
    else:
        why = "no rule – default_action = deny"
    return ("BLOCKED", why) if enforcing else ("WOULD_BLOCK", f"{why} (shadow mode: allowed)")


class FirewallFatal(RuntimeError):
    """The firewall thread died in fail_closed mode: the daemon must exit with an error."""


# states ignored when tracking connections (noise, leftovers after close)
IGNORED_STATES = {"TIME-WAIT", "CLOSE"}


def _proc_label(sock) -> str:
    if not sock.processes:
        return "(?)"
    p = sock.processes[0]
    label = f"{p.name or '?'}({p.pid})"
    if len(sock.processes) > 1:
        label += f" +{len(sock.processes) - 1}"
    return label


def _row(sock, direction: str, a) -> dict:
    return {
        "proto": sock.proto,
        "laddr": sock.laddr, "lport": sock.lport,
        "raddr": sock.raddr, "rport": sock.rport,
        "local": f"{sock.laddr}:{sock.lport}",
        "peer": f"{sock.raddr}:{sock.rport}" if sock.rport else "*:*",
        "dir": direction,
        "proc": _proc_label(sock),
        "score": a.score,
        "level": a.level,
        "whitelisted": a.whitelisted,
        "reasons": " · ".join(a.reasons),
        "known": a.known,
        "sig": signature(sock, direction),
        "breakdown": a.breakdown,
        "assess": a,
        "sock": sock,
    }


def bump(row, points: int, reason: str, code: str = "other") -> None:
    """Add points to a row and its assessment (e.g. for a new listener)."""
    a = row["assess"]
    a.score += points
    a.reasons.insert(0, reason)
    a.breakdown.insert(0, [code, points, reason])
    row["score"] = a.score
    row["level"] = level_for(a.score)
    row["reasons"] = " · ".join(a.reasons)


_DIR_ORDER = {"in": 0, "listen": 1, "out": 2}


def sort_rows(rows) -> None:
    rows.sort(key=lambda r: (-r["score"], _DIR_ORDER.get(r["dir"], 3), r["lport"]))


_INTERNAL = ("assess", "sock")
MAX_ALERT_LOG = 50


def public_row(r) -> dict:
    """A row without internal objects – for JSON (--json, state.json)."""
    return {k: v for k, v in r.items() if k not in _INTERNAL}


def enrich_rows(rows, intel) -> None:
    """Add peer_info / proc_info to rows (after the score is final).

    The command line is only collected for rows at WARN or above, and it is
    redacted: the state file is still shared with every member of state_group.
    """
    if intel is None:
        return
    for r in rows:
        s = r["sock"]
        if r["dir"] == "listen":
            r["peer_info"] = {"scope": "any"} if s.rport == 0 else intel.peer(s.raddr, s.rport, s.proto)
            svc = intel.peer("*", s.lport, s.proto).get("service")
            if svc:
                r["peer_info"]["service"] = svc
        else:
            port = s.lport if r["dir"] == "in" else s.rport
            info = intel.peer(s.raddr, s.rport, s.proto)
            svc = intel.peer("*", port, s.proto).get("service")
            info.pop("service", None)
            if svc:
                info["service"] = svc
            r["peer_info"] = info
        detailed = r["score"] >= 3
        r["proc_info"] = intel.process(s.processes[0], detailed) if s.processes else {}


def build_view(socks, cfg):
    """Pure transformation of a snapshot: table rows + maps used for diffing.

    Returns (rows, conn_map, listener_map, listen_keys, listen_ports),
    where conn_map: key -> (Socket, row), listener_map: (laddr, lport) -> (Socket, row).
    """
    listeners = [s for s in socks if s.is_listener]
    conns = [s for s in socks if not s.is_listener and s.state not in IGNORED_STATES]
    listen_keys = {(s.laddr, s.lport) for s in listeners}
    listen_ports = {p for _, p in listen_keys}

    rows, conn_map, listener_map = [], {}, {}
    for s in listeners:
        a = assess(s, "listen", cfg)
        row = _row(s, "listen", a)
        rows.append(row)
        listener_map[(s.laddr, s.lport)] = (s, row)
    for s in conns:
        d = classify_direction(s, listen_ports, listen_keys)
        a = assess(s, d, cfg)
        row = _row(s, d, a)
        rows.append(row)
        conn_map[s.key] = (s, row)

    sort_rows(rows)
    return rows, conn_map, listener_map, listen_keys, listen_ports


class Watcher:
    def __init__(self, cfg, mode="live", color=True, log_file=None, state_file=None):
        self.cfg = cfg
        self.mode = mode
        self.ui = UI(color=color)
        self.alerter = Alerter(cfg, log_file)
        self.session_alerts = 0
        self.recent = []
        self.alert_log = deque(maxlen=MAX_ALERT_LOG)   # the console's alert list
        self.ss_error = None
        self.prev_conns = {}
        self.prev_listens = {}
        self.is_root = os.geteuid() == 0
        self.started = time.time()
        self.state_file = state_file if state_file is not None else cfg.state_file
        self._state_broken = False
        self._state_warned = False
        self.intel = Intel(cfg)
        self.firewall = None
        self.baseline = Baseline(cfg.baseline_file) if (cfg.use_baseline or cfg.learn) else None
        if self.baseline is not None:
            self.baseline.load()
            cfg.baseline = self.baseline.sigs

    @staticmethod
    def _alerting(cfg, a) -> bool:
        return a.score > 0 and a.score >= cfg.alert_threshold

    def _event(self, sock, row, kind) -> Event:
        a = row["assess"]
        level = "INFO" if kind in ("CLOSED", "LISTEN_CLOSED") else a.level
        if kind in ("NEW", "ALERT") and row["dir"] != "listen":
            self.intel.note_new_connection(sock.raddr)
        ev = Event(
            ts=time.time(), kind=kind, level=level, score=a.score,
            proto=sock.proto, state=sock.state,
            laddr=sock.laddr, lport=sock.lport,
            raddr=sock.raddr, rport=sock.rport,
            direction=row["dir"], process=row["proc"],
            reasons=list(a.reasons), tags=list(a.tags),
            breakdown=[list(b) for b in a.breakdown],
        )
        ev.row = row          # filled in with peer/process info once the row is enriched
        return ev

    def _diff(self, conn_map, listener_map) -> list:
        """Compare the current snapshot with the previous one and return events."""
        cfg = self.cfg
        events = []

        # connections: new / with an increased threat
        for k, (s, row) in conn_map.items():
            a = row["assess"]
            if k not in self.prev_conns:
                kind = "ALERT" if self._alerting(cfg, a) else "NEW"
                events.append(self._event(s, row, kind))
            else:
                old = self.prev_conns[k][1]["assess"]
                if a.score > old.score and self._alerting(cfg, a):
                    events.append(self._event(s, row, "ALERT"))
        # connections: closed
        for k, (s, row) in self.prev_conns.items():
            if k not in conn_map:
                events.append(self._event(s, row, "CLOSED"))

        # listeners: new (important signal – possible backdoor)
        for lk, (s, row) in listener_map.items():
            if lk not in self.prev_listens:
                a = row["assess"]
                if s.lport not in cfg.whitelist_ports and not a.known:
                    if s.laddr in ("0.0.0.0", "::", "*"):
                        bump(row, 3, f"new listener on any address (port {s.lport})", "new_listener_any")
                    else:
                        bump(row, 1, f"new listener (port {s.lport})", "new_listener")
                kind = "ALERT" if self._alerting(cfg, a) else "NEW_LISTEN"
                events.append(self._event(s, row, kind))
        # listeners: gone
        for lk, (s, row) in self.prev_listens.items():
            if lk not in listener_map:
                events.append(self._event(s, row, "LISTEN_CLOSED"))
        return events

    def _firewall_events(self) -> list:
        """Events for flows the firewall saw for the first time with a given decision.

        WOULD_ASK   no rule matched and the default let it through (or the dry run would ask)
        ALLOWED     you allowed it in the bar, or a prompt timed out with timeout_action = allow
        BLOCKED     denied – by a rule, by you, by a timeout or by default_action = deny (enforce)
        WOULD_BLOCK the same in shadow mode: nothing was blocked
        Flows a rule allows make no event.
        """
        if self.firewall is None:
            return []
        events = []
        enforcing = self.firewall.enforcing
        for flow in self.firewall.drain():
            d = flow.decision
            if not flow.first or d is None or (d.action == "allow" and d.rule is not None and not d.how):
                continue
            p = flow.process
            if p is not None:
                label = f"{p.name or '?'}({p.pid})"
            else:
                label = f"(uid {flow.uid})" if flow.uid is not None else "(?)"
            kind, reason = decision_event(d, enforcing, self.firewall.ask_timeout)
            ev = Event(
                ts=flow.ts, kind=kind, level="INFO", score=0,
                proto=flow.proto, state="NEW",
                laddr=flow.saddr, lport=flow.sport, raddr=flow.daddr, rport=flow.dport,
                direction="out", process=label,
                reasons=[reason],
                fw={"method": flow.method, "identify_ms": round(flow.identify_ms, 2),
                    "uid": flow.uid, "action": d.action, "rule": d.source,
                    "how": d.how or "", "mode": self.firewall.mode},
            )
            try:
                ev.peer_info = self.intel.peer(flow.daddr, flow.dport, flow.proto)
                ev.proc_info = self.intel.process(p, False) if p is not None else {}
            except Exception:
                pass
            events.append(ev)
        return events

    def _stats(self, rows) -> dict:
        return {
            "conns": sum(1 for r in rows if r["dir"] != "listen"),
            "listeners": sum(1 for r in rows if r["dir"] == "listen"),
            "inbound": sum(1 for r in rows if r["dir"] == "in"),
            "alerts": self.session_alerts,
        }

    def _learn(self, rows) -> None:
        """Learning mode: record signatures of sockets without process red flags."""
        if not (self.cfg.learn and self.baseline is not None):
            return
        for r in rows:
            a = r["assess"]
            if a.proc_score == 0 and not r["sig"].startswith("?|"):
                self.baseline.add(r["sig"])
        self.baseline.save_if_due()

    def build_state(self, rows) -> dict:
        """State for other programs (e.g. a bar widget) – plain data, no objects."""
        worst = max((r["score"] for r in rows), default=0)
        return {
            "schema": 1,
            "version": __version__,
            "ts": time.time(),
            "started": self.started,
            "interval": self.cfg.interval,
            "is_root": self.is_root,
            "learning": bool(self.cfg.learn),
            "baseline_size": len(self.baseline.sigs) if self.baseline else 0,
            "geo": self.intel.geo_info,
            "firewall": self.firewall.state() if self.firewall else None,
            "error": self.ss_error,
            "stats": self._stats(rows),
            "worst_score": worst,
            "worst_level": level_for(worst),
            "rows": [self._public_row(r) for r in rows[:500]],
            "recent": [ev.to_dict() for ev in self.recent[-20:]],
            "alerts": [ev.to_dict() for ev in self.alert_log],
        }

    def _public_row(self, r) -> dict:
        """A row for state.json; outbound ones say what the firewall's rules decide for them."""
        out = public_row(r)
        if self.firewall is not None and r["dir"] == "out":
            s = r["sock"]
            p = s.processes[0] if s.processes else None
            try:
                out["fw"] = self.firewall.status_for(s.proto, s.raddr, s.rport,
                                                     exe=p.exe if p else "",
                                                     unit=(r.get("proc_info") or {}).get("unit", ""),
                                                     uid=p.uid if p else None)
            except Exception:                  # a status is a nicety; never lose the state for it
                pass
        return out

    def _state_gid(self):
        """Group allowed to read the state file, or None (owner only)."""
        name = self.cfg.state_group
        if not name:
            return None
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            self._warn_state_once(f"group '{name}' does not exist – state file is owner-only (0600)")
            return None

    def _warn_state_once(self, msg) -> None:
        if not self._state_warned:
            self._state_warned = True
            print(f"[!] SSGuard Pro: {msg}", file=sys.stderr)

    def _write_state(self, rows) -> None:
        """Write state.json atomically: 0640 root:<state_group>, else 0600.

        The file holds system-wide process and connection details, so it is
        never world-readable.
        """
        if not self.state_file or self._state_broken:
            return
        path = Path(self.state_file).expanduser()
        tmp = path.with_name(path.name + ".tmp")
        gid = self._state_gid()
        try:
            path.parent.mkdir(mode=0o755 if gid is not None else 0o700, parents=True, exist_ok=True)
            data = json.dumps(self.build_state(rows), ensure_ascii=False)
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fd, 0o600)          # umask can only narrow it, make it exact
                mode = 0o600
                if gid is not None:
                    try:
                        os.fchown(fd, -1, gid)
                        mode = 0o640
                    except OSError as e:
                        self._warn_state_once(
                            f"cannot give group {self.cfg.state_group} the state file ({e})"
                            " – it stays owner-only (0600)")
                os.fchmod(fd, mode)
                fh.write(data)
            os.replace(tmp, path)
        except OSError as e:
            self._state_broken = True
            print(f"[!] SSGuard Pro: cannot write state {path}: {e}", file=sys.stderr)

    def _render(self, rows) -> None:
        stats = self._stats(rows)
        width = shutil.get_terminal_size((120, 30)).columns
        frame = self.ui.render_live(rows, self.recent, stats, width, self.cfg.interval,
                                    self.is_root, header_error=self.ss_error,
                                    learning=self.cfg.learn,
                                    firewall=self.firewall.state() if self.firewall else None)
        sys.stdout.write("\x1b[H\x1b[2J" + frame + "\n")
        sys.stdout.flush()

    def run(self) -> int:
        cfg = self.cfg

        def _stop(signum, _frame):
            raise KeyboardInterrupt   # same cleanup as Ctrl+C
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, _stop)
        try:
            socks = run_snapshot()
        except Exception as e:
            print(f"[!] SSGuard Pro: {e}", file=sys.stderr)
            return 1

        if cfg.firewall in ("shadow", "enforce"):
            from .firewall import start_firewall
            self.firewall = start_firewall(cfg)

        rows, conn_map, listener_map, _, _ = build_view(socks, cfg)
        self.prev_conns = conn_map
        self.prev_listens = listener_map
        self._learn(rows)
        enrich_rows(rows, self.intel)
        self._write_state(rows)

        if self.mode == "live":
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()
        else:
            print(f"SSGuard Pro {__version__} ▏ mode: stream ▏ interval: {cfg.interval:g}s "
                  f"▏ log: {self.alerter.log_file or 'off'}")
            if not self.is_root:
                print("ℹ  hint: run with sudo to see other users' processes")
            if self.firewall is not None:
                print(firewall_line(self.firewall.state()))
            if cfg.learn:
                print(f"🎓 learning mode: recording normal traffic in {self.baseline.path}")
            print("Watching connections… (Ctrl+C to quit)", flush=True)

        exit_code = 0
        try:
            while True:
                try:
                    socks = run_snapshot()
                    self.ss_error = None
                except Exception as e:
                    self.ss_error = str(e)
                    if self.mode == "stream":
                        print(self.ui.c(f"[!] {e}", "33"), flush=True)
                    time.sleep(max(cfg.interval, 1.0))
                    continue

                rows, conn_map, listener_map, _, _ = build_view(socks, cfg)
                if self.firewall is not None:
                    if self.firewall.fatal:
                        raise FirewallFatal(self.firewall.error)
                    if self.firewall.reload_rules():
                        fs = self.firewall.state()
                        print(f"[i] SSGuard Pro: rules reloaded – {fs['rules']} active", file=sys.stderr)
                        for err in self.firewall.rule_errors:
                            print(f"[!] SSGuard Pro rules: {err}", file=sys.stderr)
                events = self._diff(conn_map, listener_map) + self._firewall_events()
                sort_rows(rows)   # _diff may have added points (new listener)
                self.prev_conns = conn_map
                self.prev_listens = listener_map
                self._learn(rows)
                enrich_rows(rows, self.intel)

                for ev in events:
                    row = getattr(ev, "row", None)
                    if row is not None:
                        ev.peer_info = dict(row.get("peer_info") or {})
                        ev.proc_info = dict(row.get("proc_info") or {})
                    self.alerter.emit(ev)
                    if ev.kind == "ALERT":
                        self.session_alerts += 1
                        self.alert_log.append(ev)
                    if ev.kind in ("ALERT", "NEW_LISTEN", "CLOSED", "LISTEN_CLOSED",
                                   "WOULD_ASK", "WOULD_BLOCK", "BLOCKED", "ALLOWED"):
                        self.recent.append(ev)
                self.recent = self.recent[-20:]
                self._write_state(rows)

                if self.mode == "live":
                    self._render(rows)
                else:
                    for ev in events:
                        print(self.ui.stream_line(ev), flush=True)

                time.sleep(cfg.interval)
        except KeyboardInterrupt:
            pass
        except FirewallFatal as e:
            print(f"[!] SSGuard Pro: stopping – {e}", file=sys.stderr)
            exit_code = 3
        finally:
            if self.firewall is not None:
                self.firewall.stop()
            if self.mode == "live":
                sys.stdout.write("\x1b[?25h\x1b[?1049l")
                sys.stdout.flush()
            self.alerter.close()
            self.intel.close()
            if self.baseline is not None and cfg.learn:
                self.baseline.save()
                print(f"\n🎓 baseline: {len(self.baseline.sigs)} known patterns → {self.baseline.path}")
            print(f"\nSSGuard stopped ▏ alerts this session: {self.session_alerts}")
        return exit_code

"""Presentation: the coloured, redrawn "live" view and event lines (stream mode)."""
from __future__ import annotations

import shutil
import time

KIND_LABELS = {
    "NEW": "NEW",
    "CLOSED": "CLOSED",
    "NEW_LISTEN": "NEW-LISTEN",
    "LISTEN_CLOSED": "LISTEN-CLOSED",
    "ALERT": "ALERT",
    "WOULD_ASK": "WOULD-ASK",
    "WOULD_BLOCK": "WOULD-BLOCK",
    "BLOCKED": "BLOCKED",
    "ALLOWED": "ALLOWED",
}
LEVEL_LABELS = {"CRITICAL": "CRITICAL", "WARN": "WARNING", "INFO": "INFO"}
LEVEL_CODES = {"CRITICAL": "1;31", "WARN": "33", "INFO": "2"}
DIR_LABELS = {"in": "inbound", "out": "outbound", "listen": "listen"}


def trunc(s, n) -> str:
    s = str(s)
    return s if len(s) <= n else s[: max(1, n - 1)] + "…"


def firewall_line(fw: dict) -> str:
    """One line about the firewall for the live view and the stream banner."""
    if fw.get("error") and not fw.get("active"):
        return f"🛡 firewall: stopped – {fw['error']}"
    pct = fw.get("identified_pct")
    avg = fw.get("lat_avg_ms")
    p95 = fw.get("lat_p95_ms")
    mode = fw.get("mode", "?")
    if mode == "shadow":
        head = f"🛡 firewall: shadow (never blocks) · {fw.get('rules', 0)} rules"
    else:
        head = (f"🛡 firewall: ENFORCING · {fw.get('rules', 0)} rules · default {fw.get('default_action', '?')}"
                + (" · fail-closed" if fw.get("fail_closed") else ""))
    parts = [head,
             f"new flows: {fw.get('flows', 0)}",
             f"identified: {pct:g}%" if pct is not None else "identified: –",
             f"lookup avg {avg:g} ms · p95 {p95:g} ms" if avg is not None else "lookup: –",
             f"would ask: {fw.get('would_ask', 0)}",
             f"{'blocked' if mode == 'enforce' else 'would block'}: {fw.get('denied', 0)}"]
    if fw.get("prompts"):
        parts.append(f"prompts: {fw['prompts']} (answered {fw.get('answered', 0)}, "
                     f"timed out {fw.get('timeouts', 0)})")
    if fw.get("default_action") == "ask" and mode == "enforce":
        parts.append(f"bar: {'connected' if fw.get('clients') else 'not connected'}")
    if fw.get("rule_errors"):
        parts.append(f"rule errors: {len(fw['rule_errors'])}")
    if fw.get("lost"):
        parts.append(f"lost notifications: {fw['lost']}")
    return " ▏ ".join(parts)


class UI:
    def __init__(self, color: bool = True):
        self.color = color

    def c(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def stream_line(self, ev) -> str:
        stamp = time.strftime("%H:%M:%S", time.localtime(ev.ts))
        lvl = LEVEL_LABELS.get(ev.level, ev.level)
        line = (
            f"{stamp} {KIND_LABELS.get(ev.kind, ev.kind):<13} {lvl:<8} {ev.proto:<3} "
            f"{ev.laddr}:{ev.lport} → {ev.raddr}:{ev.rport} "
            f"[{DIR_LABELS.get(ev.direction, ev.direction)}] {ev.process}"
        )
        if ev.reasons:
            line += " — " + " · ".join(ev.reasons)
        return self.c(line, LEVEL_CODES.get(ev.level, "0"))

    def render_live(self, rows, recent, stats, width, interval,
                    is_root, footer=True, header_error=None, learning=False,
                    firewall=None) -> str:
        height = shutil.get_terminal_size((120, 30)).lines
        lines = []
        stamp = time.strftime("%a, %d %b %Y %H:%M:%S")
        title = (
            f"SSGUARD PRO ▏ {stamp} ▏ sockets: {stats['conns']} "
            f"▏ listeners: {stats['listeners']} ▏ inbound: {stats['inbound']} "
            f"▏ alerts this session: {stats['alerts']}"
        )
        lines.append(self.c(title, "1"))
        lines.append("─" * width)
        if header_error:
            lines.append(self.c(f"[!] {header_error}", "33"))
        if firewall:
            lines.append(self.c(firewall_line(firewall), "36" if not firewall.get("error") else "33"))
        if learning:
            lines.append(self.c(
                "🎓 learning mode – recording normal traffic (≈ = known pattern, ✓ = whitelisted)", "36"))
        if not is_root:
            lines.append(self.c(
                "ℹ  without root you only see your own processes – run with sudo to see everyone's",
                "2"))
        show_reasons = width >= 110
        if show_reasons:
            head = (f"{'PRO':<4} {'LOCAL':<21} {'REMOTE':<21} "
                    f"{'DIR':<10} {'PROCESS':<22} {'LEVEL':<12} REASONS")
        else:
            head = (f"{'PRO':<4} {'LOCAL':<21} {'REMOTE':<21} "
                    f"{'DIR':<10} {'PROCESS':<22} LEVEL")
        lines.append(self.c(head, "1"))

        max_rows = max(5, height - 12)
        for r in rows[:max_rows]:
            label = LEVEL_LABELS.get(r["level"], r["level"]) + (
                " ✓" if r["whitelisted"] else (" ≈" if r.get("known") else ""))
            code = ("32" if ((r["whitelisted"] or r.get("known")) and r["level"] == "INFO")
                    else LEVEL_CODES.get(r["level"], "0"))
            base = (f"{r['proto']:<4} {trunc(r['local'], 21):<21} {trunc(r['peer'], 21):<21} "
                    f"{DIR_LABELS.get(r['dir'], r['dir']):<10} "
                    f"{trunc(r['proc'], 22):<22} {label:<12} ")
            if show_reasons:
                base += trunc(r["reasons"], max(10, width - 93))
            lines.append(self.c(base, code))
        hidden = len(rows) - max_rows
        if hidden > 0:
            lines.append(self.c(f"… and {hidden} more (most suspicious on top)", "2"))

        lines.append("─" * width)
        lines.append(self.c("RECENT EVENTS", "1"))
        if recent:
            for ev in recent[-5:]:
                lines.append(" " + self.stream_line(ev))
        else:
            lines.append(self.c(" (quiet – no events)", "2"))
        if footer:
            lines.append("─" * width)
            lines.append(self.c(f"refresh every {interval:g}s ▏ Ctrl+C = quit", "2"))
        return "\n".join(lines)

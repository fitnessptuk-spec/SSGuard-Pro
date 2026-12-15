"""Events emitted by SSGuard Pro.

Event kinds:
  NEW            – a new connection (info, or an alert when score >= threshold)
  CLOSED         – a tracked connection went away
  NEW_LISTEN     – a new listening port
  LISTEN_CLOSED  – a listener went away
  ALERT          – an event scoring >= alert_threshold (notifications/hook)
  WOULD_ASK      – firewall shadow mode: the first flow from a program to a
                   destination; the firewall would have asked about it
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field


@dataclass
class Event:
    ts: float
    kind: str
    level: str = "INFO"
    score: int = 0
    proto: str = ""
    state: str = ""
    laddr: str = ""
    lport: int = 0
    raddr: str = ""
    rport: int = 0
    direction: str = ""
    process: str = ""
    reasons: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    breakdown: list = field(default_factory=list)   # [code, points, reason]
    peer_info: dict = field(default_factory=dict)   # intel.Intel.peer()
    proc_info: dict = field(default_factory=dict)   # intel.Intel.process()
    fw: dict = field(default_factory=dict)          # firewall: method, identify_ms, uid

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.ts))
        return d

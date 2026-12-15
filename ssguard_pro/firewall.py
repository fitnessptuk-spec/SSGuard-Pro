"""The application firewall: nftables + NFQUEUE, shadow and enforce modes.

nftables sends the first packet of every new outbound TCP/UDP flow to our
NFQUEUE. The firewall thread works out the program behind it, checks the rules
(rules.py) and answers:

* shadow  – always accept; record what the rules (or the default) would do;
* enforce – accept, or deny: the packet goes back through the chain with
            DENY_MARK and the table rejects it (TCP reset / ICMP), so the program
            gets "connection refused" at once instead of a two-minute timeout.

Fail-open (the default):
* `queue … bypass`: no daemon listening → the kernel lets packets through;
* the queue is bound with FAIL_OPEN: a full queue lets packets through;
* a verdict is always sent, whatever identification does;
* if the thread dies, the table is deleted and monitoring goes on.

fail_closed (enforce only) turns all four around: no bypass, a full queue
drops, errors deny, and a dead thread stops the daemon with an error while the
table stays – new connections fail until systemd has restarted it. A clean
stop always removes the table.
"""
from __future__ import annotations

import errno
import math
import os
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path

from .intel import _unit
from .nfqueue import NF_ACCEPT, NF_DROP, NF_REPEAT, NfQueue
from .rules import Decision, decide, dir_signature, load_rules
from .snapshot import Process, enrich_process
from .sockdiag import SockDiag, SocketOwners, proc_net_lookup

TABLE = "ssguard_pro"
SERVICE = "ssguard-pro.service"
# packet mark for "deny": an exact value, so marks other tools set (VPNs use
# single bits) never collide with it
DENY_MARK = 0x55A9D000
MODES = ("off", "shadow", "enforce")


def own_service_cgroup(text: str | None = None) -> str | None:
    """Our cgroup v2 path when we run as the systemd service, else None.

    Only a cgroup of our own is excluded from the queue: run from a terminal,
    the cgroup is the whole session and excluding it would hide everything.
    """
    if text is None:
        try:
            text = Path("/proc/self/cgroup").read_text()
        except OSError:
            return None
    for line in text.splitlines():
        if line.startswith("0::"):
            path = line[3:].strip().strip("/")
            if path.split("/")[-1] == SERVICE:
                return path
    return None


def ruleset(queue: int, own_cgroup: str | None = None, fail_closed: bool = False) -> str:
    """The nftables table. Declaring then deleting it first makes a reload atomic."""
    exclude = ""
    if own_cgroup:
        level = len(own_cgroup.split("/"))
        exclude = f'    socket cgroupv2 level {level} "{own_cgroup}" accept\n'
    queue_stmt = f"queue to {queue}" if fail_closed else f"queue flags bypass to {queue}"
    return (
        f"table inet {TABLE}\n"
        f"delete table inet {TABLE}\n"
        f"table inet {TABLE} {{\n"
        f"  chain output {{\n"
        f"    type filter hook output priority filter; policy accept;\n"
        f'    oifname "lo" accept\n'
        f"{exclude}"
        f"    meta mark {DENY_MARK:#x} meta l4proto tcp reject with tcp reset\n"
        f"    meta mark {DENY_MARK:#x} reject with icmpx admin-prohibited\n"
        f"    ct state new meta l4proto {{ tcp, udp }} {queue_stmt}\n"
        f"  }}\n"
        f"}}\n"
    )


def _nft() -> str:
    return shutil.which("nft") or "/usr/sbin/nft"


def nft_apply(text: str) -> None:
    res = subprocess.run([_nft(), "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip().splitlines()
        raise RuntimeError(f"nft failed: {msg[0] if msg else res.returncode}")


def nft_remove() -> None:
    try:
        subprocess.run([_nft(), "delete", "table", "inet", TABLE],
                       capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass


@dataclass
class Flow:
    """One new outbound flow, as the firewall saw it."""
    ts: float
    proto: str
    saddr: str
    sport: int
    daddr: str
    dport: int
    uid: int | None = None
    pid: int | None = None
    process: Process | None = None
    method: str = ""          # diag | proc-net | socket-only | uid-only | none
    identify_ms: float = 0.0
    unit: str = ""            # systemd unit or scope of the process
    first: bool = True        # first flow with this decision (action + rule) to this destination
    decision: Decision | None = None
    extra: dict = field(default_factory=dict)

    @property
    def exe(self) -> str:
        return self.process.exe if self.process else ""

    @property
    def app_key(self) -> str:
        if self.process and self.process.exe:
            return self.process.exe
        return f"uid:{self.uid}" if self.uid is not None else "?"


class Identifier:
    """Packet → (pid, uid, method). Not thread-safe: one per firewall thread."""

    def __init__(self, proc_root: str = "/proc"):
        self.diag = SockDiag()
        self.owners = SocketOwners(proc_root)
        self.proc_root = proc_root

    def socket_of(self, p):
        if p.proto == "tcp":
            hit = self.diag.lookup("tcp", p.family, p.saddr, p.sport, p.daddr, p.dport)
        elif p.proto == "udp":
            # udp_diag looks sockets up with the addresses the other way round
            hit = (self.diag.lookup("udp", p.family, p.daddr, p.dport, p.saddr, p.sport)
                   or self.diag.lookup("udp", p.family, p.saddr, p.sport, p.daddr, p.dport))
        else:
            return None, ""
        if hit:
            return hit, "diag"
        hit = proc_net_lookup(p.proto, p.saddr, p.sport, p.daddr, p.dport, self.proc_root)
        return (hit, "proc-net") if hit else (None, "")

    def identify(self, q) -> Flow:
        p = q.packet
        t0 = time.perf_counter()
        flow = Flow(ts=time.time(), proto=p.proto, saddr=p.saddr, sport=p.sport,
                    daddr=p.daddr, dport=p.dport, uid=q.uid)
        hit, method = self.socket_of(p)
        if hit:
            inode, uid = hit
            flow.uid = uid if flow.uid is None else flow.uid
            pid = self.owners.find(inode, flow.uid)
            if pid is not None:
                flow.pid = pid
                flow.process = enrich_process(pid, _comm(self.proc_root, pid))
                flow.unit = _unit(pid) if self.proc_root == "/proc" else ""
                flow.method = method
        if flow.pid is None:
            # socket-only: the socket was there but its process had already exited
            # (typically a one-shot UDP sender)
            flow.method = "socket-only" if hit else ("uid-only" if flow.uid is not None else "none")
        flow.identify_ms = (time.perf_counter() - t0) * 1000
        return flow

    def close(self) -> None:
        self.diag.close()


def _comm(root: str, pid: int) -> str:
    try:
        return Path(f"{root}/{pid}/comm").read_text().strip()
    except OSError:
        return ""


class FirewallStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.flows = 0
        self.methods = Counter()
        self.lat = deque(maxlen=2000)
        self.would_ask = 0      # no rule matched (the default applied): a prompt in phase 3
        self.allowed = 0
        self.denied = 0         # denied (enforce) or would be denied (shadow)
        self.by_rule = Counter()
        self.lost = 0           # ENOBUFS: notifications the kernel dropped
        self.unparsed = 0

    def add(self, flow: Flow) -> None:
        with self.lock:
            self.flows += 1
            self.methods[flow.method] += 1
            self.lat.append(flow.identify_ms)
            d = flow.decision
            if d is not None:
                if d.action == "deny":
                    self.denied += 1
                else:
                    self.allowed += 1
                if d.rule is None:
                    if flow.first:
                        self.would_ask += 1
                else:
                    self.by_rule[d.rule.id] += 1

    def snapshot(self) -> dict:
        with self.lock:
            lat = sorted(self.lat)
            n = self.flows
            ident = self.methods["diag"] + self.methods["proc-net"]
            return {
                "flows": n,
                "identified": ident,
                "identified_pct": round(100 * ident / n, 1) if n else None,
                "methods": dict(self.methods),
                "would_ask": self.would_ask,
                "allowed": self.allowed,
                "denied": self.denied,
                "by_rule": dict(self.by_rule.most_common(20)),
                "lat_avg_ms": round(sum(lat) / len(lat), 2) if lat else None,
                "lat_p95_ms": round(lat[math.ceil(len(lat) * 0.95) - 1], 2) if lat else None,
                "lat_max_ms": round(lat[-1], 2) if lat else None,
                "lost": self.lost,
                "unparsed": self.unparsed,
            }


class Firewall:
    """Runs the queue in a thread; the watcher drains flows and reloads rules from its loop."""

    def __init__(self, queue: int = 4242, mode: str = "shadow", default_action: str = "allow",
                 fail_closed: bool = False, rules_dir: str = "", proc_root: str = "/proc",
                 seen_size: int = 8192):
        if mode not in ("shadow", "enforce"):
            raise ValueError(f"firewall mode {mode!r}")
        self.queue_num = queue
        self.mode = mode
        self.default_action = default_action
        self.fail_closed = fail_closed and mode == "enforce"
        self.rules_dir = rules_dir
        self.rules = []
        self.rule_errors = []
        self._rules_sig = object()
        self.proc_root = proc_root
        self.stats = FirewallStats()
        self.error = None
        self.fatal = False                    # fail_closed and the thread died: stop the daemon
        self.active = False
        self._flows = deque(maxlen=5000)
        self._seen = OrderedDict()            # (app, daddr, dport, proto, decision) → first ts
        self._seen_size = seen_size
        self._stop = threading.Event()
        self._thread = None
        self._q = None
        self._ident = None
        self._recent_keys = OrderedDict()     # SYN retransmits of a flow: counted once

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    @property
    def fallback_verdict(self) -> int:
        """What a packet gets when something goes wrong."""
        return NF_DROP if self.fail_closed else NF_ACCEPT

    # ---------- rules ----------
    def reload_rules(self, force: bool = False) -> bool:
        """Re-read rules.d when it changed; True when the rules were reloaded."""
        if not self.rules_dir:
            return False
        sig = dir_signature(self.rules_dir)
        if not force and sig == self._rules_sig:
            return False
        self._rules_sig = sig
        rules, errors = load_rules(self.rules_dir)
        self.rules = rules                    # one assignment: the thread sees old or new, never half
        self.rule_errors = errors
        return True

    def decide(self, flow: Flow) -> Decision:
        return decide(self.rules, flow, self.default_action)

    # ---------- life cycle ----------
    def start(self) -> None:
        """Bind the queue, then install the table: never a rule without a listener."""
        self.reload_rules(force=True)
        self._q = NfQueue(self.queue_num, fail_open=not self.fail_closed)
        try:
            self._ident = Identifier(self.proc_root)
            nft_apply(ruleset(self.queue_num, own_service_cgroup(), self.fail_closed))
        except BaseException:
            self._q.close()
            if self._ident:
                self._ident.close()
            raise
        self.active = True
        self._thread = threading.Thread(target=self._loop, name="ssguard-pro-fw", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Delete the table first, then stop reading: never a rule without a listener.

        After a fatal error in fail_closed mode the table stays: the daemon exits
        with an error and the service's cleanup leaves it for the restart.
        """
        if self._thread is None:
            return
        if not self.fatal:
            nft_remove()
        self._stop.set()
        self._thread.join(timeout=3)
        self.active = False

    # ---------- the thread ----------
    def _verdict_for(self, q):
        """(verdict, mark, flow) for one queued packet. May raise: the caller falls back."""
        if q.packet is None or q.packet.proto not in ("tcp", "udp"):
            return NF_ACCEPT, None, None
        flow = self._ident.identify(q)
        flow.decision = self.decide(flow)
        if self.enforcing and flow.decision.action == "deny":
            return NF_REPEAT, DENY_MARK, flow
        return NF_ACCEPT, None, flow

    def _loop(self) -> None:
        recover = False
        try:
            while not self._stop.is_set():
                try:
                    batch = self._q.receive()
                except TimeoutError:
                    continue
                except OSError as e:
                    if e.errno == errno.ENOBUFS:
                        with self.stats.lock:
                            self.stats.lost += 1
                        recover = True       # some packets wait for a verdict we never saw
                        continue
                    raise
                for q in batch:
                    verdict, mark, flow = self.fallback_verdict, None, None
                    try:
                        verdict, mark, flow = self._verdict_for(q)
                    except Exception as e:   # a packet is never left waiting because of us
                        self.error = f"identify: {e!r}"
                    finally:
                        if recover and q.packet_id > 0:
                            # packets we never heard of (ENOBUFS): the fallback for all of them
                            self._q.verdict(q.packet_id - 1, self.fallback_verdict, batch=True)
                        recover = False
                        self._q.verdict(q.packet_id, verdict, mark=mark)
                    if flow is None:
                        with self.stats.lock:
                            self.stats.unparsed += 1
                        continue
                    self._record(flow)
        except Exception as e:
            self.error = f"firewall thread stopped: {e!r}"
            if self.fail_closed:
                self.fatal = True
                print(f"[!] SSGuard Pro: {self.error} – fail_closed: new connections are blocked "
                      f"until the service restarts", file=sys.stderr)
            else:
                print(f"[!] SSGuard Pro: {self.error} – removing the table, traffic flows freely",
                      file=sys.stderr)
        finally:
            if not self.fatal:
                nft_remove()
            self.active = False
            self._q.close()
            self._ident.close()

    def _record(self, flow: Flow) -> None:
        # a retransmitted SYN of the same flow within a few seconds is the same flow
        now = time.monotonic()
        k = (flow.proto, flow.saddr, flow.sport, flow.daddr, flow.dport)
        last = self._recent_keys.get(k)
        self._recent_keys[k] = now
        self._recent_keys.move_to_end(k)
        while len(self._recent_keys) > 4096:
            self._recent_keys.popitem(last=False)
        if last is not None and now - last < 30:
            return
        # a new decision (another rule, or none) for the same destination is news
        d = flow.decision
        key = (flow.app_key, flow.daddr, flow.dport, flow.proto,
               (d.action, d.source) if d else None)
        flow.first = key not in self._seen
        self._seen[key] = flow.ts
        self._seen.move_to_end(key)
        while len(self._seen) > self._seen_size:
            self._seen.popitem(last=False)
        self.stats.add(flow)
        self._flows.append(flow)

    # ---------- for the watcher ----------
    def drain(self) -> list:
        out = []
        while True:
            try:
                out.append(self._flows.popleft())
            except IndexError:
                return out

    def state(self) -> dict:
        s = self.stats.snapshot()
        now = time.time()
        s.update({"mode": self.mode, "queue": self.queue_num, "active": self.active,
                  "default_action": self.default_action, "fail_closed": self.fail_closed,
                  "rules": sum(1 for r in self.rules if not r.expired(now)),
                  "rule_errors": self.rule_errors[:10],
                  "error": self.error})
        return s


def start_firewall(cfg):
    """Start the firewall the config asks for; on failure print why and return None."""
    if cfg.firewall not in ("shadow", "enforce"):
        return None
    if os.geteuid() != 0:
        print("[!] SSGuard Pro: the firewall needs root (CAP_NET_ADMIN) – running without it",
              file=sys.stderr)
        return None
    fw = Firewall(cfg.firewall_queue, mode=cfg.firewall, default_action=cfg.firewall_default,
                  fail_closed=cfg.firewall_fail_closed, rules_dir=cfg.rules_dir)
    try:
        fw.start()
    except Exception as e:
        print(f"[!] SSGuard Pro: cannot start the firewall ({e}) – running without it",
              file=sys.stderr)
        return None
    for err in fw.rule_errors:
        print(f"[!] SSGuard Pro rules: {err}", file=sys.stderr)
    return fw


def cleanup_after_stop(cfg, service_result: str | None = None) -> str:
    """For the service's ExecStopPost: remove the table – unless fail_closed asks to
    keep new connections blocked after a crash until the service is back."""
    result = service_result if service_result is not None else os.environ.get("SERVICE_RESULT", "success")
    if cfg.firewall == "enforce" and cfg.firewall_fail_closed and result != "success":
        return (f"kept the firewall table (fail_closed, service result: {result}) – new connections "
                f"stay blocked until SSGuard Pro is back; to open now: sudo nft delete table inet {TABLE}")
    nft_remove()
    return "removed the firewall table"

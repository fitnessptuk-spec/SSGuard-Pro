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
import ipaddress
import math
import queue as queue_mod
import os
import shutil
import subprocess
import sys
import threading
import time
import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from types import SimpleNamespace
from pathlib import Path

from . import __version__
from .intel import _unit
from .nfqueue import NF_ACCEPT, NF_DROP, NF_REPEAT, NfQueue
from .dns import DnsListener, DnsMap, clean_name
from .rules import (LOCAL_FILE, Decision, RuleError, add_rule, decide, delete_rule, dir_signature, has_backup,
                    load_rules, new_id, parse_rule, replace_rule, reset_local, restore_local, update_rule)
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


def ruleset(queue: int, own_cgroup: str | None = None, fail_closed: bool = False,
            dns_group: int | None = None) -> str:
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
        + (
            # DNS answers, copied to us (NFLOG) for host-name rules – passively, nothing waits
            f"  chain input {{\n"
            f"    type filter hook input priority filter; policy accept;\n"
            f"    udp sport 53 log group {dns_group}\n"
            f"  }}\n" if dns_group is not None else ""
        )
        + f"}}\n"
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
    names: tuple = ()         # what DNS answered for daddr (dns.py), newest first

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
        self.would_ask = 0      # first flows with no rule (a prompt, or one in a dry run)
        self.allowed = 0
        self.denied = 0         # denied (enforce) or would be denied (shadow)
        self.by_rule = Counter()
        self.prompts = 0        # prompts shown
        self.answered = 0
        self.timeouts = 0
        self.lost = 0           # notifications the kernel dropped (ENOBUFS / gaps in packet ids)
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
                if d.rule is not None:
                    self.by_rule[d.rule.id] += 1
                elif not d.how and flow.first:
                    self.would_ask += 1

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
                "prompts": self.prompts,
                "answered": self.answered,
                "timeouts": self.timeouts,
                "lat_avg_ms": round(sum(lat) / len(lat), 2) if lat else None,
                "lat_p95_ms": round(lat[math.ceil(len(lat) * 0.95) - 1], 2) if lat else None,
                "lat_max_ms": round(lat[-1], 2) if lat else None,
                "lost": self.lost,
                "unparsed": self.unparsed,
            }


@dataclass
class Prompt:
    """A connection held in the kernel until someone answers (or it times out)."""
    id: str
    key: tuple                 # (app, daddr, dport, proto): later packets of it wait here too
    flow: Flow
    packets: list
    created: float
    expires: float
    info: dict = field(default_factory=dict)


SCOPES = ("once", "session", "forever")
TARGETS = ("destination", "host", "port", "anywhere")
MAX_PROMPTS = 50
MAX_HELD_PER_PROMPT = 256
MAX_SESSION_RULES = 1000
# "wait" on a prompt: the question stays open this long (the kernel holds the packets)
MAX_HOLD = 600.0
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:\\-]{1,256}$")


# A program we could not name (only its user) is every program of that user: an answer
# for it may name this address (or host), never a port or anywhere – one click on
# "anywhere" would silence every prompt of every program that user runs.
NARROW_TARGETS = ("destination", "host")


def targets_for(flow) -> tuple:
    return TARGETS if (flow.exe or flow.unit) else NARROW_TARGETS


def rule_for_answer(flow: Flow, action: str, target: str, rule_id: str) -> dict:
    """The rule an answer creates: this program → this destination / port / anywhere."""
    if flow.exe:
        app = {"exe": flow.exe}
    elif flow.unit:
        app = {"unit": flow.unit}
    elif flow.uid is not None:
        app = {"user": flow.uid}
    else:
        app = "any"
    rule = {"id": rule_id, "action": action, "app": app}
    if target not in targets_for(flow):
        target = "destination"
    if target == "host" and flow.names:
        rule["dest"] = {"host": flow.names[0], "port": flow.dport, "proto": flow.proto}
    elif target in ("destination", "host"):      # no name known: this address
        rule["dest"] = {"ip": flow.daddr, "port": flow.dport, "proto": flow.proto}
    elif target == "port":
        rule["dest"] = {"port": flow.dport, "proto": flow.proto}
    return rule


def rule_from_request(msg: dict) -> dict:
    """A set-rule message → a raw rule. Only the shapes the console sends are accepted:
    one program (exact path, unit or uid) and this address+port / this port / anywhere."""
    action, target = msg.get("action"), msg.get("target", "destination")
    if action not in ("allow", "deny"):
        raise ValueError("action must be allow or deny")
    if target not in TARGETS:
        raise ValueError("target must be destination, port or anywhere")
    app = msg.get("app")
    if not isinstance(app, dict) or len(app) != 1:
        raise ValueError("app needs exactly one of exe, unit, user")
    (key, val), = app.items()
    if key == "exe":
        if not isinstance(val, str) or not val.startswith("/") or len(val) > 4096 \
                or any(c in val for c in "*?[\x00\n"):
            raise ValueError("exe must be an absolute path, without wildcards")
    elif key == "unit":
        if not isinstance(val, str) or not _UNIT_RE.match(val):
            raise ValueError("bad unit name")
    elif key == "user":
        if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val < 2 ** 32:
            raise ValueError("user must be a uid")
    else:
        raise ValueError("app needs exactly one of exe, unit, user")
    rule = {"id": new_id(), "action": action, "app": {key: val}}
    if key == "user" and target not in NARROW_TARGETS:
        raise ValueError("a rule for a whole user must name an address or host")
    if target != "anywhere":
        port, proto = msg.get("port"), msg.get("proto")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be 1-65535")
        if proto not in ("tcp", "udp"):
            raise ValueError("proto must be tcp or udp")
        dest = {"port": port, "proto": proto}
        if target == "host":
            host = msg.get("host")
            name = clean_name(host) if isinstance(host, str) else ""
            if not name:
                raise ValueError("host must be a host name")
            dest = {"host": name, **dest}
        elif target == "destination":
            try:
                dest = {"ip": str(ipaddress.ip_address(msg.get("ip"))), **dest}
            except ValueError:
                raise ValueError("ip must be an IP address") from None
        rule["dest"] = dest
    note = msg.get("note")
    if isinstance(note, str) and note:
        rule["note"] = note[:200]
    return rule


class Firewall:
    """Runs the queue in a thread; the watcher drains flows and reloads rules from its loop."""

    def __init__(self, queue: int = 4242, mode: str = "shadow", default_action: str = "allow",
                 fail_closed: bool = False, rules_dir: str = "", proc_root: str = "/proc",
                 seen_size: int = 8192, ask_timeout: float = 60.0, ask_fallback: str = "allow",
                 timeout_action: str = "deny", intel=None, dns: bool = True):
        if mode not in ("shadow", "enforce"):
            raise ValueError(f"firewall mode {mode!r}")
        self.queue_num = queue
        self.mode = mode
        self.default_action = default_action
        self.fail_closed = fail_closed and mode == "enforce"
        self.rules_dir = rules_dir
        self.rules = []
        self.session_rules = []               # answers "until restart"
        self.rule_errors = []
        self._rules_sig = object()
        self.proc_root = proc_root
        self.ask_timeout = ask_timeout
        self.ask_fallback = ask_fallback
        self.timeout_action = timeout_action
        self.intel = intel                    # for prompts: geo/ASN and program details (own instance)
        self.control = None                   # control.ControlServer: prompts go out through it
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
        self._last_id = 0                     # packet ids are sequential: a gap = lost notifications
        self._plock = threading.Lock()
        self._pending = OrderedDict()         # prompt id → Prompt
        self._by_key = {}                     # key → Prompt
        self._answers = queue_mod.SimpleQueue()
        self._seq = 0
        self._session_backup = []             # answers "until restart" that reset-rules took away
        self.dns_wanted = dns
        self.dns_map = DnsMap()
        self._dns = None                      # DnsListener while names are learned
        self.dns_error = ""

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    @property
    def asking(self) -> bool:
        return self.enforcing and self.default_action == "ask"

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
        return decide(self.rules + self.session_rules, flow, self.default_action)

    # ---------- life cycle ----------
    def start(self) -> None:
        """Bind the queue, then install the table: never a rule without a listener."""
        self.reload_rules(force=True)
        self._q = NfQueue(self.queue_num, fail_open=not self.fail_closed)
        try:
            self._ident = Identifier(self.proc_root)
            self._start_dns()
            try:
                nft_apply(ruleset(self.queue_num, own_service_cgroup(), self.fail_closed,
                                  self.queue_num if self._dns else None))
            except RuntimeError as e:
                if self._dns is None:
                    raise
                # names are a nicety: without the log chain the firewall still works
                self._stop_dns(f"nftables refused the DNS log rule ({e})")
                nft_apply(ruleset(self.queue_num, own_service_cgroup(), self.fail_closed))
        except BaseException:
            self._q.close()
            if self._ident:
                self._ident.close()
            self._stop_dns("")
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
        self._stop_dns("")
        if self.control is not None:
            self.control.close()

    # ---------- names (dns.py) ----------
    def _start_dns(self) -> None:
        if not self.dns_wanted:
            return
        try:
            self._dns = DnsListener(self.queue_num, self.dns_map)
            self._dns.start()
        except OSError as e:
            self._dns = None
            self.dns_error = f"no DNS names: {e}"
            print(f"[!] SSGuard Pro: {self.dns_error} – host rules will not match", file=sys.stderr)

    def _stop_dns(self, why: str) -> None:
        if self._dns is not None:
            self._dns.close()
            self._dns = None
        if why:
            self.dns_error = why
            print(f"[!] SSGuard Pro: {why} – host rules will not match", file=sys.stderr)

    def names_for(self, addr: str, wait: bool = False) -> tuple:
        """What DNS answered for addr. With host rules about, wait a moment for an answer
        still on its way (the program got it a hair before we did)."""
        if self._dns is None:
            return ()
        names = self.dns_map.names(addr)
        if not names and wait and any(r.hosts for r in self.rules + self.session_rules):
            names = self.dns_map.wait_names(addr, 0.05)
        return names

    # ---------- the thread ----------
    def _verdict_for(self, q):
        """(verdict, mark, flow) for one queued packet; verdict None = hold it for a prompt.

        May raise: the caller falls back.
        """
        if q.packet is None or q.packet.proto not in ("tcp", "udp"):
            return NF_ACCEPT, None, None
        flow = self._ident.identify(q)
        flow.names = self.names_for(flow.daddr, wait=True)
        d = self.decide(flow)
        if d.action == "ask" and self.enforcing:
            if self.control is not None and self.control.clients > 0:
                return None, None, flow
            d = Decision(self.ask_fallback, how="no-client")
        flow.decision = d
        if self.enforcing and d.action == "deny":
            return NF_REPEAT, DENY_MARK, flow
        return NF_ACCEPT, None, flow

    def _send(self, packet_id: int, action: str) -> None:
        if action == "deny":
            self._q.verdict(packet_id, NF_REPEAT, mark=DENY_MARK)
        elif action == "allow":
            self._q.verdict(packet_id, NF_ACCEPT)
        else:
            self._q.verdict(packet_id, self.fallback_verdict)

    def _fill_gap(self, packet_id: int) -> None:
        """Packets between the last id we saw and this one never reached us: release them.

        Per id, never as a batch – a batch would also release the packets held for prompts.
        """
        gap = packet_id - self._last_id - 1
        if self._last_id and 0 < gap:
            with self.stats.lock:
                self.stats.lost += gap
            for pid in range(max(self._last_id + 1, packet_id - 65536), packet_id):
                self._q.verdict(pid, self.fallback_verdict)
        self._last_id = max(self._last_id, packet_id)

    def _loop(self) -> None:
        try:
            while not self._stop.is_set():
                self._service_prompts()
                self._q.sock.settimeout(0.1 if self._pending else 0.5)
                try:
                    batch = self._q.receive()
                except TimeoutError:
                    continue
                except OSError as e:
                    if e.errno == errno.ENOBUFS:
                        continue              # the next packet id shows the gap; _fill_gap releases it
                    raise
                for q in batch:
                    verdict, mark, flow = self.fallback_verdict, None, None
                    held = False
                    try:
                        self._fill_gap(q.packet_id)
                        verdict, mark, flow = self._verdict_for(q)
                        if verdict is None:
                            held = self._hold(q, flow)
                            if not held:      # too many prompts open: the fallback decides
                                flow.decision = Decision(self.ask_fallback, how="no-client")
                                verdict = NF_REPEAT if self.ask_fallback == "deny" else NF_ACCEPT
                                mark = DENY_MARK if self.ask_fallback == "deny" else None
                    except Exception as e:   # a packet is never left waiting because of us
                        self.error = f"identify: {e!r}"
                        verdict, mark = self.fallback_verdict, None
                    finally:
                        if not held:
                            self._q.verdict(q.packet_id, verdict if verdict is not None else self.fallback_verdict,
                                            mark=mark)
                    if held:
                        continue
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
            # whatever still waits for an answer: the table is going away (or, fatal, stays shut)
            try:
                for p in list(self._pending.values()):
                    for pid in p.packets:
                        self._q.verdict(pid, self.fallback_verdict)
            except OSError:
                pass
            with self._plock:
                self._pending.clear()
                self._by_key.clear()
            if not self.fatal:
                nft_remove()
            self.active = False
            self._q.close()
            self._ident.close()

    # ---------- prompts ----------
    def _hold(self, q, flow: Flow) -> bool:
        """Keep the packet for a prompt. False when there is no room for another one."""
        key = (flow.app_key, flow.daddr, flow.dport, flow.proto)
        with self._plock:
            p = self._by_key.get(key)
            if p is not None:
                if len(p.packets) >= MAX_HELD_PER_PROMPT:
                    return False
                p.packets.append(q.packet_id)
                return True
            if len(self._pending) >= MAX_PROMPTS:
                return False
            self._seq += 1
            now = time.time()
            p = Prompt(id=f"p{self._seq}", key=key, flow=flow, packets=[q.packet_id],
                       created=now, expires=now + self.ask_timeout)
            self._pending[p.id] = p
            self._by_key[key] = p
        try:
            p.info = self._prompt_info(p)
        except Exception as e:                 # the prompt still goes out, with less detail
            self.error = f"prompt details: {e!r}"
            p.info = self._prompt_info(p, enrich=False)
        with self.stats.lock:
            self.stats.prompts += 1
        if self.control is not None:
            self.control.broadcast({"type": "prompt", "prompt": p.info})
        return True

    def _prompt_info(self, p: Prompt, enrich: bool = True) -> dict:
        f = p.flow
        app = {"uid": f.uid, "unit": f.unit, "method": f.method}
        if f.process is not None:
            app.update({"pid": f.process.pid, "name": f.process.name, "exe": f.process.exe,
                        "user": f.process.user})
            if enrich and self.intel is not None:
                info = self.intel.process(f.process, True)
                for k in ("cmdline", "parents", "started", "package", "deleted"):
                    if k in info:
                        app[k] = info[k]
        peer = {}
        if enrich and self.intel is not None:
            peer = self.intel.peer(f.daddr, f.dport, f.proto)
        return {"id": p.id, "ts": round(p.created, 3), "expires": round(p.expires, 3),
                "timeout": self.ask_timeout, "proto": f.proto, "daddr": f.daddr, "dport": f.dport,
                "app": app, "peer": peer, "names": list(f.names[:5]),
                "scopes": list(SCOPES), "targets": list(targets_for(f)),
                "app_known": bool(f.exe or f.unit)}

    def pending_prompts(self) -> list:
        with self._plock:
            return [p.info for p in self._pending.values()]

    def answer(self, peer: dict, msg: dict):
        """From the control thread: check the message, queue it for the firewall thread."""
        pid = msg.get("id")
        action, scope, target = msg.get("action"), msg.get("scope", "once"), msg.get("target", "destination")
        if not isinstance(pid, str) or action not in ("allow", "deny") or scope not in SCOPES \
                or target not in TARGETS:
            return {"type": "error", "id": pid if isinstance(pid, str) else None,
                    "error": "verdict needs id, action allow|deny, scope once|session|forever, "
                             "target destination|port|anywhere"}
        with self._plock:
            p = self._pending.get(pid)
        if p is None:
            return {"type": "error", "id": pid, "error": "no such prompt (answered or timed out)"}
        if target not in targets_for(p.flow):
            return {"type": "error", "id": pid,
                    "error": "the program is not known – a rule can name this address only"}
        self._answers.put(("verdict", pid, action, scope, target, peer))
        return None

    def hold(self, peer: dict, msg: dict):
        """Stop a prompt's countdown: the question waits (up to MAX_HOLD) for an answer."""
        pid = msg.get("id")
        with self._plock:
            p = self._pending.get(pid) if isinstance(pid, str) else None
            if p is not None:
                p.expires = max(p.expires, time.time() + MAX_HOLD)
                p.info = dict(p.info, expires=round(p.expires, 3), held=True)
                info = p.info
        if p is None:
            return {"type": "error", "id": pid if isinstance(pid, str) else None,
                    "error": "no such prompt (answered or timed out)"}
        print(f"[i] SSGuard Pro: prompt {pid} waits for an answer – by uid {peer.get('uid')} "
              f"pid {peer.get('pid')}", file=sys.stderr)
        if self.control is not None:
            self.control.broadcast({"type": "prompt", "prompt": info})
        return None

    def set_rule(self, peer: dict, msg: dict):
        """From the console: allow or block a program → destination from now on (a rule in
        50-local.json that replaces the local rule for exactly that program and destination)."""
        try:
            raw = rule_from_request(msg)
        except ValueError as e:
            return {"type": "error", "error": f"set-rule: {e}"}
        if not self.rules_dir:
            return {"type": "error", "error": "set-rule: the firewall has no rules directory"}
        raw["created"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        raw["by"] = f"uid {peer.get('uid')}"
        self._answers.put(("set-rule", raw, peer))
        return None

    def _service_prompts(self) -> None:
        while True:
            try:
                task = self._answers.get_nowait()
            except queue_mod.Empty:
                break
            if task[0] == "verdict":
                self._apply_answer(*task[1:])
            elif task[0] == "set-rule":
                self._apply_set_rule(*task[1:])
            elif task[0] in ("reset-rules", "restore-rules"):
                self._apply_reset(task[0], task[1])
            elif task[0] == "delete-rule":
                self._apply_change("delete-rule", task[1], task[2])
            elif task[0] == "update-rule":
                self._apply_change("update-rule", task[1], task[4], action=task[2], note=task[3])
        if self._pending:
            now = time.time()
            for p in list(self._pending.values()):
                if p.expires <= now:
                    with self.stats.lock:
                        self.stats.timeouts += 1
                    self._resolve(p, Decision(self.timeout_action, how="timeout"))

    def _apply_answer(self, pid, action, scope, target, peer) -> None:
        with self._plock:
            p = self._pending.get(pid)
        if p is None:
            return
        rule = None
        if scope != "once":
            raw = rule_for_answer(p.flow, action, target, new_id())
            raw["created"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            raw["by"] = f"uid {peer.get('uid')}"
            try:
                if scope == "forever" and self.rules_dir:
                    rule = add_rule(self.rules_dir, raw)
                    self.reload_rules(force=True)
                else:
                    raise RuleError("session")
            except (OSError, RuleError) as e:
                if scope == "forever":
                    print(f"[!] SSGuard Pro: cannot save the rule ({e}) – it holds until restart",
                          file=sys.stderr)
                    if self.control is not None:
                        self.control.broadcast({"type": "error", "id": pid,
                                                "error": f"could not save the rule: {e}"})
                rule = parse_rule(raw, "session")
                self.session_rules = (self.session_rules + [rule])[-MAX_SESSION_RULES:]
        print(f"[i] SSGuard Pro: prompt {pid} ({p.flow.app_key} → {p.flow.daddr}:{p.flow.dport}/"
              f"{p.flow.proto}): {action}, {scope}, {target} – by uid {peer.get('uid')} pid {peer.get('pid')}",
              file=sys.stderr)
        with self.stats.lock:
            self.stats.answered += 1
        self._resolve(p, Decision(action, rule, how="user", scope=scope))
        if rule is not None:
            self._settle_pending()

    def _settle_pending(self) -> None:
        """A new rule may answer open prompts too (e.g. "anywhere" for this program)."""
        for other in list(self._pending.values()):
            d = self.decide(other.flow)
            if d.action in ("allow", "deny") and d.rule is not None:
                self._resolve(other, d)

    # ---------- rules from the console ----------
    MAX_LISTED = 500

    def list_rules(self) -> dict:
        """Every rule in force, for the console: files first, then the answers "until restart"."""
        now = time.time()
        out = []
        for r, kind in [(r, "file") for r in self.rules] + [(r, "session") for r in self.session_rules]:
            if len(out) >= self.MAX_LISTED:
                break
            raw = r.raw if isinstance(r.raw, dict) else {}
            out.append({"id": r.id, "action": r.action, "describe": r.describe(), "note": r.note,
                        "broad": r.broad,
                        "source": r.source if kind == "file" else "session",
                        "editable": kind == "session" or r.source == LOCAL_FILE,
                        "until": r.until, "expired": r.expired(now),
                        "created": raw.get("created", "") if isinstance(raw.get("created"), str) else "",
                        "by": raw.get("by", "") if isinstance(raw.get("by"), str) else ""})
        return {"type": "rules", "rules": out, "total": len(self.rules) + len(self.session_rules),
                "errors": self.rule_errors[:10],
                "restorable": bool(self._session_backup) or has_backup(self.rules_dir)}

    def change_rule(self, peer: dict, msg: dict):
        rid = msg.get("id")
        if not isinstance(rid, str) or not 0 < len(rid) <= 80:
            return {"type": "error", "error": "rule id needed"}
        if msg.get("type") == "update-rule":
            action, note = msg.get("action"), msg.get("note")
            if action is not None and action not in ("allow", "deny"):
                return {"type": "error", "error": "action must be allow or deny"}
            if note is not None and not isinstance(note, str):
                return {"type": "error", "error": "note must be text"}
            if action is None and note is None:
                return {"type": "error", "error": "nothing to change"}
            self._answers.put(("update-rule", rid, action, note[:200] if note else note, peer))
        else:
            self._answers.put(("delete-rule", rid, peer))
        return None

    def _apply_reset(self, kind: str, peer: dict) -> None:
        """reset-rules: your rules go (a copy is kept); restore-rules: they come back.
        The system rule files are never touched."""
        who = f"by uid {peer.get('uid')} pid {peer.get('pid')}"
        try:
            if kind == "reset-rules":
                count = reset_local(self.rules_dir) if self.rules_dir else 0
                if self.session_rules:
                    self._session_backup = list(self.session_rules)
                    count += len(self.session_rules)
                    self.session_rules = []
            else:
                count = restore_local(self.rules_dir) if has_backup(self.rules_dir) else 0
                if self._session_backup:
                    ids = {r.id for r in self.session_rules}
                    self.session_rules += [r for r in self._session_backup if r.id not in ids]
                    count += len(self._session_backup)
                    self._session_backup = []
                if not count:
                    raise RuleError("nothing to restore")
            self.reload_rules(force=True)
        except (OSError, RuleError) as e:
            if self.control is not None:
                self.control.broadcast({"type": "error", "error": f"{kind}: {e}"})
            return
        print(f"[i] SSGuard Pro: {kind}: {count} rule(s) – {who}", file=sys.stderr)
        if self.control is not None:
            self.control.broadcast({"type": "rules-reset" if kind == "reset-rules" else "rules-restored",
                                    "count": count})
            self.control.broadcast({"type": "rules-changed", "id": "", "change": kind.split("-")[0]})
        self._settle_pending()

    def _apply_change(self, kind: str, rid: str, peer: dict, action=None, note=None) -> None:
        who = f"by uid {peer.get('uid')} pid {peer.get('pid')}"
        session = [r for r in self.session_rules if r.id == rid]
        try:
            if session:
                if kind == "delete-rule":
                    self.session_rules = [r for r in self.session_rules if r.id != rid]
                else:
                    raw = dict(session[0].raw)
                    if action:
                        raw["action"] = action
                    if note is not None:
                        raw["note"] = note
                    new = parse_rule(raw, "session")
                    self.session_rules = [new if r.id == rid else r for r in self.session_rules]
            elif not self.rules_dir:
                raise RuleError("the firewall has no rules directory")
            elif kind == "delete-rule":
                delete_rule(self.rules_dir, rid, only=LOCAL_FILE)
                self.reload_rules(force=True)
            else:
                update_rule(self.rules_dir, rid, action, note)
                self.reload_rules(force=True)
        except (OSError, RuleError) as e:
            if self.control is not None:
                self.control.broadcast({"type": "error", "error": f"rule {rid}: {e}"})
            return
        print(f"[i] SSGuard Pro: rule {rid}: {kind.split('-')[0]}"
              f"{' → ' + action if action else ''} – {who}", file=sys.stderr)
        if self.control is not None:
            self.control.broadcast({"type": "rules-changed", "id": rid, "change": kind.split("-")[0]})
        self._settle_pending()

    def _apply_set_rule(self, raw: dict, peer: dict) -> None:
        try:
            rule, replaced = replace_rule(self.rules_dir, raw)
            self.reload_rules(force=True)
        except (OSError, RuleError) as e:
            if self.control is not None:
                self.control.broadcast({"type": "error", "error": f"could not save the rule: {e}"})
            return
        print(f"[i] SSGuard Pro: rule {rule.id}: {rule.describe()} (replaced {replaced}) – by uid "
              f"{peer.get('uid')} pid {peer.get('pid')}", file=sys.stderr)
        if self.control is not None:
            self.control.broadcast({"type": "rule-set", "id": rule.id, "action": rule.action,
                                    "describe": rule.describe(), "replaced": replaced})
            self.control.broadcast({"type": "rules-changed", "id": rule.id, "change": "set"})
        self._settle_pending()

    def status_for(self, proto: str, daddr: str, dport: int, exe: str = "", unit: str = "",
                   uid: int | None = None) -> dict:
        """What the rules say about a connection the watcher shows (not one in the queue)."""
        names = self.names_for(daddr)
        probe = SimpleNamespace(proto=proto, daddr=daddr, dport=dport, exe=exe, unit=unit, uid=uid, names=names)
        d = self.decide(probe)
        out = {"action": d.action, "rule": d.rule.id if d.rule else ""}
        if names:
            out["names"] = list(names[:3])
        if d.rule is not None:
            out["describe"] = d.rule.describe()
            if d.rule.note:
                out["note"] = d.rule.note
        return out

    def _resolve(self, p: Prompt, d: Decision) -> None:
        with self._plock:
            if self._pending.pop(p.id, None) is None:
                return
            self._by_key.pop(p.key, None)
        for pid in p.packets:
            self._send(pid, d.action)
        p.flow.decision = d
        self._record(p.flow)
        if self.control is not None:
            self.control.broadcast({"type": "prompt-closed", "id": p.id, "action": d.action,
                                    "how": d.how or "rule"})

    def hello(self) -> dict:
        return {"type": "hello", "version": __version__, "mode": self.mode,
                "default_action": self.default_action, "ask_timeout": self.ask_timeout,
                "prompts": self.pending_prompts()}

    def on_message(self, peer: dict, msg: dict):
        kind = msg.get("type")
        if kind == "verdict":
            return self.answer(peer, msg)
        if kind == "hold":
            return self.hold(peer, msg)
        if kind == "set-rule":
            return self.set_rule(peer, msg)
        if kind == "list-rules":
            return self.list_rules()
        if kind in ("delete-rule", "update-rule"):
            return self.change_rule(peer, msg)
        if kind in ("reset-rules", "restore-rules"):
            self._answers.put((kind, peer))
            return None
        return {"type": "error", "error": f"unknown message type {str(msg.get('type'))[:40]!r}"}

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
                  "session_rules": len(self.session_rules),
                  "rule_errors": self.rule_errors[:10],
                  "pending": len(self._pending),
                  "clients": self.control.clients if self.control is not None else 0,
                  "dns": {"active": self._dns is not None, "names": len(self.dns_map),
                          "answers": self.dns_map.answers,
                          "error": self.dns_error or (self._dns.error if self._dns else "")},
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
    from .intel import Intel
    fw = Firewall(cfg.firewall_queue, mode=cfg.firewall, default_action=cfg.firewall_default,
                  fail_closed=cfg.firewall_fail_closed, rules_dir=cfg.rules_dir,
                  ask_timeout=cfg.ask_timeout, ask_fallback=cfg.ask_fallback,
                  timeout_action=cfg.timeout_action, dns=cfg.firewall_dns,
                  intel=Intel(cfg, background=False))    # its own: the firewall thread uses it alone
    try:
        fw.start()
    except Exception as e:
        print(f"[!] SSGuard Pro: cannot start the firewall ({e}) – running without it",
              file=sys.stderr)
        return None
    for err in fw.rule_errors:
        print(f"[!] SSGuard Pro rules: {err}", file=sys.stderr)
    if cfg.control_socket:
        from .control import ControlServer
        server = ControlServer(cfg.control_socket, cfg.state_group,
                               on_message=fw.on_message, hello=fw.hello)
        try:
            server.start()
            fw.control = server
        except OSError as e:
            print(f"[!] SSGuard Pro: no control socket ({e}) – nothing can be asked, "
                  f"ask_fallback = {cfg.ask_fallback} decides", file=sys.stderr)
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

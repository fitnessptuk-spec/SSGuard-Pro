"""The application firewall – phase 1: shadow mode.

nftables sends the first packet of every new outbound TCP/UDP flow to our
NFQUEUE. Shadow mode identifies the process behind it, records what a prompt
would have asked, and always accepts. It never blocks anything:

* `queue … bypass`: no daemon listening → the kernel lets packets through;
* the queue is bound with FAIL_OPEN: a full queue lets packets through;
* the verdict is sent in a `finally`, whatever identification does;
* if the thread dies, the table is deleted and the socket closed.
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

from .nfqueue import NF_ACCEPT, NfQueue
from .snapshot import Process, enrich_process
from .sockdiag import SockDiag, SocketOwners, proc_net_lookup

TABLE = "ssguard_pro"
SERVICE = "ssguard-pro.service"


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


def ruleset(queue: int, own_cgroup: str | None = None) -> str:
    """The nftables table. Declaring then deleting it first makes a reload atomic."""
    exclude = ""
    if own_cgroup:
        level = len(own_cgroup.split("/"))
        exclude = f'    socket cgroupv2 level {level} "{own_cgroup}" accept\n'
    return (
        f"table inet {TABLE}\n"
        f"delete table inet {TABLE}\n"
        f"table inet {TABLE} {{\n"
        f"  chain output {{\n"
        f"    type filter hook output priority filter; policy accept;\n"
        f'    oifname "lo" accept\n'
        f"{exclude}"
        f"    ct state new meta l4proto {{ tcp, udp }} queue flags bypass to {queue}\n"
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
    """One new outbound flow, as shadow mode saw it."""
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
    first: bool = True        # first flow to this destination from this program
    extra: dict = field(default_factory=dict)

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


class ShadowStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.flows = 0
        self.methods = Counter()
        self.lat = deque(maxlen=2000)
        self.would_ask = 0
        self.lost = 0           # ENOBUFS: notifications the kernel dropped
        self.unparsed = 0

    def add(self, flow: Flow) -> None:
        with self.lock:
            self.flows += 1
            self.methods[flow.method] += 1
            self.lat.append(flow.identify_ms)
            if flow.first:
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
                "lat_avg_ms": round(sum(lat) / len(lat), 2) if lat else None,
                "lat_p95_ms": round(lat[math.ceil(len(lat) * 0.95) - 1], 2) if lat else None,
                "lat_max_ms": round(lat[-1], 2) if lat else None,
                "lost": self.lost,
                "unparsed": self.unparsed,
            }


class ShadowFirewall:
    """Runs the queue in a thread; the watcher drains flows from its own loop."""

    def __init__(self, queue: int = 4242, proc_root: str = "/proc", seen_size: int = 8192):
        self.queue_num = queue
        self.proc_root = proc_root
        self.stats = ShadowStats()
        self.error = None
        self.active = False
        self._flows = deque(maxlen=5000)
        self._seen = OrderedDict()            # (app, daddr, dport, proto) → first ts
        self._seen_size = seen_size
        self._stop = threading.Event()
        self._thread = None
        self._q = None
        self._ident = None
        self._recent_keys = OrderedDict()     # SYN retransmits of a flow: counted once

    # ---------- life cycle ----------
    def start(self) -> None:
        """Bind the queue, then install the table: never a rule without a listener."""
        self._q = NfQueue(self.queue_num)
        try:
            self._ident = Identifier(self.proc_root)
            nft_apply(ruleset(self.queue_num, own_service_cgroup()))
        except BaseException:
            self._q.close()
            if self._ident:
                self._ident.close()
            raise
        self.active = True
        self._thread = threading.Thread(target=self._loop, name="ssguard-pro-fw", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Delete the table first, then stop reading: never a rule without a listener."""
        if self._thread is None:
            return
        nft_remove()
        self._stop.set()
        self._thread.join(timeout=3)
        self.active = False

    # ---------- the thread ----------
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
                    flow = None
                    try:
                        if q.packet is not None and q.packet.proto in ("tcp", "udp"):
                            flow = self._ident.identify(q)
                    except Exception as e:                       # identification must never hold a packet
                        self.error = f"identify: {e!r}"
                    finally:
                        # after ENOBUFS, release everything up to this id in one go
                        self._q.verdict(q.packet_id, NF_ACCEPT, batch=recover)
                        recover = False
                    if flow is None:
                        with self.stats.lock:
                            self.stats.unparsed += 1
                        continue
                    self._record(flow)
        except Exception as e:
            self.error = f"firewall thread stopped: {e!r}"
            print(f"[!] SSGuard Pro: {self.error} – removing the table, traffic flows freely",
                  file=sys.stderr)
        finally:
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
        key = (flow.app_key, flow.daddr, flow.dport, flow.proto)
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
        s.update({"mode": "shadow", "queue": self.queue_num, "active": self.active,
                  "error": self.error})
        return s


def start_shadow(queue: int):
    """Start shadow mode; on failure print why and return None (monitoring goes on)."""
    if os.geteuid() != 0:
        print("[!] SSGuard Pro: the firewall needs root (CAP_NET_ADMIN) – running without it",
              file=sys.stderr)
        return None
    fw = ShadowFirewall(queue)
    try:
        fw.start()
    except Exception as e:
        print(f"[!] SSGuard Pro: cannot start the firewall ({e}) – running without it",
              file=sys.stderr)
        return None
    return fw

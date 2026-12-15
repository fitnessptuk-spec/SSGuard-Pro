"""Names for addresses: learn from the DNS answers this machine receives.

A rule can name a host ("dest": {"host": "registry.ollama.ai"}) because the
firewall remembers which names the resolver answered for an address. The
answers are copied to us by nftables (`udp sport 53 log group N` on input)
over NFLOG – passively: nothing waits for us, and a dead listener blocks nothing.

What it cannot see: DNS over TLS/HTTPS (browsers with "secure DNS", resolved
with DNSOverTLS=yes) and names answered from a cache we never saw fill. A
host rule then simply does not match, and the connection falls to the other
rules and default_action – a host rule never widens what an address rule allows.

Every byte here comes from the network: the parser bounds lengths, refuses
compression pointers that do not point backwards, and keeps only names made
of ordinary host-name characters.
"""
from __future__ import annotations

import errno
import ipaddress
import re
import socket
import struct
import threading
import time
from collections import OrderedDict

from .netlink import (NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, NetlinkError, attr, attrs,
                      error_code, message, messages)
from .nfqueue import NETLINK_NETFILTER, SO_RCVBUFFORCE

# ───────────────────────── DNS messages ─────────────────────────

TYPE_A, TYPE_CNAME, TYPE_AAAA = 1, 5, 28
MAX_RECORDS = 64
_NAME_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


class DnsError(ValueError):
    pass


def _name(msg: bytes, off: int) -> tuple[str, int]:
    """A (possibly compressed) name at off → (name, offset after it in the record)."""
    labels, end, jumps, total = [], None, 0, 0
    pos = off
    while True:
        if pos >= len(msg):
            raise DnsError("name runs past the end")
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise DnsError("cut pointer")
            target = ((n & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            if target >= pos or jumps > 32:       # only backwards: no loops
                raise DnsError("bad pointer")
            jumps += 1
            pos = target
            continue
        if n & 0xC0:
            raise DnsError("bad label")
        if pos + 1 + n > len(msg):
            raise DnsError("label runs past the end")
        labels.append(msg[pos + 1: pos + 1 + n])
        total += n + 1
        if total > 255:
            raise DnsError("name too long")
        pos += 1 + n
    name = b".".join(labels).decode("ascii", "replace").lower()
    return name, (end if end is not None else pos)


def clean_name(name: str) -> str:
    """A host name as rules and the bar may use it, or "" when it is not one."""
    name = name.strip().lower().rstrip(".")
    return name if len(name) <= 253 and _NAME_RE.match(name) else ""


def parse_response(msg: bytes):
    """A DNS response → (question names, [(owner, type, value, ttl)]) for A, AAAA, CNAME.

    Raises DnsError for anything that is not a well-formed successful response."""
    if len(msg) < 12:
        raise DnsError("short")
    _id, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", msg)
    if not flags & 0x8000 or flags & 0x000F:      # not a response, or an error
        raise DnsError("not an answer")
    if qd > 4 or an > 256:
        raise DnsError("too many records")
    off, questions = 12, []
    for _ in range(qd):
        name, off = _name(msg, off)
        off += 4
        questions.append(name)
    records = []
    for _ in range(an):
        owner, off = _name(msg, off)
        if off + 10 > len(msg):
            raise DnsError("cut record")
        rtype, _cls, ttl, rdlen = struct.unpack_from(">HHIH", msg, off)
        off += 10
        if off + rdlen > len(msg):
            raise DnsError("cut data")
        rdata = msg[off: off + rdlen]
        if rtype == TYPE_A and rdlen == 4:
            records.append((owner, rtype, str(ipaddress.IPv4Address(rdata)), ttl))
        elif rtype == TYPE_AAAA and rdlen == 16:
            records.append((owner, rtype, str(ipaddress.IPv6Address(rdata)), ttl))
        elif rtype == TYPE_CNAME:
            target, _ = _name(msg, off)
            records.append((owner, rtype, target, ttl))
        off += rdlen
        if len(records) >= MAX_RECORDS:
            break
    return questions, records


def udp_payload(pkt: bytes):
    """(source port, UDP payload) of an IPv4/IPv6 packet, or None."""
    if not pkt:
        return None
    v = pkt[0] >> 4
    if v == 4 and len(pkt) >= 20:
        ihl = (pkt[0] & 0x0F) * 4
        if pkt[9] != 17 or ihl < 20 or struct.unpack_from(">H", pkt, 6)[0] & 0x3FFF:
            return None                           # not UDP, or a fragment
        l4 = ihl
    elif v == 6 and len(pkt) >= 40:
        if pkt[6] != 17:                          # extension headers: not worth it for DNS
            return None
        l4 = 40
    else:
        return None
    if len(pkt) < l4 + 8:
        return None
    sport, _dport, length = struct.unpack_from(">HHH", pkt, l4)
    return sport, bytes(pkt[l4 + 8: l4 + max(8, length)])


# ───────────────────────── the map ─────────────────────────

class DnsMap:
    """address → the names it was the answer for, newest first (question names first)."""

    def __init__(self, max_addrs: int = 50000, names_per_addr: int = 8):
        self._map: OrderedDict = OrderedDict()
        self._lock = threading.Condition()
        self.max_addrs = max_addrs
        self.names_per_addr = names_per_addr
        self.answers = 0

    @staticmethod
    def _expiry(ttl: int, now: float) -> float:
        # programs keep addresses longer than the TTL says; a day at most
        return now + min(86400, max(600, ttl * 2))

    def learn(self, questions, records, now: float | None = None) -> int:
        now = time.time() if now is None else now
        alias = {}                                # name → what it is a CNAME of (owner → target)
        for owner, rtype, value, _ttl in records:
            if rtype == TYPE_CNAME:
                alias[value] = alias.get(value, set()) | {owner}
        learned = 0
        with self._lock:
            for owner, rtype, value, ttl in records:
                if rtype not in (TYPE_A, TYPE_AAAA):
                    continue
                # the owner, and every name whose CNAME chain leads to it
                names, todo = [], [owner]
                while todo and len(names) < 16:
                    n = todo.pop()
                    if n not in names:
                        names.append(n)
                        todo.extend(alias.get(n, ()))
                names.sort(key=lambda n: n not in questions)      # what was asked for first
                entry = self._map.pop(value, None) or OrderedDict()
                exp = self._expiry(ttl, now)
                for n in reversed(names):
                    n = clean_name(n)
                    if n:
                        entry.pop(n, None)
                        entry[n] = exp
                        entry.move_to_end(n, last=False)
                while len(entry) > self.names_per_addr:
                    entry.popitem(last=True)
                if entry:
                    self._map[value] = entry
                    learned += 1
            while len(self._map) > self.max_addrs:
                self._map.popitem(last=False)
            self.answers += 1
            self._lock.notify_all()
        return learned

    def names(self, addr: str, now: float | None = None) -> tuple:
        now = time.time() if now is None else now
        with self._lock:
            entry = self._map.get(addr)
            if not entry:
                return ()
            return tuple(n for n, exp in entry.items() if exp > now)

    def wait_names(self, addr: str, timeout: float) -> tuple:
        """Names for addr, waiting up to timeout for an answer still on its way to us."""
        deadline = time.monotonic() + timeout
        names = self.names(addr)
        with self._lock:
            while not names:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._lock.wait(left)
                names = self.names(addr)
        return names

    def __len__(self) -> int:
        return len(self._map)


# ───────────────────────── NFLOG ─────────────────────────

NFNL_SUBSYS_ULOG = 4
ULOG_MSG_PACKET, ULOG_MSG_CONFIG = 0, 1
ULOG_CFG_CMD, ULOG_CFG_MODE, ULOG_CFG_NLBUFSIZ, ULOG_CFG_TIMEOUT, ULOG_CFG_QTHRESH = 1, 2, 3, 4, 5
ULOG_CMD_BIND, ULOG_CMD_UNBIND = 1, 2
ULOG_COPY_PACKET = 2
ULOG_A_PAYLOAD = 9
DNS_COPY = 1500


def _ulog_kind(msg: int) -> int:
    return (NFNL_SUBSYS_ULOG << 8) | msg


def ulog_config(group: int, seq: int, *attributes: bytes) -> bytes:
    nfgen = struct.pack("=BBH", socket.AF_UNSPEC, 0, socket.htons(group))
    return message(_ulog_kind(ULOG_MSG_CONFIG), NLM_F_REQUEST | NLM_F_ACK, seq, nfgen + b"".join(attributes))


def ulog_payloads(data: bytes):
    """The logged packets in one netlink datagram."""
    for kind, _flags, _seq, payload in messages(data):
        if kind == _ulog_kind(ULOG_MSG_PACKET):
            pkt = attrs(payload, 4).get(ULOG_A_PAYLOAD)
            if pkt:
                yield pkt


class DnsListener:
    """Reads NFLOG group `group` in a thread and feeds DNS answers to a DnsMap."""

    def __init__(self, group: int, dnsmap: DnsMap, rcvbuf: int = 2 << 20):
        self.group = group
        self.map = dnsmap
        self.error = ""
        self._seq = 0
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            self.sock.bind((0, 0))
            for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
                try:
                    self.sock.setsockopt(socket.SOL_SOCKET, opt, rcvbuf)
                    break
                except OSError:
                    continue
            self.sock.settimeout(5.0)
            self._request(attr(ULOG_CFG_CMD, struct.pack("=B", ULOG_CMD_BIND)))
            self._request(attr(ULOG_CFG_MODE, struct.pack(">IBx", DNS_COPY, ULOG_COPY_PACKET)))
            self._request(attr(ULOG_CFG_QTHRESH, struct.pack(">I", 1)))      # deliver at once
            self.sock.settimeout(0.5)
        except BaseException:
            self.sock.close()
            raise
        self._thread = threading.Thread(target=self._loop, name="ssguard-pro-dns", daemon=True)

    def _request(self, *attributes: bytes) -> None:
        self._seq += 1
        self.sock.send(ulog_config(self.group, self._seq, *attributes))
        while True:
            for kind, _f, seq, payload in messages(self.sock.recv(65536)):
                if kind == NLMSG_ERROR and seq == self._seq:
                    code = error_code(payload)
                    if code:
                        raise NetlinkError(-code, f"NFLOG {self.group}: {errno.errorcode.get(-code, -code)}")
                    return

    def start(self) -> None:
        self._thread.start()

    def handle(self, data: bytes) -> None:
        for pkt in ulog_payloads(data):
            got = udp_payload(pkt)
            if got is None or got[0] != 53:
                continue
            try:
                questions, records = parse_response(got[1])
            except (DnsError, ValueError):
                continue
            if records:
                self.map.learn(questions, records)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                continue
            except OSError as e:
                if e.errno == errno.ENOBUFS:      # answers lost: names come back with the next ones
                    continue
                if not self._stop.is_set():
                    self.error = f"dns listener stopped: {e!r}"
                return
            try:
                self.handle(data)
            except Exception as e:                # a bad packet never stops the listener
                self.error = f"dns: {e!r}"

    def close(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)
        try:
            self.sock.close()
        except OSError:
            pass

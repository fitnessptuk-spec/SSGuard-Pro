"""NFQUEUE over netlink, standard library only.

The kernel hands us packets that an nftables `queue` rule sent to our queue
number; every one waits in the kernel until we send a verdict for its id.
Only the first packet of each new connection is queued (see firewall.py).
"""
from __future__ import annotations

import errno
import ipaddress
import socket
import struct
from collections import deque
from dataclasses import dataclass

from .netlink import (NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, NetlinkError, attr, attrs,
                      error_code, message, messages)

NETLINK_NETFILTER = 12
NFNL_SUBSYS_QUEUE = 3
MSG_PACKET, MSG_VERDICT, MSG_CONFIG, MSG_VERDICT_BATCH = 0, 1, 2, 3

# config attributes and commands
CFG_CMD, CFG_PARAMS, CFG_QUEUE_MAXLEN, CFG_MASK, CFG_FLAGS = 1, 2, 3, 4, 5
CMD_BIND, CMD_UNBIND = 1, 2
COPY_PACKET = 2
F_FAIL_OPEN, F_CONNTRACK, F_GSO, F_UID_GID = 0x1, 0x2, 0x4, 0x8

# packet attributes
A_PACKET_HDR, A_VERDICT_HDR, A_MARK, A_PAYLOAD, A_UID, A_GID = 1, 2, 3, 10, 16, 17

# NF_REPEAT runs the packet through the hook again – with a new mark, see firewall.py
NF_DROP, NF_ACCEPT, NF_REPEAT = 0, 1, 4

SO_RCVBUFFORCE = 33
COPY_RANGE = 160          # IPv6 + extension headers + the L4 ports fit easily


def _kind(msg: int) -> int:
    return (NFNL_SUBSYS_QUEUE << 8) | msg


def _nfgen(queue: int, family: int = socket.AF_UNSPEC) -> bytes:
    return struct.pack("=BB", family, 0) + struct.pack(">H", queue)


def config_message(queue: int, seq: int, *attributes: bytes) -> bytes:
    return message(_kind(MSG_CONFIG), NLM_F_REQUEST | NLM_F_ACK, seq,
                   _nfgen(queue) + b"".join(attributes))


def cmd_attr(command: int, pf: int = 0) -> bytes:
    return attr(CFG_CMD, struct.pack(">BxH", command, pf))


def params_attr(copy_range: int = COPY_RANGE, mode: int = COPY_PACKET) -> bytes:
    return attr(CFG_PARAMS, struct.pack(">IB", copy_range, mode))


def verdict_message(queue: int, packet_id: int, verdict: int, seq: int = 0, batch: bool = False,
                    mark: int | None = None) -> bytes:
    kind = _kind(MSG_VERDICT_BATCH if batch else MSG_VERDICT)
    body = _nfgen(queue) + attr(A_VERDICT_HDR, struct.pack(">II", verdict, packet_id))
    if mark is not None:
        body += attr(A_MARK, struct.pack(">I", mark))
    return message(kind, NLM_F_REQUEST, seq, body)


@dataclass
class Packet:
    """What a queued packet tells us about its flow."""
    family: int            # 4 | 6
    proto: str             # "tcp" | "udp" | protocol number as text
    saddr: str
    sport: int
    daddr: str
    dport: int

    @property
    def key(self):
        return (self.proto, self.saddr, self.sport, self.daddr, self.dport)


@dataclass
class Queued:
    packet_id: int
    uid: int | None
    gid: int | None
    packet: Packet | None   # None: not IP, or too short to parse


_IPV6_EXT = {0, 43, 60}     # hop-by-hop, routing, destination options


def parse_ip(pkt: bytes) -> Packet | None:
    """Addresses and ports of an IPv4/IPv6 packet (ports 0 when absent)."""
    if not pkt:
        return None
    version = pkt[0] >> 4
    frag = 0
    if version == 4:
        if len(pkt) < 20:
            return None
        l4 = (pkt[0] & 0x0F) * 4
        if l4 < 20:
            return None
        proto = pkt[9]
        frag = struct.unpack_from(">H", pkt, 6)[0] & 0x1FFF
        saddr = str(ipaddress.IPv4Address(pkt[12:16]))
        daddr = str(ipaddress.IPv4Address(pkt[16:20]))
    elif version == 6:
        if len(pkt) < 40:
            return None
        proto, l4 = pkt[6], 40
        saddr = str(ipaddress.IPv6Address(pkt[8:24]))
        daddr = str(ipaddress.IPv6Address(pkt[24:40]))
        for _ in range(8):
            if proto in _IPV6_EXT:
                if len(pkt) < l4 + 2:
                    return None
                proto, l4 = pkt[l4], l4 + (pkt[l4 + 1] + 1) * 8
            elif proto == 44:                       # fragment header
                if len(pkt) < l4 + 8:
                    return None
                frag = struct.unpack_from(">H", pkt, l4 + 2)[0] >> 3
                proto, l4 = pkt[l4], l4 + 8
            elif proto == 51:                       # authentication header
                if len(pkt) < l4 + 2:
                    return None
                proto, l4 = pkt[l4], l4 + (pkt[l4 + 1] + 2) * 4
            else:
                break
    else:
        return None
    sport = dport = 0
    if proto in (6, 17) and frag == 0 and len(pkt) >= l4 + 4:
        sport, dport = struct.unpack_from(">HH", pkt, l4)
    name = {6: "tcp", 17: "udp"}.get(proto, str(proto))
    return Packet(family=version, proto=name, saddr=saddr, sport=sport, daddr=daddr, dport=dport)


def parse_packet_message(payload: bytes) -> Queued | None:
    """A MSG_PACKET payload (nfgenmsg + attributes) → Queued; None without a packet id."""
    a = attrs(payload, 4)
    hdr = a.get(A_PACKET_HDR)
    if not hdr or len(hdr) < 4:
        return None
    packet_id = struct.unpack_from(">I", hdr)[0]
    uid = struct.unpack(">I", a[A_UID])[0] if len(a.get(A_UID, b"")) == 4 else None
    gid = struct.unpack(">I", a[A_GID])[0] if len(a.get(A_GID, b"")) == 4 else None
    return Queued(packet_id=packet_id, uid=uid, gid=gid, packet=parse_ip(a.get(A_PAYLOAD, b"")))


class NfQueue:
    """One bound NFQUEUE. Not thread-safe: use it from one thread."""

    def __init__(self, num: int, maxlen: int = 4096, rcvbuf: int = 4 << 20, timeout: float = 0.5,
                 fail_open: bool = True):
        self.num = num
        self._seq = 0
        self._pending = deque()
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
            self._request(cmd_attr(CMD_BIND))
            self._request(params_attr())
            self._request(attr(CFG_QUEUE_MAXLEN, struct.pack(">I", maxlen)))
            # FAIL_OPEN: a full queue lets packets through instead of dropping them
            mask = F_FAIL_OPEN | F_GSO | F_UID_GID
            flags = mask if fail_open else mask & ~F_FAIL_OPEN
            self._request(attr(CFG_FLAGS, struct.pack(">I", flags)),
                          attr(CFG_MASK, struct.pack(">I", mask)))
            self.sock.settimeout(timeout)
        except BaseException:
            self.sock.close()
            raise

    def _request(self, *attributes: bytes) -> None:
        self._seq += 1
        seq = self._seq
        self.sock.send(config_message(self.num, seq, *attributes))
        while True:
            data = self.sock.recv(65536)
            for kind, _flags, mseq, payload in messages(data):
                if kind == NLMSG_ERROR and mseq == seq:
                    code = error_code(payload)
                    if code:
                        raise NetlinkError(-code, f"NFQUEUE {self.num}: {errno.errorcode.get(-code, -code)}")
                    return
                if kind == _kind(MSG_PACKET):
                    q = parse_packet_message(payload)
                    if q:
                        self._pending.append(q)

    def receive(self) -> list:
        """Queued packets: waits up to the timeout, raises TimeoutError when idle.

        OSError(ENOBUFS) means the kernel dropped notifications: those packets
        still wait for a verdict (see verdict(batch=True)).
        """
        if self._pending:
            out = list(self._pending)
            self._pending.clear()
            return out
        data = self.sock.recv(65536)
        out = []
        for kind, _flags, _seq, payload in messages(data):
            if kind == _kind(MSG_PACKET):
                q = parse_packet_message(payload)
                if q:
                    out.append(q)
        return out

    def verdict(self, packet_id: int, verdict: int = NF_ACCEPT, batch: bool = False,
                mark: int | None = None) -> None:
        """Release one packet – or, with batch, every packet with an id up to packet_id."""
        self.sock.send(verdict_message(self.num, packet_id, verdict, batch=batch, mark=mark))

    def close(self) -> None:
        try:
            self.sock.close()       # the kernel unbinds the queue with the socket
        except OSError:
            pass

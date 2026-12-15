"""Minimal netlink helpers (standard library only): build and walk messages and attributes."""
from __future__ import annotations

import struct

NLMSG_HDR = struct.Struct("=IHHII")    # len, type, flags, seq, pid
NLA_HDR = struct.Struct("=HH")         # len, type

NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3

NLM_F_REQUEST = 0x1
NLM_F_ACK = 0x4

NLA_TYPE_MASK = 0x3FFF                 # drops NLA_F_NESTED / NLA_F_NET_BYTEORDER


class NetlinkError(OSError):
    """The kernel answered a request with an error."""


def align4(n: int) -> int:
    return (n + 3) & ~3


def attr(kind: int, payload: bytes) -> bytes:
    length = NLA_HDR.size + len(payload)
    return NLA_HDR.pack(length, kind) + payload + b"\0" * (align4(length) - length)


def message(kind: int, flags: int, seq: int, payload: bytes) -> bytes:
    payload += b"\0" * (align4(len(payload)) - len(payload))
    return NLMSG_HDR.pack(NLMSG_HDR.size + len(payload), kind, flags, seq, 0) + payload


def messages(data: bytes):
    """Yield (type, flags, seq, payload) for every complete message in a datagram."""
    off, end = 0, len(data)
    while off + NLMSG_HDR.size <= end:
        length, kind, flags, seq, _pid = NLMSG_HDR.unpack_from(data, off)
        if length < NLMSG_HDR.size or off + length > end:
            return                      # truncated or corrupt: stop, never read past the end
        yield kind, flags, seq, bytes(data[off + NLMSG_HDR.size: off + length])
        off += align4(length)


def attrs(data: bytes, start: int = 0) -> dict:
    """Attributes from data[start:] as {type: payload}; malformed tails are ignored."""
    out, off, end = {}, start, len(data)
    while off + NLA_HDR.size <= end:
        length, kind = NLA_HDR.unpack_from(data, off)
        if length < NLA_HDR.size or off + length > end:
            break
        out[kind & NLA_TYPE_MASK] = bytes(data[off + NLA_HDR.size: off + length])
        off += align4(length)
    return out


def error_code(payload: bytes) -> int:
    """The (negative) errno of an NLMSG_ERROR payload; 0 is an ACK."""
    if len(payload) < 4:
        return 0
    return struct.unpack_from("=i", payload)[0]

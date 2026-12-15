"""From a packet's 5-tuple to the socket (inode, uid), and from the inode to the process.

1. sock_diag (NETLINK_SOCK_DIAG): the kernel looks the socket up by its exact
   addresses – one round trip, no table scan.
2. /proc/net/{tcp,udp}{,6}: a scan of the socket table when sock_diag finds
   nothing (e.g. an unconnected UDP socket the exact lookup does not match).
3. inode → pid: /proc/<pid>/fd, scanning processes that recently owned sockets
   first, then the newest; every socket inode seen on the way is remembered.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
from collections import OrderedDict
from pathlib import Path

from .netlink import NLM_F_REQUEST, NLMSG_ERROR, messages, message

NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
_REQ = struct.Struct("=BBBBI")                # family, protocol, ext, pad, states
_NOCOOKIE = 0xFFFFFFFF
_IPPROTO = {"tcp": socket.IPPROTO_TCP, "udp": socket.IPPROTO_UDP}
_MSG_UID_INODE = struct.Struct("=II")         # inet_diag_msg: uid, inode at offset 64


def _addr16(addr: str) -> bytes:
    return ipaddress.ip_address(addr).packed.ljust(16, b"\0")


def diag_request(proto: str, family: int, src: str, sport: int, dst: str, dport: int, seq: int = 1) -> bytes:
    fam = socket.AF_INET if family == 4 else socket.AF_INET6
    sockid = (struct.pack(">HH", sport, dport) + _addr16(src) + _addr16(dst)
              + struct.pack("=III", 0, _NOCOOKIE, _NOCOOKIE))
    return message(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, seq,
                   _REQ.pack(fam, _IPPROTO[proto], 0, 0, 0xFFFFFFFF) + sockid)


def parse_diag_reply(data: bytes):
    """(inode, uid) from a sock_diag reply, or None (not found / error)."""
    for kind, _flags, _seq, payload in messages(data):
        if kind == SOCK_DIAG_BY_FAMILY and len(payload) >= 72:
            uid, inode = _MSG_UID_INODE.unpack_from(payload, 64)
            return inode, uid
        if kind == NLMSG_ERROR:
            return None
    return None


class SockDiag:
    """Exact socket lookups over one NETLINK_SOCK_DIAG socket (one thread)."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)
        self.sock.bind((0, 0))
        self.sock.settimeout(1.0)
        self._seq = 0

    def lookup(self, proto: str, family: int, src: str, sport: int, dst: str, dport: int):
        if proto not in _IPPROTO:
            return None
        self._seq += 1
        try:
            self.sock.send(diag_request(proto, family, src, sport, dst, dport, self._seq))
            while True:
                data = self.sock.recv(65536)
                for _kind, _flags, seq, _payload in messages(data):
                    if seq == self._seq:
                        return parse_diag_reply(data)
        except (OSError, ValueError):
            return None

    def close(self) -> None:
        self.sock.close()


def _hex_addr(text: str) -> str:
    """/proc/net address (host-order 32-bit words in hex) → text."""
    raw = bytes.fromhex(text)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def proc_net_lookup(proto: str, src: str, sport: int, dst: str, dport: int, root: str = "/proc"):
    """(inode, uid) of the socket with local src:sport talking to dst:dport.

    Prefers an exact match; else a socket bound to the local port with no peer
    (unconnected UDP) or a wildcard local address.
    """
    if proto not in _IPPROTO:
        return None
    fallback = None
    for name in (proto, proto + "6"):
        try:
            lines = Path(root, "net", name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) < 10:
                continue
            try:
                la, lp = f[1].split(":")
                ra, rp = f[2].split(":")
                if int(lp, 16) != sport:
                    continue
                laddr, raddr, rport = _hex_addr(la), _hex_addr(ra), int(rp, 16)
                uid, inode = int(f[7]), int(f[9])
            except (ValueError, IndexError):
                continue
            if inode == 0:
                continue
            local_ok = laddr == src or ipaddress.ip_address(laddr).is_unspecified
            if not local_ok:
                continue
            if rport == dport and raddr == dst:
                return inode, uid
            if rport == 0 and fallback is None:
                fallback = (inode, uid)
    return fallback


class SocketOwners:
    """inode → pid through /proc/<pid>/fd, with a cache and a 'hot' list of pids."""

    def __init__(self, root: str = "/proc", cache_size: int = 50000, hot_size: int = 64):
        self.root = root
        self._cache = {}
        self._cache_size = cache_size
        self._hot = OrderedDict()
        self._hot_size = hot_size

    def _remember(self, inode: int, pid: int) -> None:
        if len(self._cache) >= self._cache_size:
            self._cache.clear()
        self._cache[inode] = pid

    def _scan_pid(self, pid: int, target: str) -> bool:
        base = f"{self.root}/{pid}/fd"
        try:
            fds = os.listdir(base)
        except OSError:
            return False
        found = False
        for fd in fds:
            try:
                link = os.readlink(f"{base}/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                if link == target:
                    found = True
                try:
                    self._remember(int(link[8:-1]), pid)
                except ValueError:
                    pass
        return found

    def _uid_of(self, pid: int):
        try:
            return os.stat(f"{self.root}/{pid}").st_uid
        except OSError:
            return None

    def find(self, inode: int, uid: int | None = None):
        """The pid holding the socket, or None."""
        pid = self._cache.get(inode)
        if pid is not None and os.path.exists(f"{self.root}/{pid}"):
            self._touch(pid)
            return pid
        target = f"socket:[{inode}]"
        try:
            pids = sorted((int(d) for d in os.listdir(self.root) if d.isdigit()), reverse=True)
        except OSError:
            return None
        alive = set(pids)
        hot = [p for p in reversed(self._hot) if p in alive]
        order = hot + [p for p in pids if p not in self._hot]
        for want_uid in ((uid, None) if uid is not None else (None,)):
            for pid in order:
                if want_uid is not None and self._uid_of(pid) != want_uid:
                    continue
                if self._scan_pid(pid, target):
                    self._touch(pid)
                    return pid
        return None

    def _touch(self, pid: int) -> None:
        self._hot.pop(pid, None)
        self._hot[pid] = True
        while len(self._hot) > self._hot_size:
            self._hot.popitem(last=False)

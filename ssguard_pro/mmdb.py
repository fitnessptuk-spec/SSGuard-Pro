"""A small, read-only reader for MaxMind DB (.mmdb) files – stdlib only.

Used for the DB-IP Lite geolocation and ASN databases, so lookups never leave
the machine. The file comes from the Internet and the daemon runs as root, so
every offset is bounds-checked and decoding is limited in depth and size: a
damaged or hostile file raises MmdbError, it never crashes or hangs SSGuard Pro.

Format: https://maxmind.github.io/MaxMind-DB/
"""
from __future__ import annotations

import ipaddress
import mmap
import os
import struct

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
_MAX_DEPTH = 32
_MAX_CONTAINER = 4096          # entries in one map/array
_MAX_METADATA = 128 * 1024


class MmdbError(ValueError):
    """The database is missing, damaged or not a MaxMind DB."""


class _Decoder:
    def __init__(self, buf, base: int, end: int):
        self.buf = buf
        self.base = base            # where offsets count from
        self.end = end              # first byte past the section

    def _bytes(self, offset: int, n: int) -> bytes:
        start = self.base + offset
        if offset < 0 or n < 0 or start + n > self.end:
            raise MmdbError("data offset out of range")
        return self.buf[start:start + n]

    def _uint(self, offset: int, n: int) -> int:
        return int.from_bytes(self._bytes(offset, n), "big") if n else 0

    def decode(self, offset: int, depth: int = 0):
        """Decode the value at offset; return (value, next_offset)."""
        if depth > _MAX_DEPTH:
            raise MmdbError("data nested too deeply")
        ctrl = self._uint(offset, 1)
        offset += 1
        kind = ctrl >> 5
        if kind == 1:                                   # pointer
            ss = (ctrl >> 3) & 0x3
            vvv = ctrl & 0x7
            n = ss + 1
            raw = self._uint(offset, n)
            offset += n
            if ss == 0:
                ptr = (vvv << 8) | raw
            elif ss == 1:
                ptr = ((vvv << 16) | raw) + 2048
            elif ss == 2:
                ptr = ((vvv << 24) | raw) + 526336
            else:
                ptr = raw
            value, _ = self.decode(ptr, depth + 1)   # pointers count from the section start
            return value, offset
        if kind == 0:                                   # extended type
            kind = 7 + self._uint(offset, 1)
            offset += 1
            if kind < 8 or kind > 15:
                raise MmdbError(f"unknown data type {kind}")
        size = ctrl & 0x1f
        if kind != 14:                                  # boolean keeps its value in size
            if size == 29:
                size = 29 + self._uint(offset, 1)
                offset += 1
            elif size == 30:
                size = 285 + self._uint(offset, 2)
                offset += 2
            elif size == 31:
                size = 65821 + self._uint(offset, 3)
                offset += 3

        if kind == 2:                                   # utf-8 string
            return self._bytes(offset, size).decode("utf-8", "replace"), offset + size
        if kind == 3:                                   # double
            if size != 8:
                raise MmdbError("bad double")
            return struct.unpack(">d", self._bytes(offset, 8))[0], offset + 8
        if kind == 4:                                   # bytes
            return bytes(self._bytes(offset, size)), offset + size
        if kind in (5, 6, 9, 10):                       # unsigned ints
            if size > 16:
                raise MmdbError("integer too long")
            return self._uint(offset, size), offset + size
        if kind == 8:                                   # int32
            if size > 4:
                raise MmdbError("int32 too long")
            v = self._uint(offset, size)
            if size == 4 and v & 0x80000000:
                v -= 1 << 32
            return v, offset + size
        if kind == 7:                                   # map
            if size > _MAX_CONTAINER:
                raise MmdbError("map too large")
            out = {}
            for _ in range(size):
                key, offset = self.decode(offset, depth + 1)
                val, offset = self.decode(offset, depth + 1)
                if not isinstance(key, str):
                    raise MmdbError("map key is not a string")
                out[key] = val
            return out, offset
        if kind == 11:                                  # array
            if size > _MAX_CONTAINER:
                raise MmdbError("array too large")
            out = []
            for _ in range(size):
                val, offset = self.decode(offset, depth + 1)
                out.append(val)
            return out, offset
        if kind == 14:                                  # boolean
            return bool(size), offset
        if kind == 15:                                  # float
            if size != 4:
                raise MmdbError("bad float")
            return struct.unpack(">f", self._bytes(offset, 4))[0], offset + 4
        raise MmdbError(f"unsupported data type {kind}")


class Reader:
    """Look up IP addresses in a .mmdb file (memory-mapped, read-only)."""

    def __init__(self, path):
        self.path = str(path)
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            size = os.fstat(fd).st_size
            if size < len(METADATA_MARKER) + 16:
                raise MmdbError("file too small")
            self._map = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        finally:
            os.close(fd)
        try:
            self._open(size)
        except Exception:
            self._map.close()
            raise

    def _open(self, size: int) -> None:
        buf = self._map
        start = max(0, size - _MAX_METADATA)
        at = buf.rfind(METADATA_MARKER, start)
        if at < 0:
            raise MmdbError("not a MaxMind DB (no metadata)")
        meta_start = at + len(METADATA_MARKER)
        meta, _ = _Decoder(buf, meta_start, size).decode(0)
        if not isinstance(meta, dict):
            raise MmdbError("bad metadata")
        self.metadata = meta
        try:
            self.node_count = int(meta["node_count"])
            self.record_size = int(meta["record_size"])
            self.ip_version = int(meta["ip_version"])
        except (KeyError, TypeError, ValueError) as e:
            raise MmdbError("incomplete metadata") from e
        if self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6):
            raise MmdbError("unsupported record size or IP version")
        self.database_type = str(meta.get("database_type", ""))
        self.build_epoch = int(meta.get("build_epoch", 0) or 0)
        self._node_bytes = self.record_size * 2 // 8
        self._tree_size = self._node_bytes * self.node_count
        data_start = self._tree_size + 16
        if self.node_count <= 0 or data_start > at:
            raise MmdbError("search tree larger than the file")
        self._data = _Decoder(buf, data_start, at)
        self._ipv4_start = None

    def close(self) -> None:
        self._map.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _record(self, node: int, bit: int) -> int:
        off = node * self._node_bytes
        b = self._map[off:off + self._node_bytes]
        if len(b) != self._node_bytes:
            raise MmdbError("search tree out of range")
        if self.record_size == 24:
            return int.from_bytes(b[3:6] if bit else b[0:3], "big")
        if self.record_size == 28:
            if bit:
                return ((b[3] & 0x0f) << 24) | int.from_bytes(b[4:7], "big")
            return ((b[3] & 0xf0) << 20) | int.from_bytes(b[0:3], "big")
        return int.from_bytes(b[4:8] if bit else b[0:4], "big")

    def _start_node(self, bits: int) -> int:
        if self.ip_version == 6 and bits == 32:
            if self._ipv4_start is None:
                node = 0
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._record(node, 0)
                self._ipv4_start = node
            return self._ipv4_start
        return 0

    def get(self, address):
        """The record for an address, or None when the database has none."""
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and self.ip_version == 4:
            mapped = ip.ipv4_mapped
            if mapped is None:
                return None
            ip = mapped
        bits = ip.max_prefixlen
        value = int(ip)
        node = self._start_node(bits)
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (value >> (bits - 1 - i)) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MmdbError("search tree ended inside the tree")
        offset = node - self.node_count - 16
        return self._data.decode(offset)[0]

"""Tests for the context layer: MMDB reader, address scope, secrets, enrichment."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ssguard_pro import intel as I  # noqa: E402
from ssguard_pro.classify import assess  # noqa: E402
from ssguard_pro.config import Config  # noqa: E402
from ssguard_pro.mmdb import METADATA_MARKER, MmdbError, Reader  # noqa: E402
from ssguard_pro.snapshot import Process, Socket  # noqa: E402
from ssguard_pro.watcher import bump, build_view, enrich_rows, public_row  # noqa: E402


# ───────────── a tiny MaxMind DB writer (just enough for the tests) ─────────────

def _enc(v) -> bytes:
    if isinstance(v, str):
        b = v.encode()
        if len(b) < 29:
            return bytes([(2 << 5) | len(b)]) + b
        assert len(b) < 29 + 256
        return bytes([(2 << 5) | 29, len(b) - 29]) + b          # size in the next byte
    if isinstance(v, bool):
        return bytes([0 | int(v), 14 - 7])
    if isinstance(v, int):
        n = max(1, (v.bit_length() + 7) // 8)
        return bytes([(6 << 5) | n]) + v.to_bytes(n, "big")
    if isinstance(v, dict):
        out = bytes([(7 << 5) | len(v)])
        for k, x in v.items():
            out += _enc(k) + _enc(x)
        return out
    if isinstance(v, list):
        out = bytes([len(v), 11 - 7])
        for x in v:
            out += _enc(x)
        return out
    raise TypeError(v)


def make_mmdb(path, prefix_bits: str, record: dict, db_type: str = "DBIP-City-Lite") -> None:
    """IPv4 database (24-bit records) with one network, given as its prefix bits."""
    n = len(prefix_bits)
    data = _enc(record)
    tree = b""
    for i, bit in enumerate(prefix_bits):
        nxt = i + 1 if i + 1 < n else n + 16          # last node points at the data (offset 0)
        left, right = (nxt, n) if bit == "0" else (n, nxt)
        tree += left.to_bytes(3, "big") + right.to_bytes(3, "big")
    meta = _enc({"node_count": n, "record_size": 24, "ip_version": 4,
                 "database_type": db_type, "build_epoch": 1700000000})
    Path(path).write_bytes(tree + b"\0" * 16 + data + METADATA_MARKER + meta)


CITY = {"country": {"iso_code": "PL", "names": {"en": "Poland"}},
        "city": {"names": {"en": "Bydgoszcz"}},
        "subdivisions": [{"names": {"en": "Kujawsko-Pomorskie"}}]}
ASN = {"autonomous_system_number": 12741, "autonomous_system_organization": "Netia SA"}


class MmdbTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.city = os.path.join(self.dir, I.CITY_DB)
        make_mmdb(self.city, "11010101", CITY)                   # 213.0.0.0/8

    def test_lookup_and_miss(self):
        with Reader(self.city) as r:
            self.assertEqual(r.database_type, "DBIP-City-Lite")
            self.assertEqual(r.get("213.216.115.26")["country"]["iso_code"], "PL")
            self.assertIsNone(r.get("8.8.8.8"))
            self.assertIsNone(r.get("2001:db8::1"))              # IPv6 in an IPv4 database

    def test_damaged_files_raise_mmdb_error(self):
        good = Path(self.city).read_bytes()
        cases = [b"", b"not a database at all" * 3, good[:-5], good.replace(METADATA_MARKER, b"x" * 14)]
        # every possible truncation of the data/tree must fail cleanly or still work
        cases += [good[:i] + good[good.index(METADATA_MARKER):] for i in range(0, 60, 3)]
        for i, blob in enumerate(cases):
            p = os.path.join(self.dir, f"bad{i}.mmdb")
            Path(p).write_bytes(blob)
            try:
                with Reader(p) as r:
                    r.get("213.1.1.1")
            except (MmdbError, ValueError):
                pass

    def test_pointer_loop_is_bounded(self):
        # a pointer that points at itself must stop at the depth limit
        p = os.path.join(self.dir, "loop.mmdb")
        tree = (1 + 16).to_bytes(3, "big") * 2                    # node 0 → data offset 0
        data = bytes([(1 << 5) | 0, 0])                           # pointer to offset 0
        meta = _enc({"node_count": 1, "record_size": 24, "ip_version": 4, "database_type": "x"})
        Path(p).write_bytes(tree + b"\0" * 16 + data + METADATA_MARKER + meta)
        with Reader(p) as r, self.assertRaises(MmdbError):
            r.get("1.2.3.4")

    def test_geo_fields(self):
        f = I.geo_fields(CITY, ASN)
        self.assertEqual(f, {"cc": "PL", "country": "Poland", "city": "Bydgoszcz",
                             "region": "Kujawsko-Pomorskie", "asn": 12741, "org": "Netia SA"})
        self.assertEqual(I.geo_fields({"country": {"iso_code": "<b>"}}, {"autonomous_system_number": -1}), {})
        self.assertEqual(I.geo_fields(None, "junk"), {})


class ScopeTest(unittest.TestCase):
    def test_scopes(self):
        self.assertEqual(I.scope("8.8.8.8"), "internet")
        self.assertEqual(I.scope("192.168.1.5"), "lan")
        self.assertEqual(I.scope("127.0.0.1"), "loopback")
        self.assertEqual(I.scope("fe80::1"), "link-local")
        self.assertEqual(I.scope("224.0.0.251"), "multicast")
        self.assertEqual(I.scope("*"), "any")
        self.assertEqual(I.scope("::ffff:8.8.8.8"), "internet")
        self.assertEqual(I.scope("garbage"), "other")


class RedactTest(unittest.TestCase):
    def r(self, *args):
        return I.redact_args(list(args))

    def test_key_value_and_flags(self):
        self.assertEqual(self.r("prog", "--password=hunter2"), ["prog", "--password=•••"])
        self.assertEqual(self.r("prog", "--token", "abc", "--port", "22"),
                         ["prog", "--token", "•••", "--port", "22"])
        self.assertEqual(self.r("API_KEY=xyz"), ["API_KEY=•••"])
        self.assertEqual(self.r("-H", "Authorization: Bearer abc.def"), ["-H", "Authorization: •••"])

    def test_urls(self):
        self.assertEqual(self.r("https://bob:s3cret@example.com/x"), ["https://bob:•••@example.com/x"])
        self.assertEqual(self.r("https://h/api?user=1&access_token=zzz&x=2"),
                         ["https://h/api?user=1&access_token=•••&x=2"])

    def test_opaque_strings_and_jwt(self):
        self.assertEqual(self.r("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"), ["•••"])
        self.assertEqual(self.r("x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig"), ["x=•••"])
        # ordinary arguments stay readable
        self.assertEqual(self.r("/usr/lib/chromium/chromium", "--type=renderer", "--lang=en-US"),
                         ["/usr/lib/chromium/chromium", "--type=renderer", "--lang=en-US"])


def _sock(raddr="8.8.8.8", rport=443, exe="/usr/bin/curl", name="curl", pid=None):
    return Socket("tcp", "ESTAB", "10.0.0.5", 50000, raddr, rport,
                  processes=[Process(pid=pid or os.getpid(), name=name, exe=exe)])


class BreakdownTest(unittest.TestCase):
    def test_points_add_up_to_score(self):
        cfg = Config()
        s = _sock(rport=4444, exe="/tmp/x", name="nc")
        a = assess(s, "out", cfg)
        self.assertEqual(sum(b[1] for b in a.breakdown), a.score)
        codes = [b[0] for b in a.breakdown]
        for c in ("internet", "suspect_port", "tempdir", "tool"):
            self.assertIn(c, codes)
        self.assertEqual([b[2] for b in a.breakdown], a.reasons)

    def test_whitelist_drops_network_points(self):
        cfg = Config()
        cfg.whitelist_ports = {50000}
        a = assess(_sock(), "out", cfg)
        self.assertEqual(a.breakdown, [])

    def test_bump_records_code(self):
        rows = build_view([_sock()], Config())[0]
        bump(rows[0], 3, "new listener on any address (port 1)", "new_listener_any")
        self.assertEqual(rows[0]["breakdown"][0], ["new_listener_any", 3, "new listener on any address (port 1)"])


class EnrichTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        make_mmdb(os.path.join(self.dir, I.CITY_DB), "00001000", CITY)                   # 8.0.0.0/8
        make_mmdb(os.path.join(self.dir, I.ASN_DB), "00001000", ASN, "DBIP-ASN-Lite")
        self.cfg = Config()
        self.cfg.geo_dir = self.dir
        self.cfg.reverse_dns = False
        self.cfg.packages = False

    def test_rows_get_peer_and_process_info(self):
        intel = I.Intel(self.cfg, background=False)
        rows = build_view([_sock()], self.cfg)[0]
        enrich_rows(rows, intel)
        row = public_row(rows[0])
        self.assertNotIn("sock", row)
        p = row["peer_info"]
        self.assertEqual((p["scope"], p["cc"], p["org"], p["service"]), ("internet", "PL", "Netia SA", "https"))
        self.assertEqual(row["proc_info"]["exe"], "/usr/bin/curl")
        self.assertEqual(row["proc_info"]["pid"], os.getpid())
        self.assertTrue(intel.geo_info["city"] and intel.geo_info["asn"])
        intel.close()

    def test_cmdline_only_for_warnings(self):
        intel = I.Intel(self.cfg, background=False)
        info_row = build_view([_sock()], self.cfg)[0]
        enrich_rows(info_row, intel)
        self.assertNotIn("cmdline", info_row[0]["proc_info"])          # INFO: no command line
        warn = build_view([_sock(exe="/tmp/x", name="x")], self.cfg)[0]
        enrich_rows(warn, intel)
        self.assertGreaterEqual(warn[0]["score"], 3)
        self.assertIn("cmdline", warn[0]["proc_info"])
        # the cached command line must not leak into a later INFO row of the same process
        again = build_view([_sock()], self.cfg)[0]
        enrich_rows(again, intel)
        self.assertNotIn("cmdline", again[0]["proc_info"])
        intel.close()

    def test_database_arriving_later_is_picked_up_soon(self):
        import shutil, time
        empty = tempfile.mkdtemp()
        cfg = Config()
        cfg.geo_dir, cfg.reverse_dns, cfg.packages = empty, False, False
        intel = I.Intel(cfg, background=False)
        self.assertNotIn("cc", intel.peer("8.8.8.8", 443, "tcp"))
        shutil.copy(os.path.join(self.dir, I.CITY_DB), empty)
        intel._geo_checked = time.time() - I.Intel.GEO_WAIT_EVERY - 1   # 30 s later, not 5 min
        self.assertEqual(intel.peer("8.8.8.8", 443, "tcp")["cc"], "PL")
        intel.close()

    def test_first_seen(self):
        intel = I.Intel(self.cfg, background=False)
        intel.note_new_connection("8.8.8.8")
        intel.note_new_connection("8.8.8.8")
        self.assertEqual(intel.peer("8.8.8.8", 443, "tcp")["seen"], 2)
        intel.close()



class NotifyTextTest(unittest.TestCase):
    def test_context_and_program_lines(self):
        from ssguard_pro.alerts import context_line, program_line
        self.assertEqual(context_line({"cc": "DE", "city": "Frankfurt", "asn": 60729, "org": "X", "host": "h.example"}),
                         "DE · Frankfurt · AS60729 X · h.example")
        self.assertEqual(context_line({}), "")
        self.assertEqual(program_line({"exe": "/tmp/x", "package": ""}), "/tmp/x (not from any package)")
        self.assertEqual(program_line({"exe": "/usr/bin/curl", "package": "curl"}), "/usr/bin/curl (curl)")
        self.assertEqual(program_line({"exe": "/usr/bin/curl"}), "/usr/bin/curl")


if __name__ == "__main__":
    unittest.main()

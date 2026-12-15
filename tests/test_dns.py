"""DNS answers → names for addresses (phase 4): the parser, the map, NFLOG framing."""
import random
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ssguard_pro.dns import (TYPE_A, TYPE_AAAA, TYPE_CNAME, DnsError, DnsMap, DnsListener, clean_name,
                             parse_response, udp_payload, ulog_payloads, _ulog_kind, ULOG_MSG_PACKET,
                             ULOG_A_PAYLOAD)
from ssguard_pro.netlink import attr, message


def qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def response(question: str, answers, rcode: int = 0) -> bytes:
    """A DNS response; answers: (owner, type, value, ttl); owner "@" = a pointer to the question."""
    msg = struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, 1, len(answers), 0, 0)
    msg += qname(question) + struct.pack(">HH", 1, 1)
    for owner, rtype, value, ttl in answers:
        msg += b"\xc0\x0c" if owner == "@" else qname(owner)
        if rtype == TYPE_A:
            data = socket.inet_aton(value)
        elif rtype == TYPE_AAAA:
            data = socket.inet_pton(socket.AF_INET6, value)
        else:
            data = qname(value)
        msg += struct.pack(">HHIH", rtype, 1, ttl, len(data)) + data
    return msg


def udp4(sport: int, payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", sport, 40000, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton("127.0.0.53"), socket.inet_aton("127.0.0.1"))
    return ip + udp


class ParseTest(unittest.TestCase):
    def test_cname_chain(self):
        msg = response("registry.ollama.ai", [("@", TYPE_CNAME, "edge.cdn.example.net", 300),
                                              ("edge.cdn.example.net", TYPE_A, "104.18.32.47", 60),
                                              ("edge.cdn.example.net", TYPE_AAAA, "2606:4700::1", 60)])
        q, recs = parse_response(msg)
        self.assertEqual(q, ["registry.ollama.ai"])
        self.assertEqual([r[1] for r in recs], [TYPE_CNAME, TYPE_A, TYPE_AAAA])
        m = DnsMap()
        m.learn(q, recs, now=1000)
        self.assertEqual(m.names("104.18.32.47", now=1001), ("registry.ollama.ai", "edge.cdn.example.net"))
        self.assertEqual(m.names("2606:4700::1", now=1001)[0], "registry.ollama.ai")
        self.assertEqual(m.names("104.18.32.47", now=1000 + 86401), ())       # expired
        self.assertEqual(m.names("9.9.9.9"), ())

    def test_refuses_bad_messages(self):
        good = response("a.example", [("@", TYPE_A, "1.2.3.4", 60)])
        loop = bytearray(good)
        loop[-16:-14] = b"\xc0\x2a"                      # owner pointer to itself / forward
        bad = [b"", good[:11], bytes(loop),
               good[:-2],                                # cut data
               struct.pack(">HHHHHH", 1, 0x0100, 1, 1, 0, 0) + good[12:],      # a query, not a response
               response("a.example", [("@", TYPE_A, "1.2.3.4", 60)], rcode=3),  # NXDOMAIN
               struct.pack(">HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\x3f" + b"a" * 10]
        for msg in bad:
            with self.assertRaises(DnsError, msg=msg[:20]):
                parse_response(msg)

    def test_fuzz_never_raises_anything_else(self):
        rnd = random.Random(7)
        base = response("x.example.com", [("@", TYPE_CNAME, "y.example.net", 60), ("y.example.net", TYPE_A, "1.1.1.1", 60)])
        for _ in range(3000):
            b = bytearray(base)
            for _ in range(rnd.randint(1, 6)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            b = bytes(b[:rnd.randint(0, len(b))]) if rnd.random() < 0.3 else bytes(b)
            try:
                q, recs = parse_response(b)
                DnsMap().learn(q, recs)
            except DnsError:
                pass

    def test_names_are_cleaned(self):
        self.assertEqual(clean_name("Example.COM."), "example.com")
        for bad in ("<img src=x>", "a b.com", "-x.com", "a..b", "x" * 300, ""):
            self.assertEqual(clean_name(bad), "", bad)
        m = DnsMap()
        m.learn(["<b>.evil"], [("<b>.evil", TYPE_A, "6.6.6.6", 60)])
        self.assertEqual(m.names("6.6.6.6"), ())

    def test_map_is_bounded(self):
        m = DnsMap(max_addrs=10, names_per_addr=3)
        for i in range(30):
            m.learn([f"n{i}.example"], [(f"n{i}.example", TYPE_A, f"10.0.0.{i}", 60),
                                        (f"n{i}.example", TYPE_A, "10.9.9.9", 60)])
        self.assertLessEqual(len(m), 10)
        self.assertEqual(len(m.names("10.9.9.9")), 3)
        self.assertEqual(m.names("10.9.9.9")[0], "n29.example")              # newest first


class FramingTest(unittest.TestCase):
    def test_udp_payload_and_nflog(self):
        dns = response("a.example", [("@", TYPE_A, "1.2.3.4", 60)])
        pkt = udp4(53, dns)
        self.assertEqual(udp_payload(pkt), (53, dns))
        self.assertIsNone(udp_payload(pkt[:20]))
        nl = message(_ulog_kind(ULOG_MSG_PACKET), 0, 0, struct.pack("=BBH", 2, 0, 0) + attr(ULOG_A_PAYLOAD, pkt))
        self.assertEqual(list(ulog_payloads(nl)), [pkt])
        m = DnsMap()
        fake = DnsListener.__new__(DnsListener)
        fake.map = m
        fake.handle(nl)
        self.assertEqual(m.names("1.2.3.4"), ("a.example",))
        fake.handle(message(_ulog_kind(ULOG_MSG_PACKET), 0, 0, struct.pack("=BBH", 2, 0, 0)
                            + attr(ULOG_A_PAYLOAD, udp4(5353, dns.replace(b"\x01a", b"\x01b")))))
        self.assertEqual(m.names("1.2.3.4"), ("a.example",))                 # not from port 53: ignored


if __name__ == "__main__":
    unittest.main()


DNS_SCRIPT = r'''
import json, os, socket, struct, subprocess, sys, tempfile, time
sys.path.insert(0, sys.argv[1])
import ssguard_pro.firewall as fwm
from ssguard_pro.rules import load_rules
fwm.load_rules = lambda d: load_rules(d, root_only=False)
tmp = tempfile.mkdtemp(); rules = os.path.join(tmp, "rules.d"); os.makedirs(rules)
json.dump({"rules": [{"id": "no-blocked", "action": "deny", "dest": {"host": "*.blocked.example", "port": 7200}}]},
          open(os.path.join(rules, "50-local.json"), "w"))
fw = fwm.Firewall(4242, mode="enforce", default_action="allow", rules_dir=rules)
fw.start()
def qname(n): return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"
def answer(name, ip):
    m = struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + qname(name) + struct.pack(">HH", 1, 1)
    return m + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
def child(port, timeout=2):
    code = ("import socket, errno, json\n"
            f"s = socket.socket(); s.settimeout({timeout})\n"
            f"try:\n s.connect(('10.9.9.2', {port})); r = 'connected'\n"
            "except socket.timeout: r = 'timeout'\n"
            "except OSError as e: r = errno.errorcode.get(e.errno, str(e))\n"
            "print(json.dumps(r))\n")
    return json.loads(subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True).stdout)
out = {"dns_active": fw.state()["dns"]["active"], "before": child(7200)}
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.53", 53))
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.bind(("127.0.0.1", 0))
srv.sendto(answer("api.blocked.example", "10.9.9.2"), cli.getsockname()); cli.recv(512)
time.sleep(0.3)
out["names"] = list(fw.names_for("10.9.9.2"))
out["after"] = child(7200)
out["other_port"] = child(7201, 1)
out["status"] = fw.status_for("tcp", "10.9.9.2", 7200)
fw.stop()
print(json.dumps(out))
'''


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class DnsNetnsTest(unittest.TestCase):
    def test_host_rule_blocks_by_name(self):
        import shutil
        import subprocess
        if not (shutil.which("unshare") and shutil.which("nft") and shutil.which("ip")):
            self.skipTest("needs unshare, ip and nft")
        setup = ("ip link set lo up && ip addr add 127.0.0.53/8 dev lo 2>/dev/null; ip link add d0 type dummy && "
                 'ip addr add 10.9.9.1/24 dev d0 && ip link set d0 up && exec "$0" -I -c "$1" "$2"')
        res = subprocess.run(["unshare", "-rn", "sh", "-c", setup, sys.executable, DNS_SCRIPT,
                              str(Path(__file__).resolve().parent.parent)],
                             capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            if "Operation not permitted" in res.stderr or "denied" in res.stderr:
                self.skipTest("user namespaces are not available here")
            self.fail(res.stderr[-2000:])
        out = __import__("json").loads(res.stdout.strip().splitlines()[-1])
        self.assertTrue(out["dns_active"])
        self.assertEqual(out["before"], "timeout")              # no name yet: allowed (nobody answers)
        self.assertEqual(out["names"], ["api.blocked.example"])
        self.assertEqual(out["after"], "ECONNREFUSED")          # the name is known: the host rule blocks
        self.assertEqual(out["other_port"], "timeout")
        self.assertEqual((out["status"]["action"], out["status"]["rule"]), ("deny", "no-blocked"))

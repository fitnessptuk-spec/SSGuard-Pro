"""Firewall phase 1 (shadow mode): python3 -m unittest discover -s tests"""
import ipaddress
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from ssguard_pro import netlink, nfqueue
from ssguard_pro.config import Config, load_config
from ssguard_pro.firewall import (Flow, Identifier, Firewall, FirewallStats, own_service_cgroup,
                                  ruleset)
from ssguard_pro.nfqueue import Queued, parse_ip, parse_packet_message
from ssguard_pro.rules import Decision
from ssguard_pro.snapshot import Process
from ssguard_pro.sockdiag import SocketOwners, proc_net_lookup
from ssguard_pro.ui import firewall_line
from ssguard_pro.watcher import Watcher

REPO = Path(__file__).resolve().parent.parent


def ipv4(src, dst, proto, sport, dport, frag=0):
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, frag, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return hdr + struct.pack(">HH", sport, dport) + b"\0" * 16


def ipv6(src, dst, proto, sport, dport, ext=b""):
    """ext: a hop-by-hop header (next header 0) placed before the L4 header."""
    hdr = struct.pack(">IHBB16s16s", 6 << 28, 20 + len(ext), 0 if ext else proto, 64,
                      ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed)
    return hdr + ext + struct.pack(">HH", sport, dport) + b"\0" * 16


class NetlinkTest(unittest.TestCase):
    def test_attr_padding_and_walk(self):
        data = netlink.attr(1, b"abc") + netlink.attr(0x4000 | 2, b"\x01\x02\x03\x04\x05")
        self.assertEqual(len(data) % 4, 0)
        self.assertEqual(netlink.attrs(data), {1: b"abc", 2: b"\x01\x02\x03\x04\x05"})

    def test_truncated_input_never_reads_past_the_end(self):
        msg = netlink.message(5, 0, 1, b"x" * 8)
        self.assertEqual(len(list(netlink.messages(msg))), 1)
        self.assertEqual(list(netlink.messages(msg[:-3])), [])
        self.assertEqual(netlink.attrs(b"\xff\x00\x01\x00abc"), {})
        bad = struct.pack("=IHHII", 3, 0, 0, 0, 0)   # length smaller than the header
        self.assertEqual(list(netlink.messages(bad)), [])


class NfqueueMessagesTest(unittest.TestCase):
    def test_config_bind_message(self):
        raw = nfqueue.config_message(4242, 7, nfqueue.cmd_attr(nfqueue.CMD_BIND))
        (kind, flags, seq, payload), = netlink.messages(raw)
        self.assertEqual(kind, (3 << 8) | 2)
        self.assertEqual(flags, netlink.NLM_F_REQUEST | netlink.NLM_F_ACK)
        self.assertEqual(seq, 7)
        self.assertEqual(struct.unpack(">H", payload[2:4])[0], 4242)   # res_id is big-endian
        self.assertEqual(netlink.attrs(payload, 4)[1], b"\x01\x00\x00\x00")

    def test_params_are_packed(self):
        a = nfqueue.params_attr(160, 2)
        self.assertEqual(netlink.attrs(a)[2], struct.pack(">IB", 160, 2))

    def test_verdict_message(self):
        for batch, kind in ((False, (3 << 8) | 1), (True, (3 << 8) | 3)):
            raw = nfqueue.verdict_message(4242, 99, nfqueue.NF_ACCEPT, batch=batch)
            (k, _f, _s, payload), = netlink.messages(raw)
            self.assertEqual(k, kind)
            self.assertEqual(netlink.attrs(payload, 4)[2], struct.pack(">II", 1, 99))

    def test_packet_message(self):
        pkt = ipv4("10.0.0.5", "1.1.1.1", 6, 40000, 443)
        payload = (b"\x02\x00" + struct.pack(">H", 4242)
                   + netlink.attr(1, struct.pack(">IHB", 17, 0x0800, 3))
                   + netlink.attr(16, struct.pack(">I", 1000))
                   + netlink.attr(17, struct.pack(">I", 100))
                   + netlink.attr(10, pkt))
        q = parse_packet_message(payload)
        self.assertEqual((q.packet_id, q.uid, q.gid), (17, 1000, 100))
        self.assertEqual(q.packet.key, ("tcp", "10.0.0.5", 40000, "1.1.1.1", 443))
        self.assertIsNone(parse_packet_message(b"\x02\x00\x10\x92"))   # no header attribute


class ParseIpTest(unittest.TestCase):
    def test_ipv4_tcp_udp(self):
        self.assertEqual(parse_ip(ipv4("192.168.1.2", "8.8.8.8", 17, 5353, 53)).key,
                         ("udp", "192.168.1.2", 5353, "8.8.8.8", 53))
        p = parse_ip(ipv4("192.168.1.2", "8.8.8.8", 6, 1, 2))
        self.assertEqual((p.family, p.proto), (4, "tcp"))

    def test_ipv4_fragment_has_no_ports(self):
        p = parse_ip(ipv4("10.0.0.1", "10.0.0.2", 17, 1, 2, frag=0x0010))
        self.assertEqual((p.sport, p.dport), (0, 0))

    def test_ipv6_plain_and_extension_header(self):
        p = parse_ip(ipv6("fd00::1", "2001:db8::2", 6, 50000, 443))
        self.assertEqual(p.key, ("tcp", "fd00::1", 50000, "2001:db8::2", 443))
        hop = bytes([6, 0]) + b"\0" * 6                  # hop-by-hop → TCP, 8 bytes
        p = parse_ip(ipv6("fd00::1", "2001:db8::2", 6, 50001, 80, ext=hop))
        self.assertEqual((p.proto, p.sport, p.dport), ("tcp", 50001, 80))

    def test_garbage(self):
        for raw in (b"", b"\x45", b"\x60" + b"\0" * 10, b"\x10" * 40, ipv4("1.1.1.1", "2.2.2.2", 6, 1, 2)[:21]):
            p = parse_ip(raw)
            self.assertTrue(p is None or (p.sport, p.dport) == (0, 0))
        self.assertEqual(parse_ip(ipv4("1.1.1.1", "2.2.2.2", 1, 0, 0)).proto, "1")


class ProcNetTest(unittest.TestCase):
    HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    def _root(self, tcp="", udp="", udp6=""):
        d = tempfile.mkdtemp()
        os.makedirs(f"{d}/net")
        for name, body in (("tcp", tcp), ("tcp6", ""), ("udp", udp), ("udp6", udp6)):
            Path(d, "net", name).write_text(self.HEADER + body)
        self.addCleanup(shutil.rmtree, d)
        return d

    def test_exact_tcp_match(self):
        # 10.0.0.5:40000 → 1.1.1.1:443, uid 1000, inode 555
        line = "   0: 0500000A:9C40 01010101:01BB 02 00000000:00000000 00:00000000 00000000  1000        0 555\n"
        self.assertEqual(proc_net_lookup("tcp", "10.0.0.5", 40000, "1.1.1.1", 443, self._root(tcp=line)), (555, 1000))
        self.assertIsNone(proc_net_lookup("tcp", "10.0.0.5", 40001, "1.1.1.1", 443, self._root(tcp=line)))

    def test_unconnected_udp_on_any_address(self):
        line = "   0: 00000000:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000   42        0 777\n"
        self.assertEqual(proc_net_lookup("udp", "192.168.1.9", 0xD431, "8.8.8.8", 53, self._root(udp=line)), (777, 42))

    def test_ipv4_mapped_in_udp6(self):
        # ::ffff:10.0.0.5 port 5000, connected to ::ffff:9.9.9.9 port 53
        local = "0000000000000000FFFF00000500000A"
        remote = "0000000000000000FFFF000009090909"
        line = f"   0: {local}:1388 {remote}:0035 01 00000000:00000000 00:00000000 00000000  1000        0 888\n"
        self.assertEqual(proc_net_lookup("udp", "10.0.0.5", 5000, "9.9.9.9", 53, self._root(udp6=line)), (888, 1000))


class SocketOwnersTest(unittest.TestCase):
    def _proc(self, layout):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for pid, inodes in layout.items():
            os.makedirs(f"{d}/{pid}/fd")
            for i, inode in enumerate(inodes):
                os.symlink(f"socket:[{inode}]", f"{d}/{pid}/fd/{i}")
            os.symlink("/dev/null", f"{d}/{pid}/fd/99")
        return d

    def test_finds_owner_and_caches_every_inode_seen(self):
        root = self._proc({100: [1, 2], 200: [3], 300: []})
        owners = SocketOwners(root)
        self.assertEqual(owners.find(2), 100)
        self.assertIn(3, owners._cache)          # pid 200 was scanned on the way (newest first)
        self.assertIsNone(owners.find(404))

    def test_dead_cached_pid_is_not_returned(self):
        root = self._proc({100: [1]})
        owners = SocketOwners(root)
        self.assertEqual(owners.find(1), 100)
        shutil.rmtree(f"{root}/100")
        self.assertIsNone(owners.find(1))

    def test_live_socket_of_this_process(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        c = socket.create_connection(srv.getsockname())
        self.addCleanup(c.close)
        self.addCleanup(srv.close)
        inode = os.fstat(c.fileno()).st_ino
        self.assertEqual(SocketOwners().find(inode, os.getuid()), os.getpid())


class IdentifierTest(unittest.TestCase):
    """sock_diag works without root for our own sockets."""

    def setUp(self):
        try:
            self.ident = Identifier()
        except OSError as e:
            self.skipTest(f"no NETLINK_SOCK_DIAG: {e}")
        self.addCleanup(self.ident.close)

    def _q(self, proto, src, sport, dst, dport):
        return Queued(packet_id=1, uid=os.getuid(), gid=None,
                      packet=nfqueue.Packet(4, proto, src, sport, dst, dport))

    def test_tcp_connection(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        c = socket.create_connection(srv.getsockname())
        self.addCleanup(c.close)
        self.addCleanup(srv.close)
        (la, lp), (ra, rp) = c.getsockname(), c.getpeername()
        flow = self.ident.identify(self._q("tcp", la, lp, ra, rp))
        self.assertEqual((flow.pid, flow.method), (os.getpid(), "diag"))
        self.assertTrue(flow.process.exe)

    def test_unconnected_udp(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.sendto(b"x", ("127.0.0.1", 9))
        flow = self.ident.identify(self._q("udp", "127.0.0.1", u.getsockname()[1], "127.0.0.1", 9))
        self.assertEqual(flow.pid, os.getpid())

    def test_gone_socket_keeps_the_uid(self):
        flow = self.ident.identify(self._q("tcp", "127.0.0.1", 1, "127.0.0.1", 2))
        self.assertEqual((flow.pid, flow.method, flow.uid), (None, "uid-only", os.getuid()))


class RulesetTest(unittest.TestCase):
    def test_ruleset(self):
        text = ruleset(4242)
        self.assertIn("delete table inet ssguard_pro", text)
        self.assertIn("queue flags bypass to 4242", text)    # fail-open
        self.assertIn('oifname "lo" accept', text)
        self.assertNotIn("cgroupv2", text)
        text = ruleset(7, "system.slice/ssguard-pro.service")
        self.assertIn('socket cgroupv2 level 2 "system.slice/ssguard-pro.service" accept', text)

    def test_own_cgroup_only_for_the_service(self):
        self.assertEqual(own_service_cgroup("0::/system.slice/ssguard-pro.service\n"),
                         "system.slice/ssguard-pro.service")
        self.assertIsNone(own_service_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"))
        self.assertIsNone(own_service_cgroup("0::/system.slice/ssguard.service\n"))


def _flow(exe="/usr/bin/ollama", daddr="1.2.3.4", dport=443, sport=40000, method="diag", ms=1.0,
          decision=None):
    p = Process(pid=10, name=Path(exe).name, exe=exe) if exe else None
    return Flow(ts=time.time(), proto="tcp", saddr="10.0.0.5", sport=sport, daddr=daddr, dport=dport,
                uid=1000, pid=10 if exe else None, process=p, method=method, identify_ms=ms,
                decision=decision or Decision("allow"))


class ShadowRecordTest(unittest.TestCase):
    def test_first_flow_per_program_and_destination(self):
        fw = Firewall()
        fw._record(_flow(sport=1))
        fw._record(_flow(sport=2))                       # same program, same destination
        fw._record(_flow(sport=3, daddr="5.6.7.8"))
        fw._record(_flow(sport=4, exe="/usr/bin/curl"))
        fw._record(_flow(sport=4, exe="/usr/bin/curl"))   # SYN retransmit: same 5-tuple
        firsts = [f.first for f in fw.drain()]
        self.assertEqual(firsts, [True, False, True, True])
        s = fw.state()
        self.assertEqual((s["flows"], s["would_ask"], s["identified_pct"]), (4, 3, 100.0))
        self.assertEqual(s["mode"], "shadow")

    def test_stats(self):
        st = FirewallStats()
        for ms, method in ((1, "diag"), (2, "diag"), (30, "uid-only")):
            st.add(_flow(method=method, ms=ms))
        s = st.snapshot()
        self.assertEqual((s["identified"], s["identified_pct"], s["lat_p95_ms"], s["lat_max_ms"]),
                         (2, 66.7, 30, 30))
        self.assertIsNone(FirewallStats().snapshot()["lat_avg_ms"])

    def test_firewall_line(self):
        line = firewall_line({"mode": "shadow", "flows": 3, "identified_pct": 100.0,
                              "lat_avg_ms": 0.5, "lat_p95_ms": 1.2, "would_ask": 2, "active": True})
        self.assertIn("never blocks", line)
        self.assertIn("would ask: 2", line)
        self.assertIn("stopped", firewall_line({"active": False, "error": "boom"}))


class WatcherEventsTest(unittest.TestCase):
    def test_would_ask_events_from_first_flows_only(self):
        cfg = Config(baseline_file="", state_file="", log_file="", state_group="",
                     geo=False, reverse_dns=False, packages=False)
        w = Watcher(cfg, mode="stream", color=False)
        self.addCleanup(w.intel.close)
        fw = Firewall()
        fw._record(_flow(sport=1))
        fw._record(_flow(sport=2))
        unknown = _flow(exe="", sport=3, daddr="9.9.9.9", method="uid-only")
        fw._record(unknown)
        w.firewall = fw
        evs = w._firewall_events()
        self.assertEqual([e.kind for e in evs], ["WOULD_ASK", "WOULD_ASK"])
        self.assertEqual(evs[0].process, "ollama(10)")
        self.assertEqual(evs[1].process, "(uid 1000)")
        self.assertEqual(evs[0].fw["method"], "diag")
        self.assertEqual(evs[0].to_dict()["fw"]["uid"], 1000)
        self.assertEqual(w.build_state([])["firewall"]["would_ask"], 2)


class ConfigTest(unittest.TestCase):
    def _load(self, body):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(body)
        self.addCleanup(os.unlink, fh.name)
        return load_config(fh.name)

    def test_firewall_section(self):
        cfg = self._load("[firewall]\nmode = shadow\nqueue = 7\n")
        self.assertEqual((cfg.firewall, cfg.firewall_queue), ("shadow", 7))
        cfg = self._load("[firewall]\nmode = enforce-everything\nqueue = 99999\n")
        self.assertEqual((cfg.firewall, cfg.firewall_queue), ("off", 65535))
        self.assertEqual(Config().firewall, "off")


NETNS_SCRIPT = textwrap.dedent(r'''
    import json, socket, subprocess, sys, time
    sys.path.insert(0, sys.argv[1])
    from ssguard_pro.firewall import Firewall
    fw = Firewall(4242)
    fw.start()
    child = """
    import socket, time
    s = socket.socket(); s.setblocking(False)
    try: s.connect(("10.9.9.2", 443))
    except BlockingIOError: pass
    s6 = socket.socket(socket.AF_INET6); s6.setblocking(False)
    try: s6.connect(("fd00::2", 8080))
    except BlockingIOError: pass
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"q", ("10.9.9.2", 53))
    time.sleep(1.5)
    """
    p = subprocess.Popen([sys.executable, "-I", "-c", child])
    time.sleep(1.0)
    flows = [dict(key=[f.proto, f.daddr, f.dport], pid=f.pid, method=f.method) for f in fw.drain()]
    p.wait()
    fw.stop()
    left = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
    print(json.dumps({"child": p.pid, "flows": flows, "left": left}))
''')


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("unshare") and shutil.which("nft")
                     and shutil.which("ip"), "needs Linux, unshare, ip and nft")
class NetnsIntegrationTest(unittest.TestCase):
    """The real thing – nftables + NFQUEUE – in a throw-away user and network namespace."""

    def test_shadow_mode_end_to_end(self):
        setup = ("ip link set lo up && ip link add d0 type dummy && ip addr add 10.9.9.1/24 dev d0 && "
                 "ip -6 addr add fd00::1/64 dev d0 nodad && ip link set d0 up && "
                 'exec "$0" -I -c "$1" "$2"')
        try:
            res = subprocess.run(["unshare", "-rn", "sh", "-c", setup, sys.executable, NETNS_SCRIPT, str(REPO)],
                                 capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            self.fail("netns test timed out")
        if res.returncode != 0:
            if "unshare" in res.stderr and ("Operation not permitted" in res.stderr or "denied" in res.stderr):
                self.skipTest("user namespaces are not available here")
            self.fail(res.stderr[-2000:])
        import json
        out = json.loads(res.stdout.strip().splitlines()[-1])
        keys = {tuple(f["key"]): f for f in out["flows"]}
        for key in (("tcp", "10.9.9.2", 443), ("tcp", "fd00::2", 8080), ("udp", "10.9.9.2", 53)):
            self.assertIn(key, keys)
            self.assertEqual(keys[key]["pid"], out["child"], key)
        self.assertEqual(out["left"], "")             # the table is gone after stop()


if __name__ == "__main__":
    unittest.main()

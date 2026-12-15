"""SSGuard Pro unit tests: python3 -m unittest discover -s tests"""
import tempfile
import time
import unittest
from ipaddress import ip_network
from pathlib import Path

from ssguard_pro.classify import assess, classify_direction
from ssguard_pro.config import Config, load_config
from ssguard_pro.events import Event
from ssguard_pro.snapshot import Process, Socket, parse_ss_output
from ssguard_pro.watcher import IGNORED_STATES, Watcher, build_view

SAMPLE_TEXT = """\
tcp   ESTAB   0      0      192.168.1.20:22   45.148.10.12:4444  users:(("sshd",pid=812,fd=3))
tcp   LISTEN  0      128    0.0.0.0:22        0.0.0.0:*          users:(("sshd",pid=812,fd=4))
udp   UNCONN  0      0      0.0.0.0:5353      0.0.0.0:*          users:(("avahi-daemon",pid=650,fd=12),("avahi-daemon",pid=650,fd=14))
tcp   LISTEN  0      128    0.0.0.0:9999      0.0.0.0:*
tcp   ESTAB   0      0      192.168.1.20:4711 93.184.216.34:443  users:(("firefox",pid=2210,fd=280))
tcp   TIME-WAIT 0    0      192.168.1.20:4712 93.184.216.34:443
udp   UNCONN  0      0      127.0.0.53%lo:53  0.0.0.0:*          users:(("systemd-resolve",pid=700,fd=17))
tcp   ESTAB   0      0      [::1]:22          [::1]:50000        users:(("sshd",pid=812,fd=10))
"""


def _sock(proto="tcp", state="ESTAB", laddr="192.168.1.20", lport=40000,
          raddr="192.168.1.5", rport=443, procs=()):
    s = Socket(proto=proto, state=state, laddr=laddr, lport=lport,
               raddr=raddr, rport=rport)
    s.processes = list(procs)
    return s


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.socks = parse_ss_output(SAMPLE_TEXT, enrich=False)

    def test_count(self):
        self.assertEqual(len(self.socks), 8)

    def test_process_extraction_and_dedup(self):
        avahi = [s for s in self.socks if s.lport == 5353 and s.laddr == "0.0.0.0"][0]
        self.assertEqual([(p.pid, p.name) for p in avahi.processes], [(650, "avahi-daemon")])

    def test_listeners(self):
        listen = [s for s in self.socks if s.is_listener]
        self.assertEqual(len(listen), 4)  # udp 5353, tcp 9999, tcp 22, udp 53

    def test_scope_and_v6(self):
        s53 = [s for s in self.socks if s.laddr == "127.0.0.53"][0]
        self.assertEqual((s53.laddr, s53.lport), ("127.0.0.53", 53))
        v6 = [s for s in self.socks if s.laddr == "::1"][0]
        self.assertEqual((v6.raddr, v6.rport), ("::1", 50000))

    def test_time_wait_state_kept_in_parse(self):
        tw = [s for s in self.socks if s.state == "TIME-WAIT"]
        self.assertEqual(len(tw), 1)
        self.assertIn("TIME-WAIT", IGNORED_STATES)


class DirectionTests(unittest.TestCase):
    def test_inbound_on_listening_port(self):
        s = _sock(lport=22, rport=51000)
        self.assertEqual(classify_direction(s, {22}, {("0.0.0.0", 22)}), "in")

    def test_outbound_ephemeral_to_443(self):
        s = _sock(lport=4711, rport=443)
        self.assertEqual(classify_direction(s, {22}, {("0.0.0.0", 22)}), "out")

    def test_listener(self):
        s = _sock(state="LISTEN", laddr="0.0.0.0", lport=22, raddr="0.0.0.0", rport=0)
        self.assertEqual(classify_direction(s, {22}, {("0.0.0.0", 22)}), "listen")


class AssessTests(unittest.TestCase):
    def test_public_inbound_on_ssh(self):
        cfg = Config()
        s = _sock(lport=22, raddr="45.148.10.12", rport=4444)
        a = assess(s, "in", cfg)
        self.assertEqual(a.score, 7)   # public(2) + inbound(2) + port 4444(3)
        self.assertEqual(a.level, "CRITICAL")
        self.assertFalse(a.whitelisted)

    def test_whitelist_cidr_clears_network_part(self):
        cfg = Config()
        cfg.whitelist_cidrs = [ip_network("45.148.10.0/24")]
        s = _sock(lport=22, raddr="45.148.10.12", rport=4444)
        a = assess(s, "in", cfg)
        self.assertTrue(a.whitelisted)
        self.assertEqual(a.score, 0)

    def test_whitelist_port_keeps_proc_flags(self):
        cfg = Config()
        cfg.whitelist_ports = {22}
        evil = Process(pid=100, name="nc", exe="/tmp/nc", cwd="/tmp")
        s = _sock(lport=22, raddr="45.148.10.12", rport=4444, procs=[evil])
        a = assess(s, "in", cfg)
        self.assertTrue(a.whitelisted)
        self.assertEqual(a.score, 8)   # not deleted: /tmp(4) + nc(4)
        self.assertEqual(a.level, "CRITICAL")

    def test_deleted_binary(self):
        cfg = Config()
        p = Process(pid=101, name="evil", exe="/usr/bin/evil", exe_deleted=True)
        a = assess(_sock(procs=[p]), "out", cfg)
        self.assertEqual(a.score, 5)
        self.assertIn("deleted from disk", a.reasons[0])

    def test_temp_dir_process(self):
        cfg = Config()
        p = Process(pid=102, name="x", exe="/tmp/x", cwd="/tmp")
        a = assess(_sock(procs=[p]), "out", cfg)
        self.assertEqual(a.score, 4)

    def test_suspect_name(self):
        cfg = Config()
        p = Process(pid=103, name="nc", exe="/usr/bin/nc")
        a = assess(_sock(procs=[p]), "out", cfg)
        self.assertEqual(a.score, 4)

    def test_suspect_remote_port_outbound(self):
        cfg = Config()
        a = assess(_sock(raddr="185.220.101.5", rport=31337), "out", cfg)
        self.assertEqual(a.score, 5)   # public(2) + port 31337(3)
        self.assertEqual(a.level, "WARN")

    def test_plain_outbound_https_is_info(self):
        cfg = Config()
        a = assess(_sock(raddr="93.184.216.34"), "out", cfg)
        self.assertEqual(a.score, 2)
        self.assertEqual(a.level, "INFO")

    def test_private_remote_lan_is_info(self):
        cfg = Config()
        a = assess(_sock(), "out", cfg)
        self.assertEqual(a.score, 0)


class BuildViewTests(unittest.TestCase):
    def test_time_wait_excluded_and_sorting(self):
        cfg = Config()
        socks = parse_ss_output(SAMPLE_TEXT, enrich=False)
        rows, cm, lm, keys, ports = build_view(socks, cfg)
        self.assertEqual(len(cm), 3)        # 3 × ESTAB (TIME-WAIT filtered out)
        self.assertEqual(len(lm), 4)        # listeners: udp5353, tcp9999, tcp22, udp53
        self.assertIn(9999, ports)
        # most dangerous first
        self.assertEqual(rows[0]["level"], "CRITICAL")


def _cfg():
    """Test config – no files in the home directory."""
    return Config(baseline_file="", state_file="", log_file="")


class DiffTests(unittest.TestCase):
    def test_new_listener_alerts_once(self):
        cfg = _cfg()
        w = Watcher(cfg, mode="stream", color=False)
        socks = parse_ss_output("tcp   LISTEN  0      128    0.0.0.0:9999   0.0.0.0:*",
                                enrich=False)
        _, cm, lm, _, _ = build_view(socks, cfg)
        evs = w._diff(cm, lm)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].kind, "ALERT")      # new listener on 0.0.0.0 = 3 pts
        self.assertIn("new listener", evs[0].reasons[0])
        w.prev_conns, w.prev_listens = cm, lm
        self.assertEqual(w._diff(cm, lm), [])       # no repeat

    def test_new_connection_closed(self):
        cfg = _cfg()
        w = Watcher(cfg, mode="stream", color=False)
        socks = parse_ss_output(
            "tcp   ESTAB   0      0      192.168.1.20:4711 93.184.216.34:443  users:((\"firefox\",pid=2210,fd=280))",
            enrich=False)
        _, cm, lm, _, _ = build_view(socks, cfg)
        evs = w._diff(cm, lm)
        self.assertEqual([e.kind for e in evs], ["NEW"])   # 2 pts < threshold 3
        w.prev_conns, w.prev_listens = cm, lm
        evs2 = w._diff({}, {})
        self.assertEqual([e.kind for e in evs2], ["CLOSED"])


class ConfigTests(unittest.TestCase):
    def test_load_config(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ssguard-pro.conf"
            p.write_text(
                "[watch]\ninterval = 1\nalert_threshold = 2\n\n"
                "[whitelist]\nports = 22, 2049\nremote_cidrs = 10.0.0.0/8\n"
                "processes = Firefox, SSHD\n\n"
                "[rules]\nparanoid = on\n\n"
                "[alerts]\nnotify = off\nlog_file =\n",
                encoding="utf-8")
            cfg = load_config(p)
            self.assertEqual(cfg.interval, 1.0)
            self.assertEqual(cfg.alert_threshold, 2)
            self.assertEqual(cfg.whitelist_ports, {22, 2049})
            self.assertEqual(len(cfg.whitelist_cidrs), 1)
            self.assertEqual(cfg.whitelist_processes, {"firefox", "sshd"})
            self.assertTrue(cfg.paranoid)
            self.assertFalse(cfg.notify)
            self.assertEqual(cfg.log_file, "")


class EventTests(unittest.TestCase):
    def test_to_dict_has_iso_ts(self):
        ev = Event(ts=time.time(), kind="ALERT", level="WARN", score=4)
        d = ev.to_dict()
        self.assertIn("ts_iso", d)
        self.assertTrue(d["ts_iso"].startswith(time.strftime("%Y")))


if __name__ == "__main__":
    unittest.main()

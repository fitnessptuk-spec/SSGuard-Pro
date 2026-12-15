"""Firewall phase 3: prompts and the control socket – python3 -m unittest discover -s tests"""
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from ssguard_pro.config import Config, load_config
from ssguard_pro.control import MAX_LINE, ControlServer
from ssguard_pro.firewall import MAX_HOLD, Firewall, Flow, Prompt, rule_for_answer, rule_from_request
from ssguard_pro.nfqueue import Packet, Queued
from ssguard_pro.rules import Decision, load_rules, parse_rule, replace_rule
from ssguard_pro.snapshot import Process
from ssguard_pro.ui import firewall_line
from ssguard_pro.watcher import decision_event

REPO = Path(__file__).resolve().parent.parent


def _flow(exe="/usr/bin/ollama", unit="", uid=1000, daddr="104.18.1.1", dport=443):
    p = Process(pid=10, name="ollama", exe=exe) if exe else None
    return Flow(ts=time.time(), proto="tcp", saddr="10.0.0.5", sport=40000, daddr=daddr, dport=dport,
                uid=uid, pid=10 if exe else None, process=p, unit=unit, method="diag")


class Client:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(3)
        self.s.connect(path)
        self.f = self.s.makefile("rw")

    def send(self, obj_or_text):
        self.f.write((obj_or_text if isinstance(obj_or_text, str) else json.dumps(obj_or_text)) + "\n")
        self.f.flush()

    def read(self):
        return json.loads(self.f.readline())

    def close(self):
        self.f.close()
        self.s.close()


class ControlServerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = os.path.join(self.dir, "sub", "control.sock")
        self.got = []
        self.srv = ControlServer(self.path, "", hello=lambda: {"type": "hello", "n": 1},
                                 on_message=lambda peer, msg: (self.got.append((peer, msg)),
                                                               {"type": "echo", "msg": msg})[1])
        self.srv.start()
        self.addCleanup(self.srv.close)

    def test_hello_reply_broadcast_and_peer_credentials(self):
        c = Client(self.path)
        self.addCleanup(c.close)
        self.assertEqual(c.read(), {"type": "hello", "n": 1})
        c.send({"type": "verdict", "id": "p1"})
        self.assertEqual(c.read()["msg"]["id"], "p1")
        peer, _ = self.got[0]
        self.assertEqual((peer["uid"], peer["pid"]), (os.getuid(), os.getpid()))
        c.send({"type": "ping"})
        self.assertEqual(c.read(), {"type": "pong"})
        self.srv.broadcast({"type": "prompt", "x": "zażółć"})
        self.assertEqual(c.read()["x"], "zażółć")
        for _ in range(50):
            if self.srv.clients == 1:
                break
            time.sleep(0.02)
        self.assertEqual(self.srv.clients, 1)

    def test_owner_only_without_a_group(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_garbage_and_oversized_lines(self):
        c = Client(self.path)
        self.addCleanup(c.close)
        c.read()
        c.send("not json")
        self.assertEqual(c.read()["type"], "error")
        c.send("[1, 2]")
        self.assertEqual(c.read()["type"], "error")
        c.s.sendall(b"x" * (MAX_LINE + 10))           # no newline: the client is dropped
        c.s.settimeout(3)
        self.assertEqual(c.s.recv(10), b"")

    def test_stale_socket_is_replaced_and_close_removes_it(self):
        self.srv.close()
        stale = socket.socket(socket.AF_UNIX)
        stale.bind(self.path)
        stale.close()
        srv = ControlServer(self.path, "")
        srv.start()
        c = Client(self.path)
        c.read()
        c.close()
        srv.close()
        self.assertFalse(os.path.exists(self.path))


class AnswerTest(unittest.TestCase):
    def _fw(self, **kw):
        fw = Firewall(mode="enforce", default_action="ask", **kw)
        fw._sent = []
        fw._send = lambda pid, action: fw._sent.append((pid, action))
        return fw

    def _pending(self, fw, flow=None, pid="p1", packets=(7, 8)):
        flow = flow or _flow()
        p = Prompt(id=pid, key=(flow.app_key, flow.daddr, flow.dport, flow.proto), flow=flow,
                   packets=list(packets), created=time.time(), expires=time.time() + 30)
        fw._pending[pid] = p
        fw._by_key[p.key] = p
        return p

    def test_validation(self):
        fw = self._fw()
        self._pending(fw)
        for bad in ({"id": "p1", "action": "maybe"}, {"id": 5, "action": "allow"},
                    {"id": "p1", "action": "allow", "scope": "ever"},
                    {"id": "p1", "action": "allow", "target": "galaxy"}):
            self.assertEqual(fw.answer({}, bad)["type"], "error", bad)
        self.assertIn("no such prompt", fw.answer({}, {"id": "p2", "action": "allow"})["error"])
        self.assertIsNone(fw.answer({"uid": 1}, {"id": "p1", "action": "allow"}))
        self.assertEqual(fw.on_message({}, {"type": "nope"})["type"], "error")

    def test_once_releases_the_held_packets_without_a_rule(self):
        fw = self._fw()
        self._pending(fw)
        with redirect_stderr(io.StringIO()):
            fw._apply_answer("p1", "deny", "once", "destination", {"uid": 1000, "pid": 1})
        self.assertEqual(fw._sent, [(7, "deny"), (8, "deny")])
        self.assertEqual((fw.session_rules, fw._pending), ([], {}))
        flow, = fw.drain()
        self.assertEqual((flow.decision.how, flow.decision.scope), ("user", "once"))

    def test_session_anywhere_settles_other_prompts_of_the_program(self):
        fw = self._fw()
        self._pending(fw, pid="p1", packets=[1])
        self._pending(fw, flow=_flow(daddr="1.1.1.1", dport=80), pid="p2", packets=[2])
        self._pending(fw, flow=_flow(exe="/usr/bin/curl"), pid="p3", packets=[3])
        with redirect_stderr(io.StringIO()):
            fw._apply_answer("p1", "allow", "session", "anywhere", {"uid": 1000})
        self.assertEqual(sorted(fw._sent), [(1, "allow"), (2, "allow")])
        self.assertEqual(list(fw._pending), ["p3"])           # curl still waits
        self.assertEqual(fw.session_rules[0].exe, "/usr/bin/ollama")
        self.assertEqual(fw.decide(_flow(daddr="9.9.9.9")).action, "allow")

    def test_forever_writes_a_rule_file(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        fw = self._fw(rules_dir=d)
        self._pending(fw)
        import ssguard_pro.firewall as fwm
        from ssguard_pro.rules import load_rules
        orig = fwm.load_rules
        fwm.load_rules = lambda p: load_rules(p, root_only=False)
        self.addCleanup(setattr, fwm, "load_rules", orig)
        with redirect_stderr(io.StringIO()):
            fw._apply_answer("p1", "deny", "forever", "port", {"uid": 1000})
        saved = json.loads(Path(d, "50-local.json").read_text())["rules"][0]
        self.assertEqual((saved["action"], saved["dest"]), ("deny", {"port": 443, "proto": "tcp"}))
        self.assertEqual(saved["by"], "uid 1000")
        self.assertEqual([r.id for r in fw.rules], [saved["id"]])

    def test_forever_without_a_rules_dir_holds_until_restart(self):
        fw = self._fw()
        self._pending(fw)
        with redirect_stderr(io.StringIO()):
            fw._apply_answer("p1", "allow", "forever", "destination", {"uid": 1000})
        self.assertEqual(len(fw.session_rules), 1)

    def test_timeout(self):
        fw = self._fw(timeout_action="deny")
        p = self._pending(fw)
        p.expires = time.time() - 1
        fw._service_prompts()
        self.assertEqual(fw._sent, [(7, "deny"), (8, "deny")])
        self.assertEqual(fw.drain()[0].decision.how, "timeout")
        self.assertEqual(fw.stats.timeouts, 1)

    def test_hold_groups_packets_of_one_connection_target(self):
        fw = self._fw()
        q = lambda i: Queued(packet_id=i, uid=1000, gid=None, packet=Packet(4, "tcp", "10.0.0.5", 1, "1.2.3.4", 443))
        self.assertTrue(fw._hold(q(1), _flow(daddr="1.2.3.4")))
        self.assertTrue(fw._hold(q(2), _flow(daddr="1.2.3.4")))
        self.assertEqual(len(fw._pending), 1)
        self.assertEqual(next(iter(fw._pending.values())).packets, [1, 2])
        info = fw.pending_prompts()[0]
        self.assertEqual((info["daddr"], info["dport"], info["app"]["exe"]), ("1.2.3.4", 443, "/usr/bin/ollama"))

    def test_verdict_for_asks_only_with_a_client(self):
        fw = Firewall(mode="enforce", default_action="ask", ask_fallback="deny")
        fw._ident = type("I", (), {"identify": lambda self, q: _flow()})()
        q = Queued(packet_id=1, uid=1000, gid=None, packet=Packet(4, "tcp", "10.0.0.5", 1, "1.2.3.4", 443))
        verdict, _mark, flow = fw._verdict_for(q)                 # nobody connected
        self.assertEqual((flow.decision.action, flow.decision.how), ("deny", "no-client"))
        fw.control = type("C", (), {"clients": 1})()
        self.assertIsNone(fw._verdict_for(q)[0])                 # held
        shadow = Firewall(mode="shadow", default_action="ask")
        shadow._ident = fw._ident
        self.assertEqual(shadow._verdict_for(q)[2].decision.action, "ask")


class ConsoleControlTest(unittest.TestCase):
    """hold (wait on a prompt) and set-rule (allow/block from the console)."""

    def _fw(self, d):
        fw = Firewall(mode="enforce", default_action="ask", rules_dir=d)
        fw._sent = []
        fw._send = lambda pid, action: fw._sent.append((pid, action))
        return fw

    def test_hold_stops_the_countdown(self):
        fw = self._fw("")
        f = _flow()
        p = Prompt(id="p1", key=(f.app_key, f.daddr, f.dport, f.proto), flow=f, packets=[1],
                   created=time.time(), expires=time.time() + 1, info={"id": "p1"})
        fw._pending["p1"] = p
        with redirect_stderr(io.StringIO()):
            self.assertIsNone(fw.hold({"uid": 1000}, {"type": "hold", "id": "p1"}))
        self.assertGreater(p.expires, time.time() + MAX_HOLD - 5)
        self.assertTrue(p.info["held"])
        fw._service_prompts()
        self.assertEqual(fw._sent, [])                      # not timed out
        self.assertEqual(fw.on_message({}, {"type": "hold", "id": "p9"})["type"], "error")

    def test_rule_from_request(self):
        r = rule_from_request({"action": "deny", "app": {"exe": "/usr/bin/curl"}, "target": "destination",
                               "ip": "1.2.3.4", "port": 443, "proto": "tcp"})
        self.assertEqual((r["action"], r["app"], r["dest"]),
                         ("deny", {"exe": "/usr/bin/curl"}, {"ip": "1.2.3.4", "port": 443, "proto": "tcp"}))
        r = rule_from_request({"action": "allow", "app": {"unit": "ollama.service"}, "target": "anywhere"})
        self.assertNotIn("dest", r)
        parse_rule(r)
        for bad in ({"action": "maybe", "app": {"exe": "/x"}, "target": "anywhere"},
                    {"action": "allow", "app": {"exe": "/usr/*"}, "target": "anywhere"},
                    {"action": "allow", "app": {"exe": "relative"}, "target": "anywhere"},
                    {"action": "allow", "app": {"exe": "/x", "unit": "y"}, "target": "anywhere"},
                    {"action": "allow", "app": {"user": True}, "target": "anywhere"},
                    {"action": "allow", "app": {"unit": "a b"}, "target": "anywhere"},
                    {"action": "allow", "app": {"exe": "/x"}, "target": "destination", "ip": "nope",
                     "port": 1, "proto": "tcp"},
                    {"action": "allow", "app": {"exe": "/x"}, "target": "port", "port": 0, "proto": "tcp"},
                    {"action": "allow", "app": {"exe": "/x"}, "target": "port", "port": 80, "proto": "icmp"},
                    {"action": "allow", "app": "any", "target": "anywhere"}):
            with self.assertRaises(ValueError, msg=bad):
                rule_from_request(bad)

    def test_set_rule_flips_allowed_and_blocked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        fw = self._fw(d)
        req = {"type": "set-rule", "action": "allow", "app": {"exe": "/usr/bin/ollama"},
               "target": "destination", "ip": "104.18.1.1", "port": 443, "proto": "tcp"}
        with redirect_stderr(io.StringIO()):
            self.assertIsNone(fw.on_message({"uid": 1000}, req))
            fw._service_prompts()
            self.assertEqual(fw.status_for("tcp", "104.18.1.1", 443, exe="/usr/bin/ollama")["action"], "allow")
            fw.on_message({"uid": 1000}, dict(req, action="deny"))
            fw._service_prompts()
        st = fw.status_for("tcp", "104.18.1.1", 443, exe="/usr/bin/ollama")
        self.assertEqual(st["action"], "deny")
        self.assertIn("/usr/bin/ollama", st["describe"])
        rules, _ = load_rules(d, root_only=False)
        self.assertEqual([r.action for r in rules], ["deny"])          # replaced, not stacked
        # other programs and other destinations are untouched by it
        self.assertEqual(fw.status_for("tcp", "104.18.1.1", 443, exe="/usr/bin/curl")["action"], "ask")
        self.assertEqual(fw.on_message({}, dict(req, port=0))["type"], "error")

    def test_replace_keeps_other_rules(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        base = {"app": {"exe": "/usr/bin/a"}, "dest": {"port": 443, "proto": "tcp"}}
        replace_rule(d, dict(base, id="r1", action="allow"))
        replace_rule(d, {"id": "r2", "action": "allow", "app": {"exe": "/usr/bin/b"}})
        _, n = replace_rule(d, dict(base, id="r3", action="deny"))
        self.assertEqual(n, 1)
        rules, _ = load_rules(d, root_only=False)
        self.assertEqual(sorted(r.id for r in rules), ["r2", "r3"])


    def test_host_rules_list_update_delete(self):
        from ssguard_pro.dns import TYPE_A
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        Path(d, "00-system.json").write_text(json.dumps({"rules": [{"id": "sys", "action": "allow",
                                                                    "app": {"unit": "systemd-resolved.service"}}]}))
        fw = self._fw(d)
        fw._dns = object()                                   # as if the listener ran
        fw.dns_map.learn(["registry.ollama.ai"], [("registry.ollama.ai", TYPE_A, "104.18.1.1", 300)])
        req = {"type": "set-rule", "action": "deny", "app": {"exe": "/usr/bin/ollama"},
               "target": "host", "host": "Registry.Ollama.AI", "port": 443, "proto": "tcp"}
        self.assertEqual(fw.on_message({}, dict(req, host="<b>"))["type"], "error")
        with redirect_stderr(io.StringIO()):
            fw.on_message({"uid": 1000}, req)
            fw._service_prompts()
        st = fw.status_for("tcp", "104.18.1.1", 443, exe="/usr/bin/ollama")
        self.assertEqual((st["action"], st["names"]), ("deny", ["registry.ollama.ai"]))
        self.assertEqual(fw.status_for("tcp", "104.18.9.9", 443, exe="/usr/bin/ollama")["action"], "ask")
        # the console's list: the system rule is read-only, ours is not
        with mock.patch("ssguard_pro.firewall.load_rules", lambda dd: load_rules(dd, root_only=False)):
            fw.reload_rules(force=True)
            listed = {r["id"]: r for r in fw.list_rules()["rules"]}
            mine = next(i for i in listed if i != "sys")
            self.assertFalse(listed["sys"]["editable"])
            self.assertTrue(listed[mine]["editable"])
            with redirect_stderr(io.StringIO()):
                fw.on_message({}, {"type": "update-rule", "id": mine, "action": "allow"})
                fw._service_prompts()
                self.assertEqual(fw.status_for("tcp", "104.18.1.1", 443, exe="/usr/bin/ollama")["action"], "allow")
                fw.on_message({}, {"type": "delete-rule", "id": "sys"})   # not ours: refused
                fw.on_message({}, {"type": "delete-rule", "id": mine})
                fw._service_prompts()
            self.assertEqual([r["id"] for r in fw.list_rules()["rules"]], ["sys"])
        self.assertEqual(fw.on_message({}, {"type": "update-rule", "id": "x"})["type"], "error")
        # a prompt answered "this name" writes a host rule
        f = _flow()
        f.names = ("registry.ollama.ai",)
        self.assertEqual(rule_for_answer(f, "allow", "host", "x")["dest"],
                         {"host": "registry.ollama.ai", "port": 443, "proto": "tcp"})
        self.assertEqual(rule_for_answer(_flow(), "allow", "host", "x")["dest"]["ip"], "104.18.1.1")


    def test_reset_and_restore(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        Path(d, "00-system.json").write_text(json.dumps({"rules": [{"id": "sys", "action": "allow",
                                                                    "app": {"unit": "systemd-resolved.service"}}]}))
        fw = self._fw(d)
        with mock.patch("ssguard_pro.firewall.load_rules", lambda dd: load_rules(dd, root_only=False)), \
                redirect_stderr(io.StringIO()):
            for exe in ("/usr/bin/a", "/usr/bin/b"):
                fw.on_message({}, {"type": "set-rule", "action": "deny", "app": {"exe": exe}, "target": "anywhere"})
            fw.session_rules = [parse_rule({"id": "s1", "action": "allow", "app": {"exe": "/usr/bin/c"}}, "session")]
            fw._service_prompts()
            self.assertEqual(len(fw.list_rules()["rules"]), 4)
            self.assertFalse(fw.list_rules()["restorable"])
            fw.on_message({}, {"type": "reset-rules"})
            fw._service_prompts()
            listed = fw.list_rules()
            self.assertEqual([r["id"] for r in listed["rules"]], ["sys"])      # the system rule stays
            self.assertTrue(listed["restorable"])
            self.assertTrue(Path(d, "50-local.json.bak").is_file())
            # a rule added after the reset survives the restore
            fw.on_message({}, {"type": "set-rule", "action": "allow", "app": {"exe": "/usr/bin/z"}, "target": "anywhere"})
            fw.on_message({}, {"type": "restore-rules"})
            fw._service_prompts()
            listed = fw.list_rules()
            self.assertEqual(len(listed["rules"]), 5)
            self.assertFalse(listed["restorable"])
            self.assertEqual(fw.status_for("tcp", "1.1.1.1", 443, exe="/usr/bin/a")["action"], "deny")
            self.assertEqual(fw.status_for("tcp", "1.1.1.1", 443, exe="/usr/bin/c")["action"], "allow")
            # nothing left to restore: an error, nothing changes
            sent = []
            fw.control = mock.Mock(broadcast=sent.append)
            fw.on_message({}, {"type": "restore-rules"})
            fw._service_prompts()
            self.assertEqual(sent[-1]["type"], "error")
            self.assertEqual(len(fw.list_rules()["rules"]), 5)


    def test_unknown_program_gets_narrow_targets(self):
        fw = self._fw("")
        f = _flow(exe="")                                    # only the uid is known
        p = Prompt(id="p1", key=(f.app_key, f.daddr, f.dport, f.proto), flow=f, packets=[1],
                   created=time.time(), expires=time.time() + 60, info={"id": "p1"})
        fw._pending["p1"] = p
        info = fw._prompt_info(p, enrich=False)
        self.assertEqual((info["targets"], info["app_known"]), (["destination", "host"], False))
        for target in ("anywhere", "port"):
            self.assertEqual(fw.on_message({}, {"type": "verdict", "id": "p1", "action": "allow",
                                                "scope": "forever", "target": target})["type"], "error")
        self.assertIsNone(fw.on_message({}, {"type": "verdict", "id": "p1", "action": "allow",
                                             "scope": "forever", "target": "destination"}))
        # even if one slipped through, the rule names the address
        self.assertEqual(rule_for_answer(f, "allow", "anywhere", "x")["dest"],
                         {"ip": "104.18.1.1", "port": 443, "proto": "tcp"})
        with self.assertRaises(ValueError):
            rule_from_request({"action": "allow", "app": {"user": 1000}, "target": "anywhere"})
        known = _flow()
        self.assertIn("anywhere", fw._prompt_info(Prompt(id="p2", key=(), flow=known, packets=[], created=0,
                                                         expires=0, info={}), enrich=False)["targets"])

    def test_broad_rules_are_flagged(self):
        self.assertTrue(parse_rule({"id": "a", "action": "allow", "app": {"user": 1000}}).broad)
        self.assertTrue(parse_rule({"id": "a", "action": "deny", "dest": {"port": 25}}).broad)
        self.assertFalse(parse_rule({"id": "a", "action": "allow", "app": {"user": 1000},
                                     "dest": {"ip": "1.2.3.4"}}).broad)
        self.assertFalse(parse_rule({"id": "a", "action": "allow", "app": {"exe": "/usr/bin/x"}}).broad)


class RuleForAnswerTest(unittest.TestCase):
    def test_targets_and_app(self):
        r = rule_for_answer(_flow(), "allow", "destination", "x")
        self.assertEqual(r["dest"], {"ip": "104.18.1.1", "port": 443, "proto": "tcp"})
        self.assertEqual(r["app"], {"exe": "/usr/bin/ollama"})
        self.assertNotIn("dest", rule_for_answer(_flow(), "allow", "anywhere", "x"))
        self.assertEqual(rule_for_answer(_flow(exe=""), "deny", "port", "x")["app"], {"user": 1000})
        self.assertEqual(rule_for_answer(_flow(exe="", unit="a.service"), "deny", "port", "x")["app"],
                         {"unit": "a.service"})
        for target in ("destination", "port", "anywhere"):
            parse_rule(rule_for_answer(_flow(), "deny", target, "x"))   # always a valid rule


class EventTextTest(unittest.TestCase):
    def test_kinds(self):
        rule = parse_rule({"id": "r", "action": "deny"})
        cases = [
            (Decision("allow", how="user", scope="session"), True, "ALLOWED", "until restart"),
            (Decision("deny", rule, how="user", scope="forever"), True, "BLOCKED", "always"),
            (Decision("deny", how="timeout"), True, "BLOCKED", "no answer"),
            (Decision("allow", how="no-client"), True, "WOULD_ASK", "no bar"),
            (Decision("ask"), False, "WOULD_ASK", "shadow"),
            (Decision("deny", rule), False, "WOULD_BLOCK", "rule r"),
        ]
        for d, enforcing, kind, text in cases:
            k, reason = decision_event(d, enforcing)
            self.assertEqual(k, kind, d)
            self.assertIn(text, reason)

    def test_firewall_line(self):
        line = firewall_line({"mode": "enforce", "default_action": "ask", "clients": 0, "prompts": 3,
                              "answered": 2, "timeouts": 1})
        self.assertIn("bar: not connected", line)
        self.assertIn("prompts: 3", line)


class ConfigTest(unittest.TestCase):
    def test_ask_keys(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[firewall]\ndefault_action = ask\nask_timeout = 1\nask_fallback = deny\n"
                     "timeout_action = maybe\ncontrol_socket = /tmp/x.sock\n")
        self.addCleanup(os.unlink, fh.name)
        with redirect_stderr(io.StringIO()):
            cfg = load_config(fh.name)
        self.assertEqual((cfg.firewall_default, cfg.ask_timeout, cfg.ask_fallback, cfg.timeout_action,
                          cfg.control_socket), ("ask", 5.0, "deny", "deny", "/tmp/x.sock"))
        self.assertEqual(Config().ask_fallback, "allow")


PROMPT_SCRIPT = textwrap.dedent(r'''
    import json, os, socket, subprocess, sys, tempfile, time
    sys.path.insert(0, sys.argv[1])
    import ssguard_pro.firewall as fwm
    from ssguard_pro.rules import load_rules
    from ssguard_pro.control import ControlServer
    fwm.load_rules = lambda d: load_rules(d, root_only=False)     # the temp dir is not root's
    tmp = tempfile.mkdtemp(); rules = os.path.join(tmp, "rules.d"); os.makedirs(rules)
    fw = fwm.Firewall(4242, mode="enforce", default_action="ask", rules_dir=rules, ask_timeout=1.5)
    fw.start()
    srv = ControlServer(os.path.join(tmp, "control.sock"), "", on_message=fw.on_message, hello=fw.hello)
    srv.start(); fw.control = srv
    def child(port, timeout=8):
        code = ("import socket, errno, json\n"
                f"s = socket.socket(); s.settimeout({timeout})\n"
                f"try:\n s.connect(('10.9.9.2', {port})); r = 'connected'\n"
                "except socket.timeout: r = 'timeout'\n"
                "except OSError as e: r = errno.errorcode.get(e.errno, str(e))\n"
                "print(json.dumps(r))\n")
        return subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, text=True)
    out = {}
    out["no_client"] = json.loads(child(1000, 1).communicate()[0])
    c = socket.socket(socket.AF_UNIX); c.connect(os.path.join(tmp, "control.sock")); f = c.makefile("rw")
    out["hello"] = json.loads(f.readline())["default_action"]
    def msg(kind):
        while True:
            m = json.loads(f.readline())
            if m["type"] == kind:
                return m
    def say(o):
        f.write(json.dumps(o) + "\n"); f.flush()
    p = child(443); m = msg("prompt")["prompt"]
    say({"type": "verdict", "id": m["id"], "action": "deny", "scope": "once"}); msg("prompt-closed")
    out["deny_once"] = json.loads(p.communicate()[0])
    p = child(444); msg("prompt"); out["timeout_how"] = msg("prompt-closed")["how"]
    out["timeout"] = json.loads(p.communicate()[0])
    p = child(8080, 1); m = msg("prompt")["prompt"]
    say({"type": "verdict", "id": m["id"], "action": "allow", "scope": "session", "target": "anywhere"})
    msg("prompt-closed"); out["allowed"] = json.loads(p.communicate()[0])
    out["no_prompt_after_rule"] = json.loads(child(9090, 1).communicate()[0])
    # "wait": the prompt outlives its 1.5 s countdown and still takes the answer
    fw.session_rules = []                     # forget "allow anywhere" from above
    p = child(7000, 8); m = msg("prompt")["prompt"]
    say({"type": "hold", "id": m["id"]}); out["held"] = msg("prompt")["prompt"].get("held")
    time.sleep(2.5)
    say({"type": "verdict", "id": m["id"], "action": "deny", "scope": "once"})
    out["held_how"] = msg("prompt-closed")["how"]; p.communicate()
    # the console flips a program → destination between blocked and allowed
    exe = os.path.realpath(sys.executable)
    rule = {"type": "set-rule", "app": {"exe": exe}, "target": "destination", "ip": "10.9.9.2",
            "port": 7100, "proto": "tcp"}
    say(dict(rule, action="deny")); out["set_deny"] = msg("rule-set")["action"]
    out["blocked"] = json.loads(child(7100, 3).communicate()[0])
    say(dict(rule, action="allow")); out["set_allow"] = msg("rule-set")["replaced"]
    out["unblocked"] = json.loads(child(7100, 1).communicate()[0])
    out["status"] = fw.status_for("tcp", "10.9.9.2", 7100, exe=exe)["action"]
    fw.stop()
    out["left"] = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
    out["socket_gone"] = not os.path.exists(os.path.join(tmp, "control.sock"))
    print(json.dumps(out))
''')


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("unshare") and shutil.which("nft")
                     and shutil.which("ip"), "needs Linux, unshare, ip and nft")
class PromptNetnsTest(unittest.TestCase):
    def test_prompts_end_to_end(self):
        setup = ("ip link set lo up && ip link add d0 type dummy && ip addr add 10.9.9.1/24 dev d0 && "
                 'ip link set d0 up && exec "$0" -I -c "$1" "$2"')
        res = subprocess.run(["unshare", "-rn", "sh", "-c", setup, sys.executable, PROMPT_SCRIPT, str(REPO)],
                             capture_output=True, text=True, timeout=90)
        if res.returncode != 0:
            if "unshare" in res.stderr and ("Operation not permitted" in res.stderr or "denied" in res.stderr):
                self.skipTest("user namespaces are not available here")
            self.fail(res.stderr[-2000:])
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["no_client"], "timeout")          # ask_fallback = allow: the SYN went out
        self.assertEqual(out["hello"], "ask")
        self.assertEqual(out["deny_once"], "ECONNREFUSED")
        self.assertEqual((out["timeout_how"], out["timeout"]), ("timeout", "ECONNREFUSED"))
        self.assertEqual(out["allowed"], "timeout")             # allowed: it went out, nobody answers
        self.assertEqual(out["no_prompt_after_rule"], "timeout")
        self.assertEqual((out["held"], out["held_how"]), (True, "user"))
        self.assertEqual((out["set_deny"], out["blocked"]), ("deny", "ECONNREFUSED"))
        self.assertEqual((out["set_allow"], out["unblocked"], out["status"]), (1, "timeout", "allow"))
        self.assertEqual((out["left"], out["socket_gone"]), ("", True))


if __name__ == "__main__":
    unittest.main()

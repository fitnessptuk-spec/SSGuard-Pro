"""Firewall phase 2: rules, decisions, enforce mode – python3 -m unittest discover -s tests"""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ssguard_pro import firewall as fwmod
from ssguard_pro import rulescli
from ssguard_pro.config import Config, load_config
from ssguard_pro.firewall import DENY_MARK, Firewall, Flow, cleanup_after_stop, ruleset
from ssguard_pro.nfqueue import NF_ACCEPT, NF_DROP, NF_REPEAT, Packet, Queued
from ssguard_pro.rules import (Decision, RuleError, add_rule, decide, delete_rule, dir_signature,
                               load_rules, parse_rule)
from ssguard_pro.snapshot import Process
from ssguard_pro.ui import firewall_line
from ssguard_pro.watcher import Watcher

REPO = Path(__file__).resolve().parent.parent


def F(exe="/usr/bin/ollama", daddr="104.18.1.1", dport=443, proto="tcp", unit="", uid=1000):
    return SimpleNamespace(exe=exe, daddr=daddr, dport=dport, proto=proto, unit=unit, uid=uid)


def R(**kw):
    d = {"id": kw.pop("id", "r"), "action": kw.pop("action", "allow")}
    d.update(kw)
    return parse_rule(d)


class ParseRuleTest(unittest.TestCase):
    def test_full_rule(self):
        r = R(id="x", action="deny", app={"exe": "/usr/bin/curl"},
              dest={"cidr": ["10.0.0.0/8", "fd00::/8"], "port": [443, "8000-8100"], "proto": "tcp"},
              until="2099-01-01T00:00:00Z", note="n")
        self.assertEqual((r.action, r.exe, r.proto, r.ports), ("deny", "/usr/bin/curl", "tcp",
                                                               ((443, 443), (8000, 8100))))
        self.assertEqual(len(r.nets), 2)
        self.assertFalse(r.expired())
        self.assertEqual(r.conditions, 4)
        self.assertIn("deny exe /usr/bin/curl", r.describe())

    def test_user_by_name_and_uid(self):
        self.assertEqual(R(app={"user": "root"}).uid, 0)
        self.assertEqual(R(app={"user": 1000}).uid, 1000)

    def test_rejected(self):
        bad = [
            {"action": "allow"},                                          # no id
            {"id": "a", "action": "maybe"},
            {"id": "a", "action": "allow", "app": {"exe": "curl"}},       # relative path
            {"id": "a", "action": "allow", "app": {"exe": "/x", "unit": "y"}},
            {"id": "a", "action": "allow", "app": {"user": "no-such-user-xyz"}},
            {"id": "a", "action": "allow", "dest": {"host": "<b>x</b>"}},
            {"id": "a", "action": "allow", "dest": {"host": "*.com"}},
            {"id": "a", "action": "allow", "dest": {"host": []}},
            {"id": "a", "action": "allow", "dest": {"host": "a.b", "ip": "1.2.3.4"}},
            {"id": "a", "action": "allow", "dest": {"port": 0}},
            {"id": "a", "action": "allow", "dest": {"port": "90-80"}},
            {"id": "a", "action": "allow", "dest": {"port": True}},
            {"id": "a", "action": "allow", "dest": {"cidr": "10.0.0.300/8"}},
            {"id": "a", "action": "allow", "dest": {"proto": "icmp"}},
            {"id": "a", "action": "allow", "dest": {"ports": 1}},
            {"id": "a", "action": "allow", "until": "tomorrow"},
            {"id": "a", "action": "allow", "colour": "red"},
            "not an object",
        ]
        for d in bad:
            with self.assertRaises(RuleError, msg=d):
                parse_rule(d)

    def test_hosts(self):
        r = parse_rule({"id": "a", "action": "deny", "app": {"exe": "/usr/bin/x"},
                        "dest": {"host": ["Registry.Ollama.AI.", "*.cdn.example.com"], "port": 443}})
        self.assertEqual(r.hosts, ("registry.ollama.ai", "*.cdn.example.com"))
        f = lambda *names: SimpleNamespace(proto="tcp", daddr="1.2.3.4", dport=443, exe="/usr/bin/x",
                                           unit="", uid=1, names=names)
        self.assertIsNotNone(r.match(f("registry.ollama.ai")))
        self.assertIsNotNone(r.match(f("other.name", "a.cdn.example.com")))
        self.assertIsNone(r.match(f("cdn.example.com")))          # *. is what is under it
        self.assertIsNone(r.match(f("evilregistry.ollama.ai.attacker.net")))
        self.assertIsNone(r.match(f()))                            # no name known: no match
        self.assertIn("registry.ollama.ai", r.describe())
        # a host is as narrow as an address: it beats a port-only rule for the same program
        broad = parse_rule({"id": "b", "action": "allow", "app": {"exe": "/usr/bin/x"}, "dest": {"port": 443}})
        self.assertEqual(decide([broad, r], f("registry.ollama.ai")).rule.id, "a")


class MatchTest(unittest.TestCase):
    def test_conditions(self):
        r = R(app={"exe": "/usr/bin/ollama"}, dest={"cidr": "104.18.0.0/16", "port": 443, "proto": "tcp"})
        self.assertIsNotNone(r.match(F()))
        for other in (F(exe="/usr/bin/curl"), F(daddr="1.1.1.1"), F(dport=80), F(proto="udp"),
                      F(exe=""), F(daddr="fd00::1")):
            self.assertIsNone(r.match(other), other)

    def test_glob_unit_uid_and_ipv6(self):
        self.assertIsNotNone(R(app={"exe": "/usr/lib/firefox/*"}).match(F(exe="/usr/lib/firefox/firefox")))
        self.assertIsNone(R(app={"exe": "/usr/lib/firefox/*"}).match(F(exe="/usr/bin/firefox")))
        self.assertIsNotNone(R(app={"unit": "ollama.service"}).match(F(unit="ollama.service")))
        self.assertIsNone(R(app={"unit": "ollama.service"}).match(F(unit="")))
        self.assertIsNotNone(R(app={"user": 1000}).match(F(exe="")))   # works without a process
        self.assertIsNone(R(app={"user": 1000}).match(F(uid=None)))
        self.assertIsNotNone(R(dest={"cidr": "2001:db8::/32"}).match(F(daddr="2001:db8::5")))

    def test_expired_rule_is_ignored(self):
        r = R(until="2000-01-01T00:00:00Z")
        self.assertTrue(r.expired())
        self.assertIsNone(r.match(F()))


class DecideTest(unittest.TestCase):
    def test_default_action(self):
        self.assertEqual(decide([], F(), "allow").action, "allow")
        d = decide([], F(), "deny")
        self.assertEqual((d.action, d.rule, d.source), ("deny", None, "default"))

    def test_more_conditions_win(self):
        rules = [R(id="deny-ollama", action="deny", app={"exe": "/usr/bin/ollama"}),
                 R(id="allow-ollama-443", app={"exe": "/usr/bin/ollama"}, dest={"port": 443})]
        self.assertEqual(decide(rules, F()).rule.id, "allow-ollama-443")
        self.assertEqual(decide(rules, F(dport=80)).rule.id, "deny-ollama")

    def test_exe_beats_unit_beats_user(self):
        rules = [R(id="u", action="deny", app={"user": 1000}),
                 R(id="s", action="allow", app={"unit": "ollama.service"}),
                 R(id="e", action="deny", app={"exe": "/usr/bin/ollama"})]
        self.assertEqual(decide(rules, F(unit="ollama.service")).rule.id, "e")
        self.assertEqual(decide(rules[:2], F(unit="ollama.service")).rule.id, "s")

    def test_narrower_network_wins_then_deny_beats_allow(self):
        rules = [R(id="wide", action="deny", dest={"cidr": "104.0.0.0/8"}),
                 R(id="narrow", action="allow", dest={"cidr": "104.18.0.0/16"})]
        self.assertEqual(decide(rules, F()).rule.id, "narrow")
        tie = [R(id="a", action="allow", dest={"port": 443}), R(id="d", action="deny", dest={"port": 443})]
        self.assertEqual(decide(tie, F()).action, "deny")
        self.assertEqual(decide(list(reversed(tie)), F()).action, "deny")


class FilesTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _write(self, name, doc):
        Path(self.dir, name).write_text(doc if isinstance(doc, str) else json.dumps(doc))

    def test_formats_errors_and_duplicates(self):
        self._write("10-a.json", {"rules": [{"id": "a", "action": "allow"}, {"id": "bad", "action": "x"}]})
        self._write("20-b.json", [{"id": "b", "action": "deny"}, {"id": "a", "action": "deny"}])
        self._write("30-c.json", {"id": "c", "action": "allow"})
        self._write("40-broken.json", "{not json")
        self._write("notes.txt", "ignored")
        rules, errors = load_rules(self.dir, root_only=False)
        self.assertEqual([r.id for r in rules], ["a", "b", "c"])
        self.assertEqual([r.source for r in rules], ["10-a.json", "20-b.json", "30-c.json"])
        self.assertEqual(len(errors), 3)
        self.assertTrue(any("duplicate id a" in e for e in errors))
        self.assertTrue(any("40-broken.json" in e for e in errors))

    def test_missing_dir_is_no_rules(self):
        self.assertEqual(load_rules(self.dir + "/nope", root_only=False), ([], []))

    def test_root_only_skips_files_root_does_not_own(self):
        if os.geteuid() == 0:
            self.skipTest("runs as root")
        self._write("10-a.json", [{"id": "a", "action": "allow"}])
        rules, errors = load_rules(self.dir, root_only=True)
        self.assertEqual(rules, [])
        self.assertIn("not owned by root", errors[0])

    def test_add_delete_and_signature(self):
        sig0 = dir_signature(self.dir)
        add_rule(self.dir, {"id": "one", "action": "deny", "app": {"exe": "/usr/bin/curl"}})
        add_rule(self.dir, {"id": "two", "action": "allow"})
        path = Path(self.dir, "50-local.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual([r["id"] for r in json.loads(path.read_text())["rules"]], ["one", "two"])
        self.assertNotEqual(dir_signature(self.dir), sig0)
        with self.assertRaisesRegex(RuleError, "already exists"):
            add_rule(self.dir, {"id": "one", "action": "allow"})
        with self.assertRaises(RuleError):
            add_rule(self.dir, {"id": "three", "action": "allow", "dest": {"host": "<x>"}})
        self.assertEqual(delete_rule(self.dir, "one"), "50-local.json")
        self.assertEqual([r.id for r in load_rules(self.dir, root_only=False)[0]], ["two"])
        with self.assertRaises(RuleError):
            delete_rule(self.dir, "one")
        self.assertEqual([p.name for p in Path(self.dir).iterdir()], ["50-local.json"])  # no temp files

    def test_reset_and_restore_cli(self):
        add_rule(self.dir, {"id": "one", "action": "deny", "app": {"exe": "/usr/bin/curl"}})
        add_rule(self.dir, {"id": "two", "action": "allow", "app": {"exe": "/usr/bin/x"}})
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(rulescli.main(["--dir", self.dir, "reset"]), 1)      # no tty: needs --yes
            self.assertEqual(len(load_rules(self.dir, root_only=False)[0]), 2)
            self.assertEqual(rulescli.main(["--dir", self.dir, "reset", "--yes"]), 0)
            self.assertEqual(load_rules(self.dir, root_only=False)[0], [])
            add_rule(self.dir, {"id": "new", "action": "deny", "app": {"exe": "/usr/bin/x"}})   # same target as "two"
            self.assertEqual(rulescli.main(["--dir", self.dir, "restore"]), 0)
            self.assertEqual(rulescli.main(["--dir", self.dir, "restore"]), 1)    # once only
        self.assertEqual(sorted(r.id for r in load_rules(self.dir, root_only=False)[0]), ["one", "two"])
        self.assertIn("restored 2", out.getvalue())


class RulesCliTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rulescli.main(["--dir", self.dir, *argv])
        return code, out.getvalue(), err.getvalue()

    def test_add_list_test_delete(self):
        code, out, _ = self.run_cli("add", "deny", "--exe", "python3", "--port", "443", "--for", "2h",
                                    "--id", "no-py", "--note", "test")
        self.assertEqual(code, 0, out)
        self.assertIn("resolved to", out)
        rule = json.loads(Path(self.dir, "50-local.json").read_text())["rules"][0]
        self.assertEqual(rule["app"]["exe"], os.path.realpath(shutil.which("python3")))
        self.assertTrue(rule["until"].endswith("Z"))
        code, out, _ = self.run_cli("list")
        self.assertIn("no-py", out)
        self.assertIn("test", out)
        code, out, _ = self.run_cli("test", "--exe", "python3", "--to", "1.2.3.4", "--port", "443")
        self.assertIn("DENY", out)
        self.assertIn("no-py", out)
        code, out, _ = self.run_cli("test", "--exe", "python3", "--to", "1.2.3.4", "--port", "80")
        self.assertIn("no rule matches", out)
        code, out, _ = self.run_cli("delete", "no-py")
        self.assertEqual(code, 0)
        self.assertEqual(self.run_cli("delete", "no-py")[0], 1)

    def test_rule_without_conditions_needs_confirmation(self):
        code, _, err = self.run_cli("add", "deny")
        self.assertEqual(code, 1)
        self.assertIn("--everything", err)
        self.assertEqual(self.run_cli("add", "deny", "--everything")[0], 0)

    def test_bad_duration(self):
        code, _, err = self.run_cli("add", "allow", "--port", "1", "--for", "soon")
        self.assertEqual(code, 1)
        self.assertIn("bad duration", err)

    def test_list_json(self):
        self.run_cli("add", "allow", "--unit", "ollama.service", "--id", "u")
        code, out, _ = self.run_cli("list", "--json")
        self.assertEqual(json.loads(out)["rules"][0]["id"], "u")

    def test_dispatch_from_main_cli(self):
        from ssguard_pro.cli import main
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["rules", "--dir", self.dir, "list"]), 0)
        self.assertIn("(none)", out.getvalue())


class FakeQueueIdent:
    def __init__(self, flow=None, exc=None):
        self.flow, self.exc = flow, exc

    def identify(self, q):
        if self.exc:
            raise self.exc
        return self.flow


def _q():
    return Queued(packet_id=5, uid=1000, gid=None, packet=Packet(4, "tcp", "10.0.0.5", 40000, "1.2.3.4", 443))


def _fl(exe="/usr/bin/curl"):
    return Flow(ts=time.time(), proto="tcp", saddr="10.0.0.5", sport=40000, daddr="1.2.3.4", dport=443,
                uid=1000, pid=10, process=Process(pid=10, name="curl", exe=exe), method="diag")


class VerdictTest(unittest.TestCase):
    def _fw(self, mode, rules=(), default="allow", fail_closed=False):
        fw = Firewall(mode=mode, default_action=default, fail_closed=fail_closed)
        fw.rules = list(rules)
        return fw

    def test_enforce_deny_repeats_with_the_mark(self):
        fw = self._fw("enforce", [R(id="no-curl", action="deny", app={"exe": "/usr/bin/curl"})])
        fw._ident = FakeQueueIdent(_fl())
        verdict, mark, flow = fw._verdict_for(_q())
        self.assertEqual((verdict, mark, flow.decision.source), (NF_REPEAT, DENY_MARK, "no-curl"))
        fw._ident = FakeQueueIdent(_fl("/usr/bin/wget"))
        self.assertEqual(fw._verdict_for(_q())[:2], (NF_ACCEPT, None))

    def test_shadow_never_denies(self):
        fw = self._fw("shadow", default="deny")
        fw._ident = FakeQueueIdent(_fl())
        verdict, mark, flow = fw._verdict_for(_q())
        self.assertEqual((verdict, mark, flow.decision.action), (NF_ACCEPT, None, "deny"))

    def test_fallback(self):
        self.assertEqual(self._fw("enforce").fallback_verdict, NF_ACCEPT)
        self.assertEqual(self._fw("enforce", fail_closed=True).fallback_verdict, NF_DROP)
        self.assertFalse(self._fw("shadow", fail_closed=True).fail_closed)   # enforce only

    def test_non_ip_packets_pass(self):
        fw = self._fw("enforce", default="deny")
        q = Queued(packet_id=1, uid=None, gid=None, packet=None)
        self.assertEqual(fw._verdict_for(q), (NF_ACCEPT, None, None))

    def test_reload_rules(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        fw = Firewall(mode="enforce", rules_dir=d)
        with mock.patch("ssguard_pro.firewall.load_rules", side_effect=lambda p: load_rules(p, root_only=False)):
            self.assertTrue(fw.reload_rules(force=True))
            self.assertFalse(fw.reload_rules())
            Path(d, "10.json").write_text('[{"id": "a", "action": "deny", "dest": {"port": 22}}]')
            self.assertTrue(fw.reload_rules())
        self.assertEqual([r.id for r in fw.rules], ["a"])
        self.assertEqual(fw.state()["rules"], 1)


class EventsTest(unittest.TestCase):
    def _watcher(self, fw):
        cfg = Config(baseline_file="", state_file="", log_file="", state_group="",
                     geo=False, reverse_dns=False, packages=False)
        w = Watcher(cfg, mode="stream", color=False)
        self.addCleanup(w.intel.close)
        w.firewall = fw
        return w

    def _record(self, fw, decision, sport):
        f = _fl()
        f.sport, f.decision = sport, decision
        fw._record(f)

    def test_kinds(self):
        deny_rule = R(id="no-curl", action="deny", app={"exe": "/usr/bin/curl"})
        allow_rule = R(id="ok", action="allow")
        for mode, kind in (("enforce", "BLOCKED"), ("shadow", "WOULD_BLOCK")):
            fw = Firewall(mode=mode)
            self._record(fw, Decision("deny", deny_rule), 1)
            self._record(fw, Decision("allow", allow_rule), 2)      # a rule allows: quiet
            self._record(fw, Decision("allow"), 3)                  # no rule: would ask
            evs = self._watcher(fw)._firewall_events()
            self.assertEqual([e.kind for e in evs], [kind, "WOULD_ASK"], mode)
            self.assertIn("no-curl", evs[0].reasons[0])
            self.assertEqual(evs[0].fw["rule"], "no-curl")
            st = fw.state()
            self.assertEqual((st["denied"], st["allowed"], st["would_ask"]), (1, 2, 1))

    def test_default_deny_event(self):
        fw = Firewall(mode="enforce", default_action="deny")
        self._record(fw, Decision("deny"), 1)
        ev, = self._watcher(fw)._firewall_events()
        self.assertEqual(ev.kind, "BLOCKED")
        self.assertIn("default_action = deny", ev.reasons[0])

    def test_firewall_line(self):
        line = firewall_line({"mode": "enforce", "rules": 4, "default_action": "allow", "fail_closed": True,
                              "flows": 1, "denied": 2, "rule_errors": ["x"]})
        self.assertIn("ENFORCING", line)
        self.assertIn("fail-closed", line)
        self.assertIn("blocked: 2", line)
        self.assertIn("rule errors: 1", line)


class RulesetAndCleanupTest(unittest.TestCase):
    def test_ruleset_modes(self):
        open_ = ruleset(4242)
        self.assertIn("queue flags bypass to 4242", open_)
        self.assertIn(f"meta mark {DENY_MARK:#x} meta l4proto tcp reject with tcp reset", open_)
        closed = ruleset(4242, fail_closed=True)
        self.assertIn("queue to 4242", closed)
        self.assertNotIn("bypass", closed)

    def test_cleanup_after_stop(self):
        cfg = Config(firewall="enforce", firewall_fail_closed=True)
        with mock.patch.object(fwmod, "nft_remove") as rm:
            self.assertIn("kept", cleanup_after_stop(cfg, "core-dump"))
            rm.assert_not_called()
            self.assertIn("removed", cleanup_after_stop(cfg, "success"))
            self.assertIn("removed", cleanup_after_stop(Config(firewall="enforce"), "core-dump"))
            self.assertIn("removed", cleanup_after_stop(Config(firewall="shadow", firewall_fail_closed=True),
                                                        "signal"))
            self.assertEqual(rm.call_count, 3)


class ConfigTest(unittest.TestCase):
    def test_firewall_keys(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[firewall]\nmode = enforce\ndefault_action = deny\nfail_closed = on\nrules_dir = /tmp/r\n")
        self.addCleanup(os.unlink, fh.name)
        with redirect_stderr(io.StringIO()):
            cfg = load_config(fh.name)
        self.assertEqual((cfg.firewall, cfg.firewall_default, cfg.firewall_fail_closed, cfg.rules_dir),
                         ("enforce", "deny", True, "/tmp/r"))

    def test_bad_default_action(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[firewall]\ndefault_action = maybe\n")
        self.addCleanup(os.unlink, fh.name)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(load_config(fh.name).firewall_default, "allow")

    def test_shipped_system_rules_parse(self):
        rules, errors = load_rules(str(REPO / "config" / "rules.d"), root_only=False)
        self.assertEqual(errors, [])
        self.assertIn("system-resolved", [r.id for r in rules])


ENFORCE_SCRIPT = textwrap.dedent(r'''
    import errno, json, os, socket, subprocess, sys, tempfile, time
    sys.path.insert(0, sys.argv[1])
    from ssguard_pro.firewall import Firewall
    rules = tempfile.mkdtemp()
    py = os.path.realpath(sys.executable)
    with open(os.path.join(rules, "10.json"), "w") as fh:
        json.dump([{"id": "no-python", "action": "deny", "app": {"exe": py}},
                   {"id": "python-8080", "action": "allow", "app": {"exe": py}, "dest": {"port": 8080}}], fh)
    import ssguard_pro.firewall as fwm
    from ssguard_pro.rules import load_rules
    fwm.load_rules = lambda d: load_rules(d, root_only=False)   # the temp dir is not root's
    fw = Firewall(4242, mode="enforce", rules_dir=rules)
    fw.start()
    child = """
    import errno, socket, json, time
    out = {}
    s = socket.socket(); s.settimeout(3)
    t = time.time()
    try: s.connect(("10.9.9.2", 443)); out["443"] = "connected"
    except OSError as e: out["443"] = errno.errorcode.get(e.errno, str(e))
    out["443_ms"] = round((time.time() - t) * 1000)
    s6 = socket.socket(socket.AF_INET6); s6.setblocking(False)
    try: s6.connect(("fd00::2", 8080))
    except BlockingIOError: pass
    time.sleep(0.5)
    err = s6.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    out["8080"] = errno.errorcode.get(err, "pending") if err else "pending"
    print(json.dumps(out))
    """
    res = subprocess.run([sys.executable, "-I", "-c", child], capture_output=True, text=True, timeout=20)
    time.sleep(0.2)
    flows = [(f.dport, f.decision.source, f.decision.action) for f in fw.drain()]
    fw.stop()
    left = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
    print(json.dumps({"child": json.loads(res.stdout or "{}"), "err": res.stderr[-500:],
                      "flows": flows, "left": left}))
''')

FAIL_CLOSED_SCRIPT = textwrap.dedent(r'''
    import json, os, signal, subprocess, sys, time
    repo = sys.argv[1]
    def tx():
        out = subprocess.run(["ip", "-s", "-j", "link", "show", "d0"], capture_output=True, text=True).stdout
        return json.loads(out)[0]["stats64"]["tx"]["packets"]
    def send():
        import socket
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("10.9.9.2", 5000))
    daemon = r"""
    import sys, time
    sys.path.insert(0, sys.argv[1])
    from ssguard_pro.firewall import Firewall
    fw = Firewall(4242, mode="enforce", fail_closed=(sys.argv[2] == "1"))
    fw.start()
    print("ready", flush=True)
    time.sleep(60)
    """
    result = {}
    for closed in ("0", "1"):
        p = subprocess.Popen([sys.executable, "-I", "-c", daemon, repo, closed], stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline().strip() == "ready"
        a = tx(); send(); time.sleep(0.2); alive = tx() - a
        p.send_signal(signal.SIGKILL); p.wait()
        a = tx(); send(); send(); time.sleep(0.2); dead = tx() - a
        result[closed] = {"alive": alive, "dead": dead}
        subprocess.run(["nft", "delete", "table", "inet", "ssguard_pro"], capture_output=True)
    print(json.dumps(result))
''')

SETUP = ("ip link set lo up && ip link add d0 type dummy && ip addr add 10.9.9.1/24 dev d0 && "
         "ip -6 addr add fd00::1/64 dev d0 nodad && ip link set d0 up && "
         'exec "$0" -I -c "$1" "$2"')


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("unshare") and shutil.which("nft")
                     and shutil.which("ip"), "needs Linux, unshare, ip and nft")
class EnforceNetnsTest(unittest.TestCase):
    """nftables + NFQUEUE for real, in a throw-away user and network namespace."""

    def _run(self, script):
        res = subprocess.run(["unshare", "-rn", "sh", "-c", SETUP, sys.executable, script, str(REPO)],
                             capture_output=True, text=True, timeout=90)
        if res.returncode != 0:
            if "unshare" in res.stderr and ("Operation not permitted" in res.stderr or "denied" in res.stderr):
                self.skipTest("user namespaces are not available here")
            self.fail(res.stderr[-2000:])
        return json.loads(res.stdout.strip().splitlines()[-1])

    def test_deny_is_refused_at_once_and_the_more_specific_allow_wins(self):
        out = self._run(ENFORCE_SCRIPT)
        self.assertEqual(out["child"].get("443"), "ECONNREFUSED", out)
        self.assertLess(out["child"]["443_ms"], 1000)
        self.assertEqual(out["child"].get("8080"), "pending", out)     # allowed: the SYN went out
        self.assertIn([443, "no-python", "deny"], out["flows"])
        self.assertIn([8080, "python-8080", "allow"], out["flows"])
        self.assertEqual(out["left"], "")

    def test_fail_open_and_fail_closed_after_kill_9(self):
        out = self._run(FAIL_CLOSED_SCRIPT)
        self.assertEqual(out["0"], {"alive": 1, "dead": 2})    # fail-open: traffic flows without us
        self.assertEqual(out["1"], {"alive": 1, "dead": 0})    # fail-closed: nothing gets out


if __name__ == "__main__":
    unittest.main()

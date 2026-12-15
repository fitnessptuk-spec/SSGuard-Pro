"""Tests for the SSGuard Pro 1.1 fixes: python3 -m unittest discover -s tests"""
import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from ssguard_pro import classify, config
from ssguard_pro.alerts import Alerter
from ssguard_pro.baseline import Baseline
from ssguard_pro.classify import assess, process_trusted, signature
from ssguard_pro.config import Config, unsafe_for_root
from ssguard_pro.events import Event
from ssguard_pro.snapshot import Process, Socket, parse_ss_output
from ssguard_pro.watcher import Watcher, build_view, sort_rows


def _cfg(**kw):
    base = dict(baseline_file="", state_file="", log_file="", state_group="")
    base.update(kw)
    return Config(**base)


def _sock(laddr="192.168.1.20", lport=40000, raddr="93.184.216.34", rport=443,
          state="ESTAB", procs=()):
    s = Socket(proto="tcp", state=state, laddr=laddr, lport=lport, raddr=raddr, rport=rport)
    s.processes = list(procs)
    return s


def _ev(score=5, level="WARN", process="evil(1)", reasons=("x",)):
    return Event(ts=time.time(), kind="ALERT", level=level, score=score,
                 proto="tcp", laddr="1.2.3.4", lport=22, raddr="5.6.7.8", rport=4444,
                 process=process, reasons=list(reasons))


# ───────────────────────── 1. config security ─────────────────────────
class RootConfigTests(unittest.TestCase):
    def test_root_ignores_cwd_and_xdg(self):
        with mock.patch.object(os, "geteuid", return_value=0):
            cands = config._candidates(None)
        self.assertEqual(cands, [Path("/etc/ssguard-pro/ssguard-pro.conf")])

    def test_user_still_has_cwd_and_xdg(self):
        with mock.patch.object(os, "geteuid", return_value=1000):
            cands = config._candidates(None)
        self.assertEqual(len(cands), 3)

    def test_user_owned_file_unsafe_for_root(self):
        if os.geteuid() == 0:
            self.skipTest("this test expects to run without root")
        with tempfile.NamedTemporaryFile() as f:
            self.assertIn("is not owned by root", unsafe_for_root(Path(f.name)))

    def test_root_rejects_user_owned_explicit_config(self):
        if os.geteuid() == 0:
            self.skipTest("this test expects to run without root")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "evil.conf"
            p.write_text("[alerts]\nhook = /tmp/evil\n", encoding="utf-8")
            err = io.StringIO()
            with mock.patch.object(os, "geteuid", return_value=0), redirect_stderr(err):
                cfg = config.load_config(p)
            self.assertEqual(cfg.hook, "")
            self.assertIn("ignoring config", err.getvalue())

    def test_root_defaults_go_to_system_dirs(self):
        with mock.patch.object(os, "geteuid", return_value=0):
            cfg = Config()
        self.assertEqual(cfg.log_file, "/var/log/ssguard-pro/events.jsonl")
        self.assertEqual(cfg.state_file, "/run/ssguard-pro/state.json")
        self.assertEqual(cfg.baseline_file, "/var/lib/ssguard-pro/baseline.json")

    def test_root_refuses_user_owned_hook(self):
        if os.geteuid() == 0:
            self.skipTest("this test expects to run without root")
        with tempfile.TemporaryDirectory() as d:
            hook = Path(d) / "hook.sh"
            hook.write_text("#!/bin/sh\n", encoding="utf-8")
            hook.chmod(0o755)
            al = Alerter(_cfg(hook=str(hook)))
            with mock.patch.object(os, "geteuid", return_value=0), \
                    redirect_stderr(io.StringIO()), \
                    mock.patch("ssguard_pro.alerts.subprocess.Popen") as popen:
                al._hook(_ev())
            popen.assert_not_called()


# ───────────────────────── 2–3. notifications ─────────────────────────
class NotifyTests(unittest.TestCase):
    def test_threshold_respected(self):
        al = Alerter(_cfg(notify_threshold=4))
        self.assertFalse(al._should_notify(_ev(score=3)))
        self.assertTrue(al._should_notify(_ev(score=4)))

    def test_cooldown(self):
        al = Alerter(_cfg(notify_threshold=1))
        self.assertTrue(al._should_notify(_ev()))
        al._last_global = 0.0  # skip the global 3 s gap
        self.assertFalse(al._should_notify(_ev()))   # same key still in cooldown

    def test_markup_escaped_and_option_terminator(self):
        al = Alerter(_cfg(notify_threshold=1))
        with mock.patch("ssguard_pro.alerts.subprocess.Popen") as popen, \
                mock.patch("ssguard_pro.alerts.desktop_sessions", return_value=[(None, None, None)]):
            al._notify(_ev(process='<img src="http://x/t">(66)'))
        cmd = popen.call_args[0][0]
        self.assertIn("--", cmd)
        body = cmd[-1]
        self.assertNotIn("<img", body)
        self.assertIn("&lt;img", body)

    def test_root_notifies_sudo_user_session(self):
        with mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"SUDO_UID": str(os.getuid() or 1000)}), \
                mock.patch("ssguard_pro.alerts.Path.exists", return_value=True):
            from ssguard_pro.alerts import desktop_sessions
            sessions = desktop_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertTrue(sessions[0][2].startswith("unix:path=/run/user/"))


# ───────────────────────── log: rotation and --no-log ─────────────────────────
class LogTests(unittest.TestCase):
    def test_rotation_keeps_n_files(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "events.jsonl"
            al = Alerter(_cfg(log_file=str(log), log_max_mb=0.0005, log_keep=2,
                              notify=False, terminal_bell=False))
            for _ in range(60):
                al.emit(_ev(reasons=["x" * 100]))
            al.close()
            names = sorted(p.name for p in Path(d).iterdir())
            self.assertEqual(names, ["events.jsonl", "events.jsonl.1", "events.jsonl.2"])
            self.assertLess(log.stat().st_size, 2000)

    def test_empty_log_file_disables_logging(self):
        w = Watcher(_cfg(log_file="/should/not/be/used.jsonl"), mode="stream",
                    color=False, log_file="")
        self.assertEqual(w.alerter.log_file, "")


# ───────────────────────── 4–5. process rules ─────────────────────────
class ProcessRuleTests(unittest.TestCase):
    def test_deleted_but_replaced_by_update_is_not_critical(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "firefox"
            exe.write_text("new version", encoding="utf-8")
            p = Process(pid=10, name="firefox", exe=str(exe), exe_deleted=True)
            with mock.patch.object(classify, "SYSTEM_PREFIXES", (d + "/",)), \
                    mock.patch.object(classify, "TEMP_DIRS", ("/__none__",)):
                a = assess(_sock(procs=[p]), "out", _cfg())
        self.assertEqual(a.proc_score, 0)
        self.assertIn("updated", a.tags)
        self.assertEqual(a.level, "INFO")

    def test_deleted_and_gone_is_still_flagged(self):
        p = Process(pid=11, name="evil", exe="/usr/bin/__ssguard_missing__", exe_deleted=True)
        a = assess(_sock(raddr="192.168.1.5", procs=[p]), "out", _cfg())
        self.assertEqual(a.score, 5)

    def test_memfd_is_critical(self):
        p = Process(pid=12, name="kworker", exe="/memfd:payload", exe_deleted=True)
        a = assess(_sock(raddr="192.168.1.5", procs=[p]), "out", _cfg())
        self.assertEqual(a.score, 6)
        self.assertEqual(a.level, "CRITICAL")
        self.assertIn("memfd", a.reasons[0])

    def test_renamed_tool_caught_by_exe(self):
        p = Process(pid=13, name="kworker/0:1", exe="/usr/bin/xmrig")
        a = assess(_sock(raddr="192.168.1.5", procs=[p]), "out", _cfg())
        self.assertEqual(a.score, 4)
        self.assertIn("xmrig", a.reasons[0])


class WhitelistSpoofTests(unittest.TestCase):
    def setUp(self):
        self.cfg = _cfg()
        self.cfg.whitelist_processes = {"firefox", "systemd-resolve", "/opt/app/bin/srv"}

    def test_real_firefox_trusted(self):
        p = Process(pid=1, name="firefox", exe="/usr/lib/firefox/firefox")
        self.assertTrue(process_trusted(p, self.cfg))

    def test_spoofed_comm_not_trusted(self):
        p = Process(pid=2, name="firefox", exe="/home/x/.cache/evil")
        self.assertFalse(process_trusted(p, self.cfg))

    def test_firefox_from_tmp_not_trusted(self):
        p = Process(pid=3, name="firefox", exe="/tmp/firefox")
        self.assertFalse(process_trusted(p, self.cfg))

    def test_truncated_comm_matches_longer_exe(self):
        p = Process(pid=4, name="systemd-resolve", exe="/usr/lib/systemd/systemd-resolved")
        self.assertTrue(process_trusted(p, self.cfg))

    def test_full_path_entry(self):
        self.assertTrue(process_trusted(Process(pid=5, name="srv", exe="/opt/app/bin/srv"), self.cfg))
        self.assertFalse(process_trusted(Process(pid=6, name="srv", exe="/opt/other/srv"), self.cfg))

    def test_spoofed_process_keeps_network_score(self):
        p = Process(pid=7, name="firefox", exe="/home/x/evil")
        a = assess(_sock(rport=4444, procs=[p]), "out", self.cfg)
        self.assertFalse(a.whitelisted)
        self.assertEqual(a.score, 5)   # public(2) + port 4444(3)


# ───────────────────────── 6. new listener and sorting ─────────────────────────
class ListenerSortTests(unittest.TestCase):
    def test_new_listener_bonus_updates_row_and_order(self):
        cfg = _cfg()
        w = Watcher(cfg, mode="stream", color=False)
        text = (
            "tcp ESTAB 0 0 192.168.1.20:4711 93.184.216.34:443 users:((\"curl\",pid=5,fd=3))\n"
            "tcp LISTEN 0 128 0.0.0.0:9999 0.0.0.0:* users:((\"srv\",pid=6,fd=3))\n"
        )
        rows, cm, lm, _, _ = build_view(parse_ss_output(text, enrich=False), cfg)
        w.prev_conns = cm   # the connection is already known, only the listener is new
        w._diff(cm, lm)
        sort_rows(rows)
        top = rows[0]
        self.assertEqual(top["dir"], "listen")
        self.assertEqual(top["score"], 3)
        self.assertEqual(top["level"], "WARN")
        self.assertIn("new listener", top["reasons"])


# ───────────────────────── learning mode ─────────────────────────
class BaselineTests(unittest.TestCase):
    def test_known_signature_clears_network_part_only(self):
        cfg = _cfg()
        ok = Process(pid=1, name="curl", exe="/usr/bin/curl")
        s = _sock(rport=4444, procs=[ok])
        cfg.baseline = {signature(s, "out")}
        a = assess(s, "out", cfg)
        self.assertTrue(a.known)
        self.assertEqual(a.score, 0)
        # same signature, but the binary is in /tmp → the red flag stays
        bad = Process(pid=2, name="curl", exe="/tmp/curl")
        s2 = _sock(rport=4444, procs=[bad])
        cfg.baseline = {signature(s2, "out")}
        a2 = assess(s2, "out", cfg)
        self.assertEqual(a2.score, 4)

    def test_signature_shape(self):
        p = Process(pid=1, name="sshd", exe="/usr/bin/sshd")
        self.assertEqual(signature(_sock(lport=22, procs=[p]), "in"), "sshd|in|tcp|22")
        self.assertEqual(signature(_sock(rport=443, procs=[p]), "out"), "sshd|out|tcp|443")

    def test_learning_skips_red_flags_and_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = _cfg(baseline_file=str(Path(d) / "b.json"), learn=True)
            w = Watcher(cfg, mode="stream", color=False)
            text = (
                "tcp ESTAB 0 0 192.168.1.20:4711 93.184.216.34:443 users:((\"curl\",pid=5,fd=3))\n"
                "tcp ESTAB 0 0 192.168.1.20:4712 93.184.216.34:443 users:((\"nc\",pid=6,fd=3))\n"
                "tcp ESTAB 0 0 192.168.1.20:4713 93.184.216.34:443\n"
            )
            rows, *_ = build_view(parse_ss_output(text, enrich=False), cfg)
            w._learn(rows)
            self.assertEqual(w.baseline.sigs, {"curl|out|tcp|443"})
            w.baseline.save()
            b = Baseline(cfg.baseline_file)
            b.load()
            self.assertEqual(b.sigs, {"curl|out|tcp|443"})

    def test_known_listener_gets_no_new_listen_bonus(self):
        cfg = _cfg()
        text = "tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:((\"srv\",pid=6,fd=3))"
        cfg.baseline = {"srv|listen|tcp|8080"}
        w = Watcher(cfg, mode="stream", color=False)
        cfg.baseline = {"srv|listen|tcp|8080"}
        _, cm, lm, _, _ = build_view(parse_ss_output(text, enrich=False), cfg)
        evs = w._diff(cm, lm)
        self.assertEqual([e.kind for e in evs], ["NEW_LISTEN"])

    def test_corrupt_baseline_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.json"
            p.write_text("{not json", encoding="utf-8")
            b = Baseline(str(p))
            with redirect_stderr(io.StringIO()):
                b.load()
            self.assertEqual(b.sigs, set())


# ───────────────────────── state file for widgets ─────────────────────────
class StateFileTests(unittest.TestCase):
    def test_state_written_atomically_and_readable(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sub" / "state.json"
            cfg = _cfg()
            w = Watcher(cfg, mode="stream", color=False, state_file=str(path))
            text = "tcp ESTAB 0 0 192.168.1.20:22 45.148.10.12:4444 users:((\"sshd\",pid=1,fd=3))"
            rows, *_ = build_view(parse_ss_output(text, enrich=False), cfg)
            w._write_state(rows)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], 1)
            self.assertEqual(data["worst_level"], "WARN")   # public(2) + port 4444(3)
            self.assertEqual(data["stats"]["conns"], 1)
            self.assertNotIn("assess", data["rows"][0])
            # no state_group: owner-only, never world-readable
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertFalse((Path(d) / "sub" / "state.json.tmp").exists())

    def _write(self, d, group):
        path = Path(d) / "state.json"
        cfg = _cfg()
        cfg.state_group = group
        w = Watcher(cfg, mode="stream", color=False, state_file=str(path))
        rows, *_ = build_view(parse_ss_output("", enrich=False), cfg)
        err = io.StringIO()
        with redirect_stderr(err):
            w._write_state(rows)
            w._write_state(rows)     # second write replaces, warns only once
        return path, err.getvalue()

    def test_state_shared_with_group_only(self):
        import grp
        group = grp.getgrgid(os.getegid()).gr_name
        with tempfile.TemporaryDirectory() as d:
            path, err = self._write(d, group)
            st = path.stat()
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
            self.assertEqual(st.st_gid, os.getegid())
            self.assertEqual(err, "")

    def test_state_missing_group_falls_back_to_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            path, err = self._write(d, "ssguard-pro-no-such-group-xyz")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(err.count("does not exist"), 1)

    def test_state_group_default(self):
        with mock.patch.object(os, "geteuid", return_value=0):
            self.assertEqual(Config().state_group, "ssguard-pro")
        with mock.patch.object(os, "geteuid", return_value=1000):
            self.assertEqual(Config().state_group, "")


if __name__ == "__main__":
    unittest.main()


class BlockedNoteTest(unittest.TestCase):
    def _blocked(self, how="", rule="test", exe="/usr/bin/curl"):
        ev = Event(ts=time.time(), kind="BLOCKED", level="INFO", score=0, proto="tcp", state="NEW",
                   laddr="10.0.0.5", lport=40000, raddr="188.40.99.226", rport=443, direction="out",
                   process="curl(123)", reasons=["rule test: deny exe /usr/bin/curl → anywhere"])
        ev.fw = {"how": how, "rule": rule}
        ev.proc_info = {"exe": exe}
        return ev

    def test_once_per_program_and_rule(self):
        al = Alerter(Config(log_file=""))
        sent = []
        al._send_note = lambda *a: sent.append(a)
        al.emit(self._blocked())
        al.emit(self._blocked())                                 # the same program, rule: quiet
        al.emit(self._blocked(exe="/usr/bin/wget"))
        al.emit(self._blocked(how="user"))                       # you clicked Block: no note
        self.assertEqual(len(sent), 2)
        self.assertIn("connection blocked", sent[0][0])
        self.assertIn("188.40.99.226:443", sent[0][1])
        self.assertTrue(al._should_notify_blocked(self._blocked(), now=time.monotonic() + al.BLOCKED_COOLDOWN + 1))
        off = Alerter(Config(log_file="", notify_blocked=False))
        self.assertFalse(off._should_notify_blocked(self._blocked()))

    def test_markup_is_escaped(self):
        al = Alerter(Config(log_file=""))
        sent = []
        al._send_note = lambda *a: sent.append(a)
        ev = self._blocked()
        ev.process = "<b>x</b>(1)"
        al.emit(ev)
        self.assertNotIn("<b>", sent[0][1])

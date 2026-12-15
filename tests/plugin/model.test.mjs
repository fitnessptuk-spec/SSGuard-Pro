// Tests for omarchy-plugin/Model.js:  node --test tests/plugin
// Model.js is a QML JavaScript library (".pragma library"), so it is loaded
// into a fresh VM context instead of being imported as a module.
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"

const src = readFileSync(new URL("../../omarchy-plugin/Model.js", import.meta.url), "utf8")
  .replace(/^\.pragma library\s*$/m, "")
const M = vm.createContext({})
vm.runInContext(src, M)
// arrays/objects come from another realm, so compare through JSON
const plain = (v) => JSON.parse(JSON.stringify(v))

const NOW = 1_800_000_000

function state(over = {}) {
  return {
    schema: 1, version: "1.1.0", ts: NOW - 1, started: NOW - 100, interval: 2,
    is_root: true, learning: false, baseline_size: 12, error: null,
    stats: { conns: 3, listeners: 2, inbound: 1, alerts: 0 },
    worst_score: 2, worst_level: "INFO",
    rows: [], recent: [], ...over,
  }
}
const raw = (o) => JSON.stringify(state(o))

test("parses a valid state", () => {
  const s = M.parseState(raw())
  assert.equal(s.stats.conns, 3)
  assert.equal(s.isRoot, true)
  assert.equal(M.status(s, NOW, 0), "secure")
})

test("rejects garbage, wrong schema, arrays and oversized input", () => {
  for (const bad of ["", "{", "[]", "null", JSON.stringify({ schema: 2 }), 42, undefined]) {
    assert.equal(M.parseState(bad), null, String(bad))
  }
  assert.equal(M.parseState(" ".repeat(M.MAX_BYTES + 1)), null)
})

test("markup and control characters stay inert text", () => {
  const evil = '<img src="https://example.invalid/t">\u0000\n<b>x</b>'
  const s = M.parseState(raw({
    rows: [{ proc: evil, reasons: evil, score: 7, level: "CRITICAL", laddr: "1.2.3.4" }],
    recent: [{ kind: "ALERT", process: evil, reasons: [evil, { nested: 1 }], ts: NOW }],
  }))
  // still the literal characters (the QML renders them with Text.PlainText) …
  assert.ok(s.rows[0].proc.startsWith("<img"))
  // … but with no control characters or line breaks, and length-limited
  assert.ok(!/[\u0000-\u001f]/.test(s.rows[0].proc))
  assert.ok(s.rows[0].proc.length <= 48)
  assert.equal(s.recent[0].reasons[1], "")      // non-string reason dropped
})

test("fields are type-checked and clamped", () => {
  const s = M.parseState(raw({
    stats: { conns: -5, listeners: "x", inbound: 1e12, alerts: true },
    worst_level: "PWNED", interval: 0,
    rows: [{ lport: 99999, rport: -1, score: 1e9, dir: "sideways", level: { a: 1 } }, "row"],
  }))
  assert.deepEqual(plain(s.stats), { conns: 0, listeners: 0, inbound: 1e7, alerts: 0 })
  assert.equal(s.worstLevel, "INFO")
  assert.equal(s.interval, 0.5)
  assert.equal(s.rows[0].lport, 65535)
  assert.equal(s.rows[0].rport, 0)
  assert.equal(s.rows[0].score, 99)
  assert.equal(s.rows[0].dir, "out")
  assert.equal(s.rows[0].level, "INFO")
  assert.equal(s.rows.length, 2)                // a non-object row becomes an empty row
})

test("collections are capped", () => {
  const rows = Array.from({ length: 500 }, (_, i) => ({ score: i }))
  const recent = Array.from({ length: 500 }, (_, i) => ({ ts: i }))
  const s = M.parseState(raw({ rows, recent }))
  assert.equal(s.rows.length, M.MAX_ROWS)
  assert.equal(s.recent.length, M.MAX_EVENTS)
  assert.equal(s.recent.at(-1).ts, 499)           // keeps the newest events
})

test("stale or missing state is offline", () => {
  assert.equal(M.status(null, NOW, 0), "offline")
  assert.equal(M.status(M.parseState(raw({ ts: NOW - 60 })), NOW, 0), "offline")
  // a slow interval stretches the window
  assert.equal(M.status(M.parseState(raw({ ts: NOW - 60, interval: 30 })), NOW, 0), "secure")
})

test("status priorities", () => {
  assert.equal(M.status(M.parseState(raw({ error: "ss failed" })), NOW, 0), "error")
  assert.equal(M.status(M.parseState(raw({ worst_level: "CRITICAL" })), NOW, 0), "critical")
  assert.equal(M.status(M.parseState(raw({ worst_level: "WARN" })), NOW, 0), "warning")
  assert.equal(M.status(M.parseState(raw({ learning: true })), NOW, 0), "learning")
})

test("an unseen alert keeps the status raised after its socket is gone", () => {
  const s = M.parseState(raw({ recent: [{ kind: "ALERT", level: "CRITICAL", ts: NOW - 5 }] }))
  assert.equal(M.status(s, NOW, NOW - 10), "critical")
  assert.equal(M.unseenAlerts(s, NOW - 10).length, 1)
  // once seen, the status falls back to the live table
  assert.equal(M.status(s, NOW, NOW - 1), "secure")
  assert.equal(M.unseenAlerts(s, NOW - 1).length, 0)
})

test("pickFreshest prefers the newer daemon", () => {
  const a = M.parseState(raw({ ts: NOW - 10 }))
  const b = M.parseState(raw({ ts: NOW - 2 }))
  assert.equal(M.pickFreshest(a, b), b)
  assert.equal(M.pickFreshest(null, a), a)
  assert.equal(M.pickFreshest(a, null), a)
  assert.equal(M.pickFreshest(null, null), null)
})

test("threats: WARNING and above, riskiest first", () => {
  const s = M.parseState(raw({ rows: [{ score: 2 }, { score: 7 }, { score: 3 }, { score: 0 }] }))
  assert.deepEqual(plain(M.threats(s, 5).map((r) => r.score)), [7, 3])
})

test("endpoints and peers", () => {
  assert.equal(M.endpoint("1.2.3.4", 443), "1.2.3.4:443")
  assert.equal(M.endpoint("::1", 22), "[::1]:22")
  assert.equal(M.endpoint("*", 0), "*")
  assert.equal(M.peer({ dir: "listen", laddr: "0.0.0.0", lport: 22 }), "0.0.0.0:22")
  assert.equal(M.peer({ direction: "out", raddr: "8.8.8.8", rport: 53 }), "8.8.8.8:53")
})

test("meter fill is 0–10", () => {
  assert.equal(M.meterFill(-3), 0)
  assert.equal(M.meterFill(4), 4)
  assert.equal(M.meterFill(42), 10)
})

test("recent events are newest first", () => {
  const s = M.parseState(raw({ recent: [{ ts: 1 }, { ts: 2 }, { ts: 3 }] }))
  assert.deepEqual(plain(M.recentEvents(s, 2).map((e) => e.ts)), [3, 2])
})

// ───────────────────────── console ─────────────────────────
const rows = [
  { proc: "sshd(812)", dir: "in", score: 7, level: "CRITICAL", laddr: "10.0.0.2", lport: 22, raddr: "45.148.10.12", rport: 4444, reasons: "suspicious remote port 4444" },
  { proc: "chrome(1)", dir: "out", score: 2, raddr: "142.250.1.1", rport: 443, reasons: "public remote address" },
  { proc: "postgres(9)", dir: "listen", score: 0, laddr: "127.0.0.1", lport: 5432 },
  { proc: "xmrig(5)", dir: "listen", score: 8, level: "CRITICAL", laddr: "0.0.0.0", lport: 8099 },
]

test("views filter by direction and threat", () => {
  const s = M.parseState(raw({ rows }))
  const names = (v, q) => plain(M.viewRows(s, v, q).map((r) => r.proc))
  assert.deepEqual(names("all"), ["sshd(812)", "chrome(1)", "postgres(9)", "xmrig(5)"])
  assert.deepEqual(names("threats"), ["sshd(812)", "xmrig(5)"])
  assert.deepEqual(names("listen"), ["postgres(9)", "xmrig(5)"])
  assert.deepEqual(names("in"), ["sshd(812)"])
  assert.deepEqual(names("out"), ["chrome(1)"])
})

test("text filter matches process, address, port and reasons", () => {
  const s = M.parseState(raw({ rows }))
  const names = (q) => plain(M.viewRows(s, "all", q).map((r) => r.proc))
  assert.deepEqual(names("XMRIG"), ["xmrig(5)"])
  assert.deepEqual(names(":5432"), ["postgres(9)"])
  assert.deepEqual(names("45.148"), ["sshd(812)"])
  assert.deepEqual(names("remote port"), ["sshd(812)"])
  assert.deepEqual(names("   "), ["sshd(812)", "chrome(1)", "postgres(9)", "xmrig(5)"])
  assert.deepEqual(names("nothing-like-this"), [])
})

test("view counts and cycling", () => {
  const s = M.parseState(raw({ rows }))
  assert.deepEqual(plain(M.viewCounts(s)), { all: 4, threats: 2, in: 1, listen: 2, out: 1 })
  assert.deepEqual(plain(M.viewCounts(null)), { all: 0, threats: 0, in: 0, listen: 0, out: 0 })
  assert.equal(M.nextView("all", 1), "threats")
  assert.equal(M.nextView("all", -1), "out")
  assert.equal(M.nextView("bogus", 1), "threats")
})

test("clampIndex keeps the selection in range", () => {
  assert.equal(M.clampIndex(5, 3), 2)
  assert.equal(M.clampIndex(-1, 3), 0)
  assert.equal(M.clampIndex(2, 0), 0)
})

test("row signature is kept, bounded", () => {
  const s = M.parseState(raw({ rows: [{ sig: "chrome|out|tcp|443" }, { sig: "x".repeat(500) }] }))
  assert.equal(s.rows[0].sig, "chrome|out|tcp|443")
  assert.ok(s.rows[1].sig.length <= 120)
})

test("row keys follow a socket across refreshes", () => {
  const a = M.parseState(raw({ rows }))
  const key = M.rowKey(a.rows[3])
  // next refresh: order changed, a new row arrived
  const b = M.parseState(raw({ rows: [{ proc: "new(1)", score: 9 }, ...rows.slice().reverse()] }))
  assert.equal(b.rows[M.indexOfKey(b.rows, key)].proc, "xmrig(5)")
  assert.equal(M.indexOfKey(b.rows, "gone"), -1)
  assert.equal(M.indexOfKey(b.rows, ""), -1)
  assert.equal(M.rowKey(null), "")
})

test("reasons split into a bounded list", () => {
  assert.deepEqual(plain(M.reasonList({ reasons: "a · b · c" })), ["a", "b", "c"])
  assert.deepEqual(plain(M.reasonList({ reasons: "" })), [])
  assert.equal(M.reasonList({ reasons: Array(20).fill("x").join(" · ") }).length, 8)
})

test("context fields are validated and bounded", () => {
  const raw = JSON.stringify({
    schema: 1, ts: 100, interval: 2, stats: {},
    geo: { city: true, asn: "yes", built: 5, source: "DB-IP Lite (CC BY 4.0)" },
    rows: [{
      proto: "tcp", raddr: "8.8.8.8", rport: 443, dir: "out", score: 9, level: "CRITICAL",
      breakdown: [["internet", 2, "public"], ["<x>", 99, "y".repeat(500)], "junk"],
      peer_info: { scope: "internet", cc: "pl", country: "Poland", host: "evil<script>.example", asn: -5, org: "Org\u0000Name", seen: 3 },
      proc_info: { pid: 7, exe: "/tmp/x", parents: ["a(1)", 5, "b(2)", "c", "d", "e"], package: "", cmdline: "x --token •••" }
    }],
    recent: [{ kind: "ALERT", ts: 99, breakdown: [["tool", 4, "nc"]], peer_info: { cc: "DE" }, proc_info: {} }]
  })
  const s = M.parseState(raw)
  assert.deepEqual(plain(s.geo), { city: true, asn: false, built: 5, source: "DB-IP Lite (CC BY 4.0)" })
  const r = s.rows[0]
  assert.equal(r.breakdown.length, 3)
  assert.equal(r.breakdown[1].code, "other")
  assert.ok(r.breakdown[1].reason.length <= 200)
  assert.equal(r.breakdown[2].code, "other")
  assert.equal(r.peerInfo.cc, "")              // must be two capitals
  assert.equal(r.peerInfo.host, "")            // markup is not a host name
  assert.equal(r.peerInfo.asn, 0)
  assert.equal(r.peerInfo.org, "Org Name")
  assert.equal(r.procInfo.parents.length, 4)   // capped at 4 (numbers become text)
  assert.equal(r.procInfo.package, "")         // "" = no package, kept apart from null
  assert.equal(M.procInfo({}).package, null)
  assert.equal(s.recent[0].peerInfo.cc, "DE")
  assert.equal(M.topReason(s.recent[0]), "nc")
})

test("lookup address only for plain Internet IPs", () => {
  const mk = (raddr, scope, dir = "out") => ({ raddr, dir, peerInfo: { scope } })
  assert.equal(M.lookupAddress(mk("8.8.8.8", "internet")), "8.8.8.8")
  assert.equal(M.lookupAddress(mk("2a00:1450::200e", "internet")), "2a00:1450::200e")
  assert.equal(M.lookupAddress(mk("192.168.1.2", "lan")), "")
  assert.equal(M.lookupAddress(mk("8.8.8.8", "internet", "listen")), "")
  assert.equal(M.lookupAddress(mk("8.8.8.8;rm -rf /", "internet")), "")
  assert.equal(M.lookupAddress(mk("evil.com", "internet")), "")
})

test("advice codes and the top reason", () => {
  const parts = [{ code: "internet", points: 2, reason: "public" }, { code: "inbound_internet", points: 2, reason: "inbound" },
                 { code: "tempdir", points: 4, reason: "tmp" }, { code: "other", points: 9, reason: "?" }, { code: "tempdir", points: 4, reason: "tmp2" }]
  assert.deepEqual(plain(M.adviceCodes(parts)), ["tempdir", "internet", "inbound_internet"])
  assert.equal(M.topReason({ breakdown: parts.slice(0, 2) }), "inbound")
})

test("history keeps one sample per state and a bounded length", () => {
  let h = []
  const st = (ts, conns) => ({ ts, worstScore: 1, stats: { conns, listeners: 0, inbound: 0 }, rows: [{ score: 4 }, { score: 1 }] })
  h = M.pushHistory(h, st(1, 5))
  h = M.pushHistory(h, st(1, 5))
  assert.equal(h.length, 1)
  assert.equal(h[0].threats, 1)
  for (let i = 2; i < 300; i++) h = M.pushHistory(h, st(i, i))
  assert.equal(h.length, M.HISTORY)
  assert.deepEqual(plain(M.series(h, "conns").slice(-2)), [298, 299])
})

test("filter also searches the context", () => {
  const r = M.row({ proc: "x(1)", peer_info: { org: "Netia SA", cc: "PL", city: "Bydgoszcz" }, proc_info: { exe: "/opt/app/bin" } })
  assert.ok(M.matches(r, "netia"))
  assert.ok(M.matches(r, "bydgoszcz"))
  assert.ok(M.matches(r, "/opt/app"))
  assert.ok(!M.matches(r, "google"))
})

test("ago picks the largest whole unit", () => {
  assert.deepEqual(plain(M.ago(100, 70)), { unit: "s", n: 30 })
  assert.deepEqual(plain(M.ago(1000, 100)), { unit: "m", n: 15 })
  assert.deepEqual(plain(M.ago(100000, 0)), { unit: "d", n: 1 })
})

test("old daemons: no geo, reasons instead of a breakdown", () => {
  const s = M.parseState(JSON.stringify({ schema: 1, ts: 1, stats: {}, rows: [{ score: 2, reasons: "a · b" }] }))
  assert.equal(s.geo, null)
  assert.deepEqual(plain(M.scoreParts(s.rows[0]).map((p) => p.reason)), ["a", "b"])
  assert.equal(M.scoreParts(M.row({ score: 0 })).length, 0)
})

// ───────────────────────── firewall prompts (control socket) ─────────────────────────

const PROMPT = {
  id: "p7", ts: NOW, expires: NOW + 30, timeout: 30, proto: "tcp", daddr: "104.18.32.47", dport: 443,
  app: { pid: 42, name: "ollama", exe: "/usr/bin/ollama", user: "ollama", uid: 961, unit: "ollama.service",
         cmdline: "ollama serve", parents: ["systemd(1)"] },
  peer: { scope: "internet", service: "https", host: "registry.ollama.ai", cc: "US", country: "United States",
          asn: 13335, org: "Cloudflare, Inc." },
}
const line = (o) => JSON.stringify(o)

test("parses control messages", () => {
  const hello = M.parseControl(line({ type: "hello", prompts: [PROMPT, { id: "bad" }] }))
  assert.equal(hello.type, "hello")
  assert.equal(hello.prompts.length, 1)
  const p = M.parseControl(line({ type: "prompt", prompt: PROMPT })).prompt
  assert.deepEqual(plain([p.id, p.daddr, p.dport, p.proto, p.app.exe, p.app.uid, p.peer.org]),
                   ["p7", "104.18.32.47", 443, "tcp", "/usr/bin/ollama", 961, "Cloudflare, Inc."])
  assert.equal(M.appTitle(p), "ollama")
  assert.equal(M.secondsLeft(p, NOW + 10), 20)
  assert.equal(M.secondsLeft(p, NOW + 99), 0)
  assert.deepEqual(plain(M.parseControl(line({ type: "prompt-closed", id: "p7", action: "deny", how: "user" }))),
                   { type: "prompt-closed", id: "p7", action: "deny", how: "user" })
  assert.equal(M.parseControl(line({ type: "prompt-closed", id: "x" })), null)
  assert.equal(M.parseControl(line({ type: "error", error: "x".repeat(500) })).error.length, 200)
})

test("rejects bad control lines and prompts", () => {
  for (const bad of ["", "{", "[]", "null", line({ type: "nope" }), line({ type: "prompt" }),
                     line({ type: "prompt", prompt: { ...PROMPT, id: "p7; rm -rf" } }),
                     line({ type: "prompt", prompt: { ...PROMPT, daddr: "<b>1.2.3.4</b>" } }),
                     "x".repeat(M.MAX_LINE + 1), 42, undefined]) {
    assert.equal(M.parseControl(bad), null, String(bad).slice(0, 40))
  }
})

test("prompt text is plain, bounded and free of control characters", () => {
  const evil = { ...PROMPT, app: { ...PROMPT.app, cmdline: "<img src=https://x.invalid/t>\u0007" + "a".repeat(2000),
                                    name: "<b>x</b>" },
                 peer: { ...PROMPT.peer, host: "<script>.evil", org: "<i>org</i>" } }
  const p = M.parseControl(line({ type: "prompt", prompt: evil })).prompt
  assert.ok(p.app.cmdline.length <= 600)
  assert.ok(!p.app.cmdline.includes("\u0007"))
  assert.equal(p.peer.host, "")                          // not a host name: dropped
  assert.equal(p.app.name, "<b>x</b>")                   // kept as text – the QML shows it as PlainText
})

test("prompt list and verdict lines", () => {
  const p = M.promptInfo(PROMPT)
  let list = M.addPrompt([], p)
  list = M.addPrompt(list, p)
  assert.equal(list.length, 1)
  assert.equal(M.removePrompt(list, "p7").length, 0)
  assert.equal(M.verdictLine("p7", "allow", "forever", "destination"),
               '{"type":"verdict","id":"p7","action":"allow","scope":"forever","target":"destination"}\n')
  assert.equal(M.verdictLine("p7", "allow", "forever", "galaxy"), null)
  assert.equal(M.verdictLine("p7\n", "allow", "once", "port"), null)
  assert.equal(M.verdictLine("p7", "maybe", "once", "port"), null)
})

test("the bar connects only when the daemon asks", () => {
  const fw = (o) => M.parseState(raw({ firewall: { mode: "enforce", default_action: "ask", active: true, ...o } }))
  assert.equal(M.firewallAsks(fw({})), true)
  assert.equal(M.firewallAsks(fw({ mode: "shadow" })), false)
  assert.equal(M.firewallAsks(fw({ default_action: "deny" })), false)
  assert.equal(M.firewallAsks(fw({ active: false })), false)
  assert.equal(M.firewallAsks(M.parseState(raw())), false)
  assert.equal(M.parseState(raw({ firewall: { mode: "evil" } })).firewall, null)
})

test("filter finds what the table shows, every word, in the reader's language", () => {
  const s = M.parseState(raw({ rows: [
    { proto: "tcp", laddr: "10.0.0.2", lport: 5000, raddr: "142.250.1.1", rport: 443, dir: "out", proc: "chrome(1)",
      score: 2, level: "INFO", reasons: "", peer_info: { scope: "internet", org: "Google LLC" } },
    { proto: "tcp", laddr: "0.0.0.0", lport: 22, raddr: "", rport: 0, dir: "listen", proc: "sshd(2)",
      score: 0, level: "INFO", reasons: "", peer_info: { scope: "any" } },
  ] }))
  const labels = { dir: { out: "wychodzące", listen: "nasłuchuje" }, scope: { any: "wszystkie adresy" } }
  const names = (q) => plain(M.viewRows(s, "all", q, labels).map((r) => r.proc))
  assert.deepEqual(names("outbound"), ["chrome(1)"])
  assert.deepEqual(names("listening"), ["sshd(2)"])
  assert.deepEqual(names("all addresses"), ["sshd(2)"])
  assert.deepEqual(names("wychodzące"), ["chrome(1)"])
  assert.deepEqual(names("wszystkie adresy"), ["sshd(2)"])
  assert.deepEqual(names("chrome google"), ["chrome(1)"])
  assert.deepEqual(names("  chrome   GOOGLE "), ["chrome(1)"])
  assert.deepEqual(names("chrome sshd"), [])
  assert.deepEqual(names(""), ["chrome(1)", "sshd(2)"])
  // no labels given: the English words still work
  assert.equal(M.viewRows(s, "all", "outbound").length, 1)
})

// ───────────────────────── alerts, firewall status, set-rule, hold ─────────────────────────

const OUT_ROW = { proto: "tcp", laddr: "10.0.0.2", lport: 5000, raddr: "142.250.1.1", rport: 443, dir: "out",
                  proc: "curl(9)", score: 2, level: "INFO", reasons: "",
                  proc_info: { exe: "/usr/bin/curl", unit: "app-foo.scope" },
                  fw: { action: "deny", rule: "r-1", describe: "deny exe /usr/bin/curl → anywhere", note: "<b>x</b>" } }

test("rows carry the firewall's decision; junk is dropped", () => {
  const s = M.parseState(raw({ rows: [OUT_ROW, { ...OUT_ROW, fw: { action: "explode" } }, { ...OUT_ROW, fw: [] }],
                               firewall: { mode: "enforce", default_action: "ask", active: true } }))
  assert.deepEqual(plain(s.rows[0].fw), { action: "deny", rule: "r-1", describe: "deny exe /usr/bin/curl → anywhere", note: "<b>x</b>", names: [] })
  assert.equal(s.rows[1].fw, null)
  assert.equal(s.rows[2].fw, null)
  assert.equal(M.fwStatus({ action: "allow", rule: "bad id; rm" }).rule, "")
})

test("the alert list: kept by the daemon, else the alerts among the recent events", () => {
  const ev = (ts, kind, process) => ({ ts, kind, level: "CRITICAL", score: 7, proto: "tcp", direction: "out",
                                       process, raddr: "1.2.3.4", rport: 4444, reasons: ["suspicious port"] })
  const s = M.parseState(raw({ alerts: [ev(NOW - 50, "ALERT", "a(1)"), ev(NOW - 10, "ALERT", "b(2)")] }))
  assert.deepEqual(plain(M.viewAlerts(s, "", null).map((e) => e.process)), ["b(2)", "a(1)"])
  assert.deepEqual(plain(M.viewAlerts(s, "a(1) suspicious", null).map((e) => e.process)), ["a(1)"])
  const old = M.parseState(raw({ recent: [ev(NOW - 5, "CLOSED", "c(3)"), ev(NOW - 3, "ALERT", "d(4)")] }))
  assert.deepEqual(plain(old.alerts.map((e) => e.process)), ["d(4)"])
  assert.equal(M.parseState(raw({ alerts: new Array(300).fill(ev(NOW, "ALERT", "x(1)")) })).alerts.length, 50)
})

test("set-rule lines: only an outbound connection of a known program to an IP", () => {
  const fwState = M.parseState(raw({ rows: [OUT_ROW], firewall: { mode: "shadow", default_action: "allow", active: true } }))
  const r = fwState.rows[0]
  assert.equal(M.canSetRule(fwState, r), true)
  assert.deepEqual(JSON.parse(M.setRuleLine(r, "allow", "destination")),
                   { type: "set-rule", action: "allow", app: { exe: "/usr/bin/curl" }, target: "destination",
                     ip: "142.250.1.1", port: 443, proto: "tcp" })
  assert.deepEqual(JSON.parse(M.setRuleLine(r, "deny", "anywhere")),
                   { type: "set-rule", action: "deny", app: { exe: "/usr/bin/curl" }, target: "anywhere" })
  assert.equal(M.setRuleLine(r, "maybe", "anywhere"), null)
  assert.equal(M.setRuleLine(r, "allow", "port"), null)
  // a deleted file falls back to the unit; nothing known: no rule
  assert.deepEqual(plain(M.ruleApp({ dir: "out", procInfo: { exe: "/tmp/x", deleted: true, unit: "app-foo.scope" } })), { unit: "app-foo.scope" })
  assert.equal(M.ruleApp({ dir: "out", procInfo: { exe: "", unit: "" } }), null)
  assert.equal(M.ruleApp({ dir: "listen", procInfo: { exe: "/usr/bin/x" } }), null)
  assert.equal(M.ruleApp({ dir: "out", procInfo: { exe: "/usr/bin/*" } }), null)
  assert.equal(M.canSetRule(M.parseState(raw({ rows: [OUT_ROW] })), r), false)          // no firewall
  assert.equal(M.canSetRule(fwState, { ...r, raddr: "<b>" }), false)
})

test("hold lines and held prompts", () => {
  assert.equal(M.holdLine("p7"), '{"type":"hold","id":"p7"}\n')
  assert.equal(M.holdLine("p7\n"), null)
  const p = M.parseControl(JSON.stringify({ type: "prompt", prompt: { ...PROMPT, held: true } })).prompt
  assert.equal(p.held, true)
  const rs = M.parseControl(JSON.stringify({ type: "rule-set", action: "deny", describe: "d", replaced: 1 }))
  assert.deepEqual(plain(rs), { type: "rule-set", action: "deny", describe: "d", replaced: 1 })
})

test("phase 4: names, host target, rules list", () => {
  const p = M.promptInfo({ type: "prompt", id: "p1", proto: "tcp", daddr: "1.2.3.4", dport: 443,
                           names: ["registry.ollama.ai", "<b>x</b>", "edge.cdn.net"], app: {}, peer: {} })
  assert.deepEqual(plain(p.names), ["registry.ollama.ai", "edge.cdn.net"])
  const item = { dir: "out", proto: "tcp", raddr: "1.2.3.4", rport: 443, procInfo: { exe: "/usr/bin/ollama" },
                 fw: M.fwStatus({ action: "ask", names: ["registry.ollama.ai"] }) }
  const line = JSON.parse(M.setRuleLine(item, "allow", "host"))
  assert.equal(line.host, "registry.ollama.ai")
  assert.equal(line.port, 443)
  assert.equal(M.setRuleLine({ ...item, fw: M.fwStatus({ action: "ask" }) }, "allow", "host"), null)
  const r = M.parseControl(JSON.stringify({ type: "rules", total: 2, rules: [
    { id: "a1", action: "deny", describe: "deny x", source: "50-local.json", editable: true },
    { id: "bad id!", action: "allow" }, { id: "s", action: "maybe" }] }))
  assert.equal(r.rules.length, 1)
  assert.equal(JSON.parse(M.flipRuleLine(r.rules[0])).action, "allow")
  assert.equal(M.deleteRuleLine("x y"), null)
  assert.equal(M.viewRules(r.rules, "block").length, 1)
  assert.equal(M.viewRules(r.rules, "allowed").length, 0)
  assert.equal(M.parseControl('{"type":"rules-changed"}').type, "rules-changed")
  assert.equal(M.nextView("alerts", 1, ["all", "alerts", "rules"]), "rules")
  assert.equal(M.nextView("rules", 1, ["all", "alerts", "rules"]), "all")
})

test("reset and restore of your rules", () => {
  assert.deepEqual(JSON.parse(M.resetRulesLine()), { type: "reset-rules" })
  assert.deepEqual(JSON.parse(M.restoreRulesLine()), { type: "restore-rules" })
  const r = M.parseControl(JSON.stringify({ type: "rules", total: 3, restorable: true, rules: [
    { id: "sys", action: "allow", editable: false }, { id: "a", action: "deny", editable: true },
    { id: "b", action: "allow", editable: true }] }))
  assert.equal(r.restorable, true)
  assert.equal(M.ownRules(r.rules), 2)
  assert.equal(M.ownRules(null), 0)
  assert.deepEqual(plain(M.parseControl('{"type":"rules-reset","count":7}')), { type: "rules-reset", count: 7 })
  assert.equal(M.parseControl('{"type":"rules-restored","count":"x"}').count, 0)
  assert.equal(M.parseControl('{"type":"rules","rules":[]}').restorable, false)
})

test("unknown program: only this address; broad rules flagged", () => {
  const base = { type: "prompt", id: "p1", proto: "udp", daddr: "1.2.3.4", dport: 443, peer: {} }
  const u = M.promptInfo({ ...base, app: { uid: 1000 }, app_known: false, targets: ["destination", "host"] })
  assert.equal(u.appKnown, false)
  assert.deepEqual(plain(u.targets), ["destination", "host"])
  // an older daemon sends every target: the plugin still narrows it
  const old = M.promptInfo({ ...base, app: { uid: 1000 }, targets: ["destination", "host", "port", "anywhere"] })
  assert.deepEqual(plain(old.targets), ["destination", "host"])
  const k = M.promptInfo({ ...base, app: { exe: "/usr/bin/x", uid: 1000 }, targets: ["destination", "port", "anywhere"] })
  assert.equal(k.appKnown, true)
  assert.deepEqual(plain(k.targets), ["destination", "port", "anywhere"])
  const r = M.parseControl(JSON.stringify({ type: "rules", rules: [{ id: "a", action: "allow", broad: true }] }))
  assert.equal(r.rules[0].broad, true)
  assert.equal(M.viewRules(r.rules, "broad").length, 1)
})

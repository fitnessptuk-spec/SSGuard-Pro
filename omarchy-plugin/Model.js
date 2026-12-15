.pragma library

// Pure logic for the SSGuard Pro bar widget: reading and validating the daemon's
// state.json (schema 1, see the project README) and deriving the status.
//
// Everything in state.json is untrusted: process names and reasons come from
// the programs being watched, i.e. potentially from an intruder. Every field
// is type-checked, numbers are clamped, strings are stripped of control
// characters and length-limited, and collections are capped. The QML side
// additionally renders all of it with Text.PlainText.

var SCHEMA = 1
var MAX_BYTES = 2 * 1024 * 1024
var MAX_ROWS = 500
var MAX_EVENTS = 20
var MAX_ALERTS = 50
var MAX_TEXT = 160

var LEVEL_RANK = { "INFO": 0, "WARN": 1, "CRITICAL": 2 }
var DIRECTIONS = ["in", "out", "listen"]
var KINDS = ["NEW", "CLOSED", "NEW_LISTEN", "LISTEN_CLOSED", "ALERT", "WOULD_ASK", "WOULD_BLOCK", "BLOCKED", "ALLOWED"]

function text(value, max) {
  if (value === null || value === undefined) return ""
  if (typeof value !== "string" && typeof value !== "number") return ""
  var s = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ")
  var limit = max || MAX_TEXT
  return s.length > limit ? s.slice(0, limit - 1) + "…" : s
}

function num(value, lo, hi, fallback) {
  var n = Number(value)
  if (typeof value === "boolean" || value === null || value === "" || !isFinite(n)) return fallback
  return Math.min(hi, Math.max(lo, n))
}

function level(value) {
  return Object.prototype.hasOwnProperty.call(LEVEL_RANK, value) ? value : "INFO"
}

function direction(value) {
  return DIRECTIONS.indexOf(value) >= 0 ? value : "out"
}

function kind(value) {
  return KINDS.indexOf(value) >= 0 ? value : "NEW"
}

function port(value) {
  return Math.round(num(value, 0, 65535, 0))
}

// ───────────────────────── context (daemon 1.3+) ─────────────────────────

var SCOPES = ["internet", "lan", "loopback", "link-local", "multicast", "any", "other"]
// Score codes the plugin can explain (i18n "why.<code>" / "advice.<code>").
var CODES = ["internet", "inbound_internet", "suspect_port", "lan", "memfd", "updated", "deleted",
             "tempdir", "tool", "noproc", "new_listener_any", "new_listener"]

function obj(v) {
  return (v && typeof v === "object" && !Array.isArray(v)) ? v : {}
}

// Host names come from reverse DNS, which the owner of the address controls.
function hostName(v) {
  var s = text(v, 253)
  return /^[A-Za-z0-9_.-]+$/.test(s) ? s : ""
}

function peerInfo(raw) {
  var p = obj(raw)
  var cc = typeof p.cc === "string" && /^[A-Z]{2}$/.test(p.cc) ? p.cc : ""
  return {
    scope: SCOPES.indexOf(p.scope) >= 0 ? p.scope : "",
    service: text(p.service, 32),
    host: hostName(p.host),
    cc: cc,
    country: text(p.country, 60),
    city: text(p.city, 60),
    region: text(p.region, 60),
    asn: Math.round(num(p.asn, 0, 4294967295, 0)),
    org: text(p.org, 100),
    firstSeen: num(p.first_seen, 0, 1e11, 0),
    seen: Math.round(num(p.seen, 0, 1e9, 0))
  }
}

function procInfo(raw) {
  var p = obj(raw)
  var parents = Array.isArray(p.parents) ? p.parents.slice(0, 4).map(function(x) { return text(x, 48) }) : []
  return {
    pid: Math.round(num(p.pid, 0, 1e8, 0)),
    name: text(p.name, 48),
    exe: text(p.exe, 300),
    deleted: p.deleted === true,
    user: text(p.user, 32),
    parents: parents.filter(function(x) { return x !== "" }),
    started: num(p.started, 0, 1e11, 0),
    unit: text(p.unit, 120),
    // undefined = not looked up (yet); "" = the program belongs to no package
    package: typeof p.package === "string" ? text(p.package, 80) : null,
    cmdline: text(p.cmdline, 600)
  }
}

function breakdown(raw) {
  if (!Array.isArray(raw)) return []
  return raw.slice(0, 12).map(function(b) {
    if (!Array.isArray(b)) b = []
    var code = typeof b[0] === "string" && /^[a-z_]{1,24}$/.test(b[0]) ? b[0] : "other"
    return { code: code, points: Math.round(num(b[1], -20, 99, 0)), reason: text(b[2], 200) }
  })
}

function geoInfo(raw) {
  var g = obj(raw)
  return { city: g.city === true, asn: g.asn === true, built: num(g.built, 0, 1e11, 0), source: text(g.source, 60) }
}

// "Bydgoszcz, Poland" / "Poland" / ""
function place(p) {
  if (!p) return ""
  var parts = []
  if (p.city) parts.push(p.city)
  if (p.country) parts.push(p.country)
  return parts.join(", ")
}

// "AS12741 Netia SA"
function network(p) {
  if (!p || (!p.asn && !p.org)) return ""
  return (p.asn ? "AS" + p.asn + " " : "") + p.org
}

function row(r) {
  if (!r || typeof r !== "object") r = {}
  return {
    proto: r.proto === "udp" ? "udp" : "tcp",
    laddr: text(r.laddr, 64),
    lport: port(r.lport),
    raddr: text(r.raddr, 64),
    rport: port(r.rport),
    dir: direction(r.dir),
    proc: text(r.proc, 48),
    score: Math.round(num(r.score, 0, 99, 0)),
    level: level(r.level),
    whitelisted: r.whitelisted === true,
    known: r.known === true,
    reasons: text(r.reasons, 400),
    sig: text(r.sig, 120),
    breakdown: breakdown(r.breakdown),
    peerInfo: peerInfo(r.peer_info),
    procInfo: procInfo(r.proc_info),
    fw: fwStatus(r.fw)
  }
}

// What the firewall's rules decide for an outbound connection (daemon 0.5+); null: unknown.
var FW_ACTIONS = ["allow", "deny", "ask"]
function fwStatus(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  if (FW_ACTIONS.indexOf(raw.action) < 0) return null
  return {
    action: raw.action,
    rule: typeof raw.rule === "string" && /^[A-Za-z0-9._:-]{1,80}$/.test(raw.rule) ? raw.rule : "",
    describe: text(raw.describe, 300),
    note: text(raw.note, 200),
    names: nameList(raw.names, 3)
  }
}

function event(e) {
  if (!e || typeof e !== "object") e = {}
  var reasons = Array.isArray(e.reasons) ? e.reasons.slice(0, 5).map(function(x) { return text(x, 200) }) : []
  return {
    ts: num(e.ts, 0, 1e11, 0),
    kind: kind(e.kind),
    level: level(e.level),
    score: Math.round(num(e.score, 0, 99, 0)),
    proto: e.proto === "udp" ? "udp" : "tcp",
    laddr: text(e.laddr, 64),
    lport: port(e.lport),
    raddr: text(e.raddr, 64),
    rport: port(e.rport),
    direction: direction(e.direction),
    process: text(e.process, 48),
    reasons: reasons,
    breakdown: breakdown(e.breakdown),
    peerInfo: peerInfo(e.peer_info),
    procInfo: procInfo(e.proc_info),
    fw: fwStatus(e.fw)
  }
}

// Parse the raw file text. Returns null for anything that is not a
// schema-1 SSGuard Pro state (missing file, partial write, garbage, too big).
function parseState(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_BYTES) return null
  var d
  try {
    d = JSON.parse(raw)
  } catch (e) {
    return null
  }
  if (!d || typeof d !== "object" || Array.isArray(d) || d.schema !== SCHEMA) return null
  var st = (d.stats && typeof d.stats === "object") ? d.stats : {}
  return {
    version: text(d.version, 20),
    ts: num(d.ts, 0, 1e11, 0),
    started: num(d.started, 0, 1e11, 0),
    interval: num(d.interval, 0.5, 3600, 2),
    isRoot: d.is_root === true,
    learning: d.learning === true,
    baselineSize: Math.round(num(d.baseline_size, 0, 1e7, 0)),
    error: d.error ? text(d.error, 200) : "",
    stats: {
      conns: Math.round(num(st.conns, 0, 1e7, 0)),
      listeners: Math.round(num(st.listeners, 0, 1e7, 0)),
      inbound: Math.round(num(st.inbound, 0, 1e7, 0)),
      alerts: Math.round(num(st.alerts, 0, 1e9, 0))
    },
    worstScore: Math.round(num(d.worst_score, 0, 99, 0)),
    worstLevel: level(d.worst_level),
    // null: a daemon older than 1.3, which knows nothing about locations
    geo: d.geo && typeof d.geo === "object" ? geoInfo(d.geo) : null,
    rows: Array.isArray(d.rows) ? d.rows.slice(0, MAX_ROWS).map(row) : [],
    recent: Array.isArray(d.recent) ? d.recent.slice(-MAX_EVENTS).map(event) : [],
    // the alert list (daemon 0.5+); older daemons: the alerts among the recent events
    alerts: Array.isArray(d.alerts) ? d.alerts.slice(-MAX_ALERTS).map(event)
            : (Array.isArray(d.recent) ? d.recent.slice(-MAX_EVENTS).map(event).filter(function(e) { return e.kind === "ALERT" }) : []),
    firewall: firewallInfo(d.firewall)
  }
}

// ───────────────────────── firewall (daemon 0.4+) ─────────────────────────

var FW_MODES = ["shadow", "enforce"]
var FW_DEFAULTS = ["allow", "deny", "ask"]

// null: no firewall running
function firewallInfo(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  if (FW_MODES.indexOf(raw.mode) < 0) return null
  return {
    mode: raw.mode,
    defaultAction: FW_DEFAULTS.indexOf(raw.default_action) >= 0 ? raw.default_action : "allow",
    active: raw.active === true,
    pending: Math.round(num(raw.pending, 0, 1000, 0)),
    rules: Math.round(num(raw.rules, 0, 1e6, 0)),
    denied: Math.round(num(raw.denied, 0, 1e12, 0))
  }
}

// The bar connects to the control socket only when there is something to ask.
function firewallAsks(state) {
  var fw = state && state.firewall
  return !!(fw && fw.active && fw.mode === "enforce" && fw.defaultAction === "ask")
}

var MAX_LINE = 64 * 1024
var MAX_PROMPTS = 50
var PROMPT_SCOPES = ["once", "session", "forever"]
var PROMPT_TARGETS = ["destination", "host", "port", "anywhere"]
var CLOSE_HOW = ["user", "timeout", "rule", "no-client"]

function ipText(v) {
  var s = text(v, 64)
  return /^[0-9A-Fa-f:.]+$/.test(s) ? s : ""
}

function promptInfo(raw) {
  var p = obj(raw)
  var id = typeof p.id === "string" && /^p[0-9]{1,12}$/.test(p.id) ? p.id : ""
  var daddr = ipText(p.daddr)
  if (!id || !daddr) return null
  var a = obj(p.app)
  var app = procInfo(a)
  app.uid = Math.round(num(a.uid, -1, 4294967295, -1))
  // a program we cannot name is every program of its user: such a rule names an address only
  var appKnown = typeof p.app_known === "boolean" ? p.app_known : (app.exe !== "" || app.unit !== "")
  var targets = Array.isArray(p.targets)
      ? PROMPT_TARGETS.filter(function(t) { return p.targets.indexOf(t) >= 0 }) : PROMPT_TARGETS.slice()
  if (!appKnown) targets = targets.filter(function(t) { return t === "destination" || t === "host" })
  if (targets.length === 0) targets = ["destination"]
  return {
    id: id,
    ts: num(p.ts, 0, 1e11, 0),
    expires: num(p.expires, 0, 1e11, 0),
    timeout: num(p.timeout, 1, 3600, 60),
    held: p.held === true,
    proto: p.proto === "udp" ? "udp" : "tcp",
    daddr: daddr,
    dport: port(p.dport),
    app: app,
    peer: peerInfo(p.peer),
    // what DNS answered for the address (daemon 0.5+): the name the program asked for first
    names: nameList(p.names, 5),
    targets: targets,
    appKnown: appKnown
  }
}

function nameList(raw, max) {
  if (!Array.isArray(raw)) return []
  return raw.slice(0, max).map(hostName).filter(function(n) { return n !== "" })
}

// One line from the control socket → a checked message, or null.
function parseControl(line) {
  if (typeof line !== "string" || line.length === 0 || line.length > MAX_LINE) return null
  var m
  try {
    m = JSON.parse(line)
  } catch (e) {
    return null
  }
  if (!m || typeof m !== "object" || Array.isArray(m)) return null
  if (m.type === "hello") {
    var list = Array.isArray(m.prompts) ? m.prompts.slice(0, MAX_PROMPTS).map(promptInfo) : []
    return { type: "hello", prompts: list.filter(function(p) { return p !== null }) }
  }
  if (m.type === "prompt") {
    var pr = promptInfo(m.prompt)
    return pr ? { type: "prompt", prompt: pr } : null
  }
  if (m.type === "prompt-closed") {
    if (typeof m.id !== "string" || !/^p[0-9]{1,12}$/.test(m.id)) return null
    return { type: "prompt-closed", id: m.id, action: m.action === "deny" ? "deny" : "allow",
             how: CLOSE_HOW.indexOf(m.how) >= 0 ? m.how : "rule" }
  }
  if (m.type === "rules") {
    var rules = Array.isArray(m.rules) ? m.rules.slice(0, MAX_RULES).map(ruleInfo).filter(function(r) { return r !== null }) : []
    return { type: "rules", rules: rules, total: Math.round(num(m.total, 0, 1e7, rules.length)),
             errors: Array.isArray(m.errors) ? m.errors.slice(0, 10).map(function(e) { return text(e, 200) }) : [],
             restorable: m.restorable === true }
  }
  if (m.type === "rules-reset" || m.type === "rules-restored")
    return { type: m.type, count: Math.round(num(m.count, 0, 1e7, 0)) }
  if (m.type === "rules-changed") return { type: "rules-changed" }
  if (m.type === "rule-set") {
    return { type: "rule-set", action: m.action === "deny" ? "deny" : "allow",
             describe: text(m.describe, 300), replaced: Math.round(num(m.replaced, 0, 1e6, 0)) }
  }
  if (m.type === "error") return { type: "error", error: text(m.error, 200) }
  return null
}

var MAX_RULES = 500
var RULE_ID = /^[A-Za-z0-9._:@+-]{1,80}$/

function ruleInfo(raw) {
  var r = obj(raw)
  if (typeof r.id !== "string" || !RULE_ID.test(r.id)) return null
  if (r.action !== "allow" && r.action !== "deny") return null
  return {
    id: r.id,
    action: r.action,
    describe: text(r.describe, 300),
    note: text(r.note, 200),
    source: text(r.source, 80),
    editable: r.editable === true,
    broad: r.broad === true,
    until: num(r.until, 0, 1e11, 0),
    expired: r.expired === true,
    created: text(r.created, 40),
    by: text(r.by, 40)
  }
}

function resetRulesLine() {
  return JSON.stringify({ type: "reset-rules" }) + "\n"
}

function restoreRulesLine() {
  return JSON.stringify({ type: "restore-rules" }) + "\n"
}

// How many rules a reset would take: yours, not the system's.
function ownRules(rules) {
  return (rules || []).filter(function(r) { return r.editable }).length
}

function listRulesLine() {
  return JSON.stringify({ type: "list-rules" }) + "\n"
}

function deleteRuleLine(id) {
  if (typeof id !== "string" || !RULE_ID.test(id)) return null
  return JSON.stringify({ type: "delete-rule", id: id }) + "\n"
}

function flipRuleLine(rule) {
  if (!rule || !RULE_ID.test(rule.id)) return null
  return JSON.stringify({ type: "update-rule", id: rule.id, action: rule.action === "allow" ? "deny" : "allow" }) + "\n"
}

// The rules list through the console's text filter.
function viewRules(rules, query) {
  var words = String(query || "").toLowerCase().split(/\s+/).filter(function(w) { return w !== "" })
  return (rules || []).filter(function(r) {
    var hay = [r.id, r.action, r.action === "deny" ? "block blocked" : "allow allowed", r.describe, r.note,
               r.source, r.by, r.broad ? "broad" : ""].join("\n").toLowerCase()
    return words.every(function(w) { return hay.indexOf(w) >= 0 })
  })
}

function holdLine(id) {
  if (typeof id !== "string" || !/^p[0-9]{1,12}$/.test(id)) return null
  return JSON.stringify({ type: "hold", id: id }) + "\n"
}

// The firewall can take a rule for this row/event: an outbound connection of a
// known program (its file, else its systemd unit) to a plain IP address.
function ruleApp(item) {
  if (!item) return null
  var dir = item.dir || item.direction
  if (dir !== "out") return null
  var pi = item.procInfo || {}
  if (pi.exe && pi.exe.charAt(0) === "/" && !/[*?[\n]/.test(pi.exe) && !pi.deleted) return { exe: pi.exe }
  if (pi.unit && /^[A-Za-z0-9@._:\\-]{1,256}$/.test(pi.unit)) return { unit: pi.unit }
  return null
}

function canSetRule(state, item) {
  var fw = state && state.firewall
  if (!fw || !fw.active || ruleApp(item) === null) return false
  return ipText(item.raddr) !== "" && item.rport > 0
}

// "allow" / "deny" this program → this address (target "destination") or anywhere.
function setRuleLine(item, action, target) {
  var app = ruleApp(item)
  if (app === null || (action !== "allow" && action !== "deny")) return null
  if (target !== "destination" && target !== "host" && target !== "anywhere") return null
  var m = { type: "set-rule", action: action, app: app, target: target }
  if (target === "host") {
    var names = item.fw ? item.fw.names : []
    if (!names || names.length === 0 || !(item.rport > 0)) return null
    m.host = names[0]
    m.port = item.rport
    m.proto = item.proto === "udp" ? "udp" : "tcp"
  } else if (target === "destination") {
    var ip = ipText(item.raddr)
    if (ip === "" || !(item.rport > 0)) return null
    m.ip = ip
    m.port = item.rport
    m.proto = item.proto === "udp" ? "udp" : "tcp"
  }
  return JSON.stringify(m) + "\n"
}

function addPrompt(list, p) {
  var out = (list || []).filter(function(x) { return x.id !== p.id })
  out.push(p)
  return out.slice(-MAX_PROMPTS)
}

function removePrompt(list, id) {
  return (list || []).filter(function(x) { return x.id !== id })
}

// The message the bar sends back; null when an argument is not one we know.
function verdictLine(id, action, scope, target) {
  if (typeof id !== "string" || !/^p[0-9]{1,12}$/.test(id)) return null
  if (action !== "allow" && action !== "deny") return null
  if (PROMPT_SCOPES.indexOf(scope) < 0 || PROMPT_TARGETS.indexOf(target) < 0) return null
  return JSON.stringify({ type: "verdict", id: id, action: action, scope: scope, target: target }) + "\n"
}

function secondsLeft(p, nowSec) {
  if (!p || !p.expires) return 0
  return Math.max(0, Math.ceil(p.expires - nowSec))
}

// The program as people know it: its file name, else the process name, else the user.
function appTitle(p) {
  if (!p) return ""
  var a = p.app
  if (a.exe) return a.exe.split("/").pop()
  if (a.name) return a.name
  if (a.unit) return a.unit
  return ""
}

// Two daemons may write state (the root service and a per-user instance);
// show whichever is newer.
function pickFreshest(a, b) {
  if (!a) return b || null
  if (!b) return a
  return b.ts > a.ts ? b : a
}

function isStale(state, nowSec) {
  if (!state) return true
  return nowSec - state.ts > Math.max(15, state.interval * 6)
}

function unseenAlerts(state, sinceSec) {
  if (!state) return []
  return state.recent.filter(function(e) { return e.kind === "ALERT" && e.ts > sinceSec })
}

function latestEventTs(state) {
  if (!state || state.recent.length === 0) return 0
  return state.recent.reduce(function(m, e) { return Math.max(m, e.ts) }, 0)
}

// One of: offline, error, critical, warning, learning, secure.
// Unseen alerts count even if the socket behind them is already gone.
function status(state, nowSec, sinceSec) {
  if (isStale(state, nowSec)) return "offline"
  if (state.error) return "error"
  var rank = LEVEL_RANK[state.worstLevel]
  unseenAlerts(state, sinceSec).forEach(function(e) { rank = Math.max(rank, LEVEL_RANK[e.level]) })
  if (rank >= 2) return "critical"
  if (rank >= 1) return "warning"
  if (state.learning) return "learning"
  return "secure"
}

// Sockets worth showing: WARNING and above, riskiest first (the daemon
// already sorts, but don't rely on it).
var THREAT_SCORE = 3

function threats(state, limit) {
  if (!state) return []
  return state.rows
    .filter(function(r) { return r.score >= THREAT_SCORE })
    .sort(function(a, b) { return b.score - a.score })
    .slice(0, limit || 5)
}

function recentEvents(state, limit) {
  if (!state) return []
  return state.recent.slice(-(limit || 5)).reverse()
}

// Ten threat-meter segments; a score of 10+ fills them all.
function meterFill(score) {
  return Math.max(0, Math.min(10, Math.round(score)))
}

function endpoint(addr, p) {
  var a = addr || "*"
  if (a.indexOf(":") >= 0) a = "[" + a + "]"
  return p ? a + ":" + p : a
}

// The far end of a row or event: the remote peer, or the local port for a listener.
function peer(item) {
  var dir = item.dir || item.direction
  if (dir === "listen") return endpoint(item.laddr, item.lport)
  return endpoint(item.raddr, item.rport)
}

function secondsAgo(nowSec, ts) {
  return Math.max(0, Math.round(nowSec - ts))
}

// ───────────────────────── console ─────────────────────────

// The console's views, in Tab order.
var VIEWS = ["all", "threats", "in", "listen", "out"]

function inView(r, view) {
  if (view === "threats") return r.score >= THREAT_SCORE
  if (view === "in" || view === "listen" || view === "out") return r.dir === view
  return true
}

// Case-insensitive substring match over everything a row shows.
// The words a row is found by: what the table and the inspector show for it.
// `labels` holds the shown names of codes, in the reader's language
// ({ dir: { out: "outbound" }, scope: { any: "all addresses" } }); the English
// ones always count too.
var DIR_WORDS = { out: "outbound", in: "inbound", listen: "listening" }
var SCOPE_WORDS = { internet: "internet", lan: "local network", loopback: "this machine", "link-local": "link-local",
                    multicast: "multicast", any: "all addresses", other: "other" }

function haystack(r, labels) {
  var p = r.peerInfo || {}
  var pi = r.procInfo || {}
  var l = labels || {}
  var dirs = l.dir || {}
  var scopes = l.scope || {}
  return [r.proc, r.proto, r.dir, DIR_WORDS[r.dir] || "", dirs[r.dir] || "",
          endpoint(r.laddr, r.lport), endpoint(r.raddr, r.rport), r.reasons, r.level, r.sig,
          p.host, p.cc, p.country, p.region, p.city, p.org, p.asn ? "AS" + p.asn : "", p.service,
          p.scope, SCOPE_WORDS[p.scope] || "", scopes[p.scope] || "",
          pi.name, pi.exe, pi.user, pi.package, pi.unit, pi.cmdline].join("\n").toLowerCase()
}

// Every word of the query must be somewhere in the row: "chrome google" finds
// Chrome's connections to Google.
function matches(r, query, labels) {
  var words = String(query || "").toLowerCase().split(/\s+/).filter(function(w) { return w !== "" })
  if (words.length === 0) return true
  var hay = haystack(r, labels)
  return words.every(function(w) { return hay.indexOf(w) >= 0 })
}

function viewRows(state, view, query, labels) {
  if (!state) return []
  return state.rows.filter(function(r) { return inView(r, view) && matches(r, query, labels) })
}

// The alert list, newest first, through the same text filter as the table.
function viewAlerts(state, query, labels) {
  if (!state || !Array.isArray(state.alerts)) return []
  return state.alerts.filter(function(e) {
    return matches({ proc: e.process, proto: e.proto, dir: e.direction, laddr: e.laddr, lport: e.lport,
                     raddr: e.raddr, rport: e.rport, reasons: e.reasons.join(" "), level: e.level,
                     peerInfo: e.peerInfo, procInfo: e.procInfo }, query, labels)
  }).reverse()
}

// How many rows each view holds (before the text filter), for the tab labels.
function viewCounts(state) {
  var counts = {}
  VIEWS.forEach(function(v) { counts[v] = 0 })
  if (!state) return counts
  state.rows.forEach(function(r) {
    VIEWS.forEach(function(v) { if (inView(r, v)) counts[v]++ })
  })
  return counts
}

function nextView(view, delta, views) {
  var list = Array.isArray(views) && views.length > 0 ? views : VIEWS
  var i = list.indexOf(view)
  if (i < 0) i = 0
  return list[(i + delta + list.length) % list.length]
}

// Keep a selection index inside a list that may have shrunk.
function clampIndex(index, count) {
  if (count <= 0) return 0
  return Math.max(0, Math.min(count - 1, index))
}

// A row's identity across refreshes, so the selection follows the socket
// rather than staying on a position whose contents change every cycle.
function rowKey(r) {
  if (!r) return ""
  return [r.proto, r.laddr, r.lport, r.raddr, r.rport, r.dir].join("|")
}

function indexOfKey(rows, key) {
  if (!key) return -1
  for (var i = 0; i < rows.length; i++) if (rowKey(rows[i]) === key) return i
  return -1
}

// Reasons arrive joined with " · "; the console lists them one per line.
function reasonList(r) {
  if (!r || !r.reasons) return []
  return r.reasons.split(" · ").filter(function(x) { return x !== "" }).slice(0, 8)
}

// ───────────────────────── history ─────────────────────────

// One sample per new state file: kept by GuardState for the sparklines.
var HISTORY = 120

function pushHistory(history, state) {
  var h = Array.isArray(history) ? history.slice(-(HISTORY - 1)) : []
  if (!state) return h
  if (h.length && h[h.length - 1].ts === state.ts) return history
  h.push({
    ts: state.ts,
    conns: state.stats.conns,
    listeners: state.stats.listeners,
    inbound: state.stats.inbound,
    threats: state.rows.filter(function(r) { return r.score >= THREAT_SCORE }).length,
    worst: state.worstScore
  })
  return h
}

function series(history, key) {
  return (history || []).map(function(s) { return s[key] || 0 })
}

// The event's own socket in the current table (still open), if any.
function rowForEvent(state, e) {
  if (!state || !e) return null
  for (var i = 0; i < state.rows.length; i++) {
    var r = state.rows[i]
    if (r.proto === e.proto && r.lport === e.lport && r.rport === e.rport && r.raddr === e.raddr && r.laddr === e.laddr)
      return r
  }
  return null
}

// ───────────────────────── inspector ─────────────────────────

// How long ago, in the largest whole unit: { unit: "s" | "m" | "h" | "d", n }
function ago(nowSec, ts) {
  var s = Math.max(0, Math.round(nowSec - ts))
  if (s < 60) return { unit: "s", n: s }
  if (s < 3600) return { unit: "m", n: Math.floor(s / 60) }
  if (s < 86400) return { unit: "h", n: Math.floor(s / 3600) }
  return { unit: "d", n: Math.floor(s / 86400) }
}

// The remote address of a row/event, when it is safe and useful to act on:
// a plain IP on the Internet (never a name, never markup).
function lookupAddress(item) {
  if (!item) return ""
  var dir = item.dir || item.direction
  var p = item.peerInfo || {}
  if (dir === "listen" || p.scope !== "internet") return ""
  var a = String(item.raddr || "")
  if (/^[0-9.]{7,15}$/.test(a) || (/^[0-9a-fA-F:]{2,39}$/.test(a) && a.indexOf(":") >= 0)) return a
  return ""
}

// Score parts worth explaining, biggest first, one per code.
function adviceCodes(parts) {
  var seen = {}
  return (parts || [])
    .filter(function(b) { return CODES.indexOf(b.code) >= 0 && (b.points > 0 || b.code === "updated") })
    .sort(function(a, b) { return b.points - a.points })
    .filter(function(b) { if (seen[b.code]) return false; seen[b.code] = true; return true })
    .map(function(b) { return b.code })
}

// Score parts to list; a daemon older than 1.3 sends only the reasons.
function scoreParts(item) {
  if (!item) return []
  if (item.breakdown && item.breakdown.length) return item.breakdown
  var reasons = Array.isArray(item.reasons) ? item.reasons : reasonList(item)
  return reasons.map(function(r) { return { code: "other", points: 0, reason: r } })
}

// The reason that weighs most (for one-line summaries of an alert).
function topReason(item) {
  if (!item) return ""
  // biggest first; on a tie the generic "public address" goes last
  var parts = (item.breakdown || []).slice().sort(function(a, b) {
    return (b.points - a.points) || ((a.code === "internet") - (b.code === "internet"))
  })
  if (parts.length && parts[0].reason) return parts[0].reason
  if (Array.isArray(item.reasons)) return item.reasons.length ? item.reasons[0] : ""
  return reasonList(item)[0] || ""
}

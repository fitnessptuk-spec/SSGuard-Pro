import QtQuick
import Quickshell.Io
import "Model.js" as Model

// The link to the SSGuard Pro daemon's control socket: prompts come in, answers go out.
//
// It connects only while the daemon's state says it asks (enforce + default_action
// = ask), so a bar without the firewall never touches the socket. The socket is
// 0660 root:ssguard-pro – members of that group only. Every line is checked by
// Model.parseControl and shown as plain text only.
Item {
  id: link
  visible: false

  property bool wanted: false
  property string path: "/run/ssguard-pro/control.sock"
  // previews: a JSON file with one prompt object (as the daemon sends it)
  property string fixture: ""

  property var prompts: []
  readonly property bool connected: socket.connected
  property string lastError: ""

  signal promptArrived(var prompt)
  // the daemon saved a rule (set from the console): { action, describe, replaced }
  signal ruleSet(var result)
  signal failed(string error)

  // the rules in force (the console's Rules view asks for them)
  property var rules: []
  property int rulesTotal: 0
  property var ruleErrors: []
  property bool restorable: false          // a reset's copy is there to bring back
  signal rulesReset(int count)
  signal rulesRestored(int count)
  property bool rulesWanted: false
  function requestRules() { return send(Model.listRulesLine()) }
  onRulesWantedChanged: if (rulesWanted) requestRules()

  // Send one checked line (from Model.*Line); false when it could not go out.
  function send(line) {
    if (line === null || link.fixture !== "" || !socket.connected) return false
    socket.write(line)
    socket.flush()
    return true
  }

  // Keep a prompt open: the countdown stops until it is answered (up to 10 min).
  function hold(id) {
    let line = Model.holdLine(id)
    if (line === null) return false
    if (link.fixture !== "") {
      prompts = prompts.map(function(p) { return p.id === id ? Object.assign({}, p, { held: true }) : p })
      return true
    }
    return send(line)
  }

  // Answer a prompt. It leaves the list at once; the daemon's prompt-closed follows.
  function answer(id, action, scope, target) {
    var line = Model.verdictLine(id, action, scope, target)
    if (line === null) return false
    prompts = Model.removePrompt(prompts, id)
    if (link.fixture !== "") return true
    if (!socket.connected) return false
    socket.write(line)
    socket.flush()
    return true
  }

  function handle(line) {
    var m = Model.parseControl(String(line))
    if (m === null) return
    if (m.type === "hello") {
      prompts = m.prompts
      if (m.prompts.length > 0) link.promptArrived(m.prompts[m.prompts.length - 1])
    } else if (m.type === "prompt") {
      // an update of an open prompt (it was put on hold) keeps its place and opens nothing
      let known = prompts.some(function(p) { return p.id === m.prompt.id })
      prompts = known ? prompts.map(function(p) { return p.id === m.prompt.id ? m.prompt : p })
                      : Model.addPrompt(prompts, m.prompt)
      if (!known) link.promptArrived(m.prompt)
    } else if (m.type === "prompt-closed") {
      prompts = Model.removePrompt(prompts, m.id)
    } else if (m.type === "rules") {
      rules = m.rules
      rulesTotal = m.total
      ruleErrors = m.errors
      restorable = m.restorable
    } else if (m.type === "rules-reset") {
      link.rulesReset(m.count)
    } else if (m.type === "rules-restored") {
      link.rulesRestored(m.count)
    } else if (m.type === "rules-changed") {
      requestRules()
    } else if (m.type === "rule-set") {
      link.ruleSet(m)
    } else if (m.type === "error") {
      lastError = m.error
      link.failed(m.error)
    }
  }

  Socket {
    id: socket
    path: link.path
    parser: SplitParser {
      onRead: function(data) { link.handle(data) }
    }
    onConnectionStateChanged: {
      // prompts belong to a connection: a new one starts with the daemon's hello
      if (!connected) link.prompts = []
      else link.requestRules()             // the Rules tab shows their count
    }
  }

  onWantedChanged: {
    if (wanted && fixture === "") socket.connected = true
    else if (!wanted) socket.connected = false
  }

  // The daemon may start (or restart) after the shell: try again every few seconds.
  Timer {
    interval: 5000
    repeat: true
    running: link.wanted && !socket.connected && link.fixture === ""
    onTriggered: socket.connected = true
  }

  FileView {
    id: fixtureFile
    path: link.fixture
    onLoaded: {
      var p = null
      try { p = Model.promptInfo(JSON.parse(fixtureFile.text())) } catch (e) { p = null }
      if (p) {
        // keep the preview's countdown alive
        p.expires = Date.now() / 1000 + p.timeout * 0.7
        link.prompts = [p]
        link.promptArrived(p)
      }
    }
  }
}

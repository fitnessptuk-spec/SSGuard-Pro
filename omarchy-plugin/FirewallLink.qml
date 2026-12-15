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
      prompts = Model.addPrompt(prompts, m.prompt)
      link.promptArrived(m.prompt)
    } else if (m.type === "prompt-closed") {
      prompts = Model.removePrompt(prompts, m.id)
    } else if (m.type === "error") {
      lastError = m.error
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

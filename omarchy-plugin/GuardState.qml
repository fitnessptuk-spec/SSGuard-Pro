import QtQuick
import Quickshell
import qs.Commons
import "Model.js" as Model

// Reads the SSGuard Pro daemon's state for the bar widget and the console.
//
// The root service writes /run/ssguard-pro/state.json, an ssguard-pro you run yourself
// writes to $XDG_RUNTIME_DIR/ssguard-pro/state.json; whichever is fresher wins.
// The result is validated by Model.parseState, but its strings are still
// untrusted and must only be shown as plain text.
Item {
  id: gs
  visible: false

  // Read this file instead of the daemon's (previews and tests).
  property string fixture: ""
  // Ticks the clock for staleness and "updated … ago"; while the daemon is
  // offline it also rereads, so a daemon that starts later is noticed.
  property int tickInterval: 5000

  readonly property string runtimeDir: Quickshell.env("XDG_RUNTIME_DIR") || ""

  WatchedFile { id: serviceFile; path: gs.fixture !== "" ? gs.fixture : "/run/ssguard-pro/state.json" }
  WatchedFile {
    id: userFile
    path: gs.fixture === "" && gs.runtimeDir !== "" ? gs.runtimeDir + "/ssguard-pro/state.json" : ""
  }

  readonly property var guard: Model.pickFreshest(Model.parseState(serviceFile.text),
                                                  Model.parseState(userFile.text))
  property real nowSec: Date.now() / 1000
  readonly property bool offline: Model.isStale(guard, nowSec)

  // Recent samples (one per state update) for the activity sparkline.
  property var history: []

  onGuardChanged: {
    nowSec = Date.now() / 1000
    history = Model.pushHistory(history, guard)
  }

  Timer {
    interval: gs.tickInterval
    running: true
    repeat: true
    onTriggered: {
      gs.nowSec = Date.now() / 1000
      if (gs.offline) {
        serviceFile.reread()
        if (userFile.path !== "") userFile.reread()
      }
    }
  }
}

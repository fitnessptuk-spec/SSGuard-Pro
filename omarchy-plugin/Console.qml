import Quickshell.Wayland
import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// The SSGuard Pro console: a full-screen overlay with every socket, summoned with
// SUPER + CTRL + G (`omarchy-shell shell toggle snax2.ssguard-pro`) or from the
// bar widget's HUD. The content lives in ConsoleView.qml; this is the window,
// the scrim and the keyboard.
Item {
  id: root

  property var shell: null
  property var manifest: null
  property bool opened: false

  function open(payloadJson) {
    root.opened = true
    view.reset()
    // the bar's HUD may ask for a given event or socket
    let request = null
    try { request = JSON.parse(String(payloadJson || "{}")) } catch (e) { request = null }
    if (request && typeof request === "object" && !Array.isArray(request)) view.focusOn(request)
    Qt.callLater(function() { keyCatcher.forceActiveFocus() })
  }

  function close() {
    root.opened = false
  }

  function dismiss() {
    root.opened = false
    if (root.shell && typeof root.shell.hide === "function")
      root.shell.hide((root.manifest && root.manifest.id) || "snax2.ssguard-pro")
  }

  function toggle() {
    if (root.opened) root.dismiss()
    else root.open("{}")
  }

  OverlayWindow {
    id: panel
    shown: root.opened
    WlrLayershell.namespace: "snax2-ssguard-pro"

    Rectangle {
      anchors.fill: parent
      color: Commons.Color.menu.scrim
    }

    MouseArea {
      anchors.fill: parent
      onClicked: root.dismiss()
    }

    Rectangle {
      id: card
      anchors.fill: parent
      anchors.margins: Style.space(36)
      radius: Style.cornerRadius
      color: Commons.Color.popups.background
      border.width: Math.max(1, Style.space(2))
      border.color: view.tone

      // swallow clicks so only the scrim dismisses
      MouseArea { anchors.fill: parent; onClicked: {} }

      Item {
        id: keyCatcher
        anchors.fill: parent
        focus: true
        Keys.priority: Keys.BeforeItem
        Keys.onPressed: function(event) {
          if (view.handleKey(event)) event.accepted = true
        }
      }

      ConsoleView {
        id: view
        anchors.fill: parent
        anchors.margins: Style.space(28)
        onDismissRequested: root.dismiss()
      }
    }
  }
}

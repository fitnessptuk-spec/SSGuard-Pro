import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// SSGuard Pro bar widget: a shield that reflects the network threat status, and a
// HUD card with stats, a threat meter, the riskiest sockets and recent events.
// Data comes from the SSGuard Pro daemon's state.json; every string in it may come
// from an intruder (process names, reasons), so all text here is PlainText.
BarWidget {
  id: root
  moduleName: "snax2.ssguard-pro"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // ───────────────────────── data ─────────────────────────
  GuardState { id: source }
  // previews: --set fixture=/path/to/state.json
  property alias fixture: source.fixture

  readonly property var guard: source.guard
  readonly property real nowSec: source.nowSec
  // Alerts from before the shell started count as seen.
  property real seenUntil: Date.now() / 1000
  property bool popupOpen: false

  readonly property string status: Model.status(guard, nowSec, seenUntil)
  readonly property bool offline: status === "offline"
  readonly property int unseenCount: Model.unseenAlerts(guard, seenUntil).length
  readonly property var threatRows: Model.threats(guard, 3)
  readonly property var eventRows: Model.recentEvents(guard, 5)

  function close() { popupOpen = false }
  function acknowledge() { seenUntil = Math.max(seenUntil, Model.latestEventTs(guard)) }
  // Closing the card marks everything in it as seen.
  onPopupOpenChanged: if (!popupOpen) acknowledge()

  readonly property var history: source.history

  // ───────────────────────── firewall prompts ─────────────────────────
  // The daemon holds a connection until it is answered here (enforce + ask).
  FirewallLink {
    id: fwlink
    wanted: Model.firewallAsks(root.guard)
    onPromptArrived: root.openPrompt()
  }
  // previews: --set promptFixture=/path/to/prompt.json
  property alias promptFixture: fwlink.fixture
  property bool promptOpen: false
  readonly property int promptCount: fwlink.prompts.length
  onPromptCountChanged: if (promptCount === 0) promptOpen = false

  function openPrompt() {
    popupOpen = false
    promptOpen = true
  }
  function closePrompt() { promptOpen = false }
  QtObject {
    id: promptOwner
    function close() { root.promptOpen = false }
  }

  // The full-screen console (an overlay of this same plugin, SUPER + CTRL + G).
  // `request` may name an event ({ ts, kind }) or a socket ({ key }) to open on.
  // Only numbers and the row key (already validated text) go into the payload,
  // and it is handed over as one argument – never through a shell.
  function openConsole(request) {
    popupOpen = false
    let payload = JSON.stringify(request && typeof request === "object" ? request : {})
    let api = root.bar ? root.bar.shell : null
    if (api && typeof api.summon === "function" && api.summon("snax2.ssguard-pro", payload)) return
    Util.execArgv(["omarchy-shell", "shell", "summon", "snax2.ssguard-pro", payload])
  }

  // ───────────────────────── look ─────────────────────────
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.12)
  readonly property string family: root.bar ? root.bar.fontFamily : Style.font.family

  function levelColor(level) {
    if (level === "CRITICAL") return Commons.Color.urgent
    if (level === "WARN") return Commons.Color.warning
    return Commons.Color.accent
  }

  function statusColor(name) {
    if (name === "critical" || name === "error") return Commons.Color.urgent
    if (name === "warning") return Commons.Color.warning
    if (name === "offline") return root.dim
    return Commons.Color.accent
  }

  readonly property color tone: statusColor(status)

  readonly property var glyphs: ({
    secure: "\u{F0565}",     // md-shield_check
    learning: "\u{F11A2}",   // md-shield_sync
    warning: "\u{F0ECC}",    // md-shield_alert
    critical: "\u{F0ECC}",   // md-shield_alert
    error: "\u{F0ADC}",      // md-shield_remove
    offline: "\u{F099C}"     // md-shield_off_outline
  })
  readonly property var dirGlyphs: ({
    in: "\u{F072E}",         // md-arrow_down_bold
    out: "\u{F0737}",        // md-arrow_up_bold
    listen: "\u{F07C5}"      // md-ear_hearing
  })

  // ───────────────────────── bar ─────────────────────────
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    // A horizontal bar has room for the count beside the shield; a vertical
    // bar is only barSize wide, so there the count goes under the shield.
    text: (root.promptCount > 0 ? "\u{F088F}" : root.glyphs[root.status])    // md-shield_account: a question waits
          + (root.promptCount > 0
             ? (root.vertical ? "\n" : " ") + Commons.I18n.formatNumber(root.promptCount)
             : root.unseenCount > 0
             ? (root.vertical ? "\n" : " ") + (root.vertical && root.unseenCount > 99 ? "99+" : Commons.I18n.formatNumber(root.unseenCount))
             : "")
    active: root.status === "critical" || root.status === "error"
    foreground: root.promptCount > 0 || root.status === "warning" ? Commons.Color.warning
              : (root.bar ? root.bar.barForeground : Commons.Color.foreground)
    dimmed: root.offline
    tooltipText: root.promptCount > 0 ? strings.tn("tooltip.prompts", root.promptCount).arg(Commons.I18n.formatNumber(root.promptCount))
               : root.offline ? strings.t("tooltip.offline")
               : root.unseenCount > 0 ? strings.tn("tooltip.unseen", root.unseenCount).arg(Commons.I18n.formatNumber(root.unseenCount))
               : strings.t("tooltip.summary")
                   .arg(strings.t("status." + root.status))
                   .arg(Commons.I18n.formatNumber(root.guard.stats.conns))
                   .arg(Commons.I18n.formatNumber(root.guard.stats.listeners))
    // left: the waiting question, else the HUD · right: mark alerts as seen
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) root.acknowledge()
      else if (root.promptCount > 0) root.promptOpen = !root.promptOpen
      else root.popupOpen = !root.popupOpen
    }
  }

  // ───────────────────────── HUD ─────────────────────────
  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    borderColor: root.tone
    contentWidth: popup.fittedContentWidth(Style.space(430))
    contentHeight: popup.fittedContentHeight(hud.implicitHeight)

    Hud {
      id: hud
      host: root
      width: parent.width
    }
  }

  // ───────────────────────── firewall question ─────────────────────────
  PopupCard {
    id: promptPopup
    anchorItem: root
    bar: root.bar
    owner: promptOwner
    open: root.promptOpen && root.promptCount > 0
    borderColor: Commons.Color.warning
    contentWidth: promptPopup.fittedContentWidth(Style.space(460))
    contentHeight: promptPopup.fittedContentHeight(promptCard.implicitHeight)

    PromptCard {
      id: promptCard
      host: root
      link: fwlink
      width: parent.width
    }
  }
}

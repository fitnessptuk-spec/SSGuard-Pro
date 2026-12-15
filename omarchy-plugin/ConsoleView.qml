pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// The full-screen console's content: a threat gauge, live activity and the
// event timeline on the left; every socket in a filterable table on the
// right, with an inspector for the selected socket or event below it.
//
// Console.qml puts this in an overlay window and forwards keys to handleKey().
// Every string from the daemon is untrusted, so all text goes through Label
// (PlainText).
Item {
  id: cv

  signal dismissRequested()

  // ───────────────────────── state ─────────────────────────
  GuardState { id: source }
  property alias fixture: source.fixture

  readonly property var guard: source.guard
  readonly property real nowSec: source.nowSec
  readonly property bool offline: source.offline
  // The console shows the live table; unseen-alert tracking belongs to the bar.
  readonly property string status: Model.status(guard, nowSec, Number.MAX_VALUE)

  property string view: "all"
  property string query: ""
  property string selectedKey: ""
  // An event picked in the timeline (or sent by the bar): shown in the
  // inspector until a row is picked again.
  property var pinnedEvent: null

  // what the table shows for direction and scope codes, so the filter finds them in this language too
  readonly property var shownLabels: ({
    dir: { out: strings.t("dir.out"), in: strings.t("dir.in"), listen: strings.t("dir.listen") },
    scope: { internet: strings.t("scope.internet"), lan: strings.t("scope.lan"), loopback: strings.t("scope.loopback"),
             "link-local": strings.t("scope.link-local"), multicast: strings.t("scope.multicast"),
             any: strings.t("scope.any"), other: strings.t("scope.other") }
  })
  readonly property var rows: Model.viewRows(guard, view, query, shownLabels)
  readonly property var counts: Model.viewCounts(guard)
  readonly property int selectedIndex: {
    let i = Model.indexOfKey(rows, selectedKey)
    return i >= 0 ? i : 0
  }
  readonly property var selected: rows.length > 0 ? rows[selectedIndex] : null
  // the alert list (view "alerts"): newest first, filtered like the table
  readonly property var alerts: view === "alerts" ? Model.viewAlerts(guard, query, shownLabels) : []
  readonly property int alertCount: guard && guard.alerts ? guard.alerts.length : 0
  property int alertIndex: 0
  readonly property var selectedAlert: alerts.length > 0 ? alerts[Model.clampIndex(alertIndex, alerts.length)] : null
  // the firewall's rules (view "rules")
  readonly property var shownRules: view === "rules" ? Model.viewRules(fwlink.rules, query) : []
  property int ruleIndex: 0
  property string confirmDelete: ""          // id of the rule whose Delete was pressed once
  readonly property var events: Model.recentEvents(guard, 20)
  readonly property var inspected: pinnedEvent !== null ? pinnedEvent : view === "alerts" ? selectedAlert : selected

  // ───────────────────────── firewall (allow / block from the inspector) ─────────────────────────
  // previews and tests reach the link through this
  readonly property alias firewallLink: fwlink
  FirewallLink {
    id: fwlink
    wanted: cv.firewallOn
    rulesWanted: cv.view === "rules"
    onRuleSet: function(result) {
      cv.ruleFeedbackBad = false
      cv.ruleFeedback = "\u{F012C}  " + strings.t(result.action === "deny" ? "fw.savedBlock" : "fw.savedAllow")
                        .arg(result.describe)                     // md-check
      feedbackTimer.restart()
    }
    onFailed: function(error) {
      cv.ruleFeedbackBad = true
      // a daemon older than the plugin does not know the newer messages
      cv.ruleFeedback = error.indexOf("unknown message type") >= 0 ? strings.t("fw.oldDaemon") : error
      feedbackTimer.restart()
    }
    onRulesReset: function(count) {
      cv.confirmReset = false
      cv.undoOpen = true
      undoTimer.restart()
      cv.ruleFeedbackBad = false
      cv.ruleFeedback = strings.tn("rules.resetDone", count).arg(Commons.I18n.formatNumber(count))
      feedbackTimer.restart()
    }
    onRulesRestored: function(count) {
      cv.undoOpen = false
      cv.ruleFeedbackBad = false
      cv.ruleFeedback = strings.tn("rules.restored", count).arg(Commons.I18n.formatNumber(count))
      feedbackTimer.restart()
    }
  }
  readonly property bool firewallOn: !!(guard && guard.firewall && guard.firewall.active)
  property string ruleFeedback: ""
  property bool ruleFeedbackBad: false
  Timer { id: feedbackTimer; interval: 8000; onTriggered: cv.ruleFeedback = "" }

  // "Delete my rules": asks twice; Undo stays a minute (then `ssguard-pro rules restore`)
  property bool confirmReset: false
  property bool undoOpen: false
  readonly property int ownRuleCount: Model.ownRules(fwlink.rules)
  Timer { id: undoTimer; interval: 60000; onTriggered: cv.undoOpen = false }
  function resetRules() {
    confirmDelete = ""
    if (!confirmReset) {
      confirmReset = true
      return
    }
    confirmReset = false
    if (!fwlink.send(Model.resetRulesLine())) showRuleError(strings.t("fw.notConnected"))
  }
  function restoreRules() {
    if (!fwlink.send(Model.restoreRulesLine())) showRuleError(strings.t("fw.notConnected"))
  }

  function requestRule(action, target) {
    let line = Model.setRuleLine(cv.inspected, action, target)
    if (line === null) return
    if (!fwlink.send(line)) {
      cv.ruleFeedbackBad = true
      cv.ruleFeedback = strings.t("fw.notConnected")
      feedbackTimer.restart()
    }
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function reset() {
    query = ""
    selectedKey = ""
    pinnedEvent = null
    table.positionViewAtBeginning()
  }

  function setView(name) {
    view = name
    alertIndex = 0
    ruleIndex = 0
    confirmDelete = ""
    confirmReset = false
    selectedKey = ""
    pinnedEvent = null
    table.positionViewAtBeginning()
  }

  function select(index) {
    pinnedEvent = null
    if (view === "rules") {
      ruleIndex = Model.clampIndex(index, shownRules.length)
      confirmDelete = ""
      confirmReset = false
      rulesList.positionViewAtIndex(ruleIndex, ListView.Contain)
      return
    }
    if (view === "alerts") {
      alertIndex = Model.clampIndex(index, alerts.length)
      alertList.positionViewAtIndex(alertIndex, ListView.Contain)
      return
    }
    if (rows.length === 0) return
    let i = Model.clampIndex(index, rows.length)
    selectedKey = Model.rowKey(rows[i])
    table.positionViewAtIndex(i, ListView.Contain)
  }

  // The filter line owns the keyboard: typing (input methods included) goes
  // into it, and it hands every key to handleKey() first.
  function focusFilter() {
    filterInput.forceActiveFocus()
  }
  onQueryChanged: if (filterInput.text !== query) filterInput.text = query

  function setQuery(text) {
    query = text
    selectedKey = ""
    pinnedEvent = null
    table.positionViewAtBeginning()
  }

  function pinEvent(ev) {
    pinnedEvent = ev
    let r = Model.rowForEvent(guard, ev)
    if (r) {
      view = "all"
      query = ""
      selectedKey = Model.rowKey(r)
      Qt.callLater(function() { table.positionViewAtIndex(cv.selectedIndex, ListView.Contain) })
    }
  }

  // Open on a given event (the bar's HUD sends its timestamp and kind).
  function focusOn(request) {
    if (!request || typeof request !== "object" || !guard) return
    if (request.view === "alerts") {
      setView("alerts")
      return
    }
    if (typeof request.key === "string" && request.key !== "") {
      let all = Model.viewRows(guard, "all", "")
      if (Model.indexOfKey(all, request.key) >= 0) {
        view = "all"
        selectedKey = request.key
        Qt.callLater(function() { table.positionViewAtIndex(cv.selectedIndex, ListView.Contain) })
      }
      return
    }
    let ts = Number(request.ts)
    if (!isFinite(ts)) return
    for (let i = guard.recent.length - 1; i >= 0; i--) {
      let e = guard.recent[i]
      if (Math.abs(e.ts - ts) < 0.001 && (!request.kind || e.kind === request.kind)) {
        pinEvent(e)
        return
      }
    }
  }

  function currentIndex() {
    if (view === "rules") return Model.clampIndex(ruleIndex, shownRules.length)
    return view === "alerts" ? Model.clampIndex(alertIndex, alerts.length) : selectedIndex
  }

  // Delete twice (key or button) removes a rule; anything else in between cancels.
  function deleteRule(rule) {
    if (!rule || !rule.editable) return
    if (confirmDelete !== rule.id) {
      confirmDelete = rule.id
      return
    }
    confirmDelete = ""
    if (!fwlink.send(Model.deleteRuleLine(rule.id))) showRuleError(strings.t("fw.notConnected"))
  }
  function flipRule(rule) {
    if (!rule || !rule.editable) return
    confirmDelete = ""
    if (!fwlink.send(Model.flipRuleLine(rule))) showRuleError(strings.t("fw.notConnected"))
  }
  function showRuleError(text) {
    cv.ruleFeedbackBad = true
    cv.ruleFeedback = text
    feedbackTimer.restart()
  }

  // Returns true when the key was used.
  function handleKey(event) {
    let page = Math.max(1, Math.floor(table.height / cv.rowHeight) - 1)
    if (event.key === Qt.Key_Escape) {
      if (pinnedEvent !== null) pinnedEvent = null
      else if (query !== "") setQuery("")
      else dismissRequested()
    } else if (event.key === Qt.Key_Backtab || (event.key === Qt.Key_Tab && (event.modifiers & Qt.ShiftModifier))) {
      setView(Model.nextView(view, -1, tabViews))
    } else if (event.key === Qt.Key_Tab) {
      setView(Model.nextView(view, 1, tabViews))
    } else if (Util.editsFilter(event, query)) {
      setQuery(Util.editedFilter(event, query))
    } else if (event.key === Qt.Key_Up) {
      select(currentIndex() - 1)
    } else if (event.key === Qt.Key_Down) {
      select(currentIndex() + 1)
    } else if (event.key === Qt.Key_PageUp) {
      select(currentIndex() - page)
    } else if (event.key === Qt.Key_PageDown) {
      select(currentIndex() + page)
    } else if (event.key === Qt.Key_Home && query === "") {
      select(0)
    } else if (event.key === Qt.Key_End && query === "") {
      select((view === "rules" ? shownRules.length : view === "alerts" ? alerts.length : rows.length) - 1)
    } else if (event.key === Qt.Key_Delete && view === "rules") {
      deleteRule(shownRules[currentIndex()])
    } else if (!filterInput.activeFocus && event.text && event.text.length === 1 && event.text.charCodeAt(0) >= 32
               && event.text.charCodeAt(0) !== 127
               && !(event.modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier))) {
      // the filter line lost the keyboard (a click elsewhere): take it back with this key
      setQuery(query + event.text)
      focusFilter()
    } else {
      return false
    }
    return true
  }

  // ───────────────────────── look ─────────────────────────
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.1)
  readonly property color tone: statusColor(status)
  readonly property int gap: Style.space(16)
  readonly property int rowHeight: Style.space(30)
  readonly property int sidebarWidth: Style.space(340)

  function levelColor(level, score) {
    if (score !== undefined && score < 3) return Commons.Color.accent
    if (level === "CRITICAL") return Commons.Color.urgent
    if (level === "WARN") return Commons.Color.warning
    return Commons.Color.accent
  }

  function statusColor(name) {
    if (name === "critical" || name === "error") return Commons.Color.urgent
    if (name === "warning") return Commons.Color.warning
    if (name === "offline") return cv.dim
    return Commons.Color.accent
  }

  readonly property var dirGlyphs: ({
    in: "\u{F072E}",         // md-arrow_down_bold
    out: "\u{F0737}",        // md-arrow_up_bold
    listen: "\u{F07C5}"      // md-ear_hearing
  })
  readonly property var viewGlyphs: ({
    all: "\u{F0279}",        // md-format_list_bulleted
    threats: "\u{F0026}",    // md-alert
    in: "\u{F072E}",
    listen: "\u{F07C5}",
    out: "\u{F0737}",
    alerts: "\u{F009E}",     // md-bell_ring
    rules: "\u{F0565}"       // md-shield_check
  })
  // the table's views, the alert list, and (with the firewall on) its rules
  readonly property var tabViews: Model.VIEWS.concat(firewallOn ? ["alerts", "rules"] : ["alerts"])

  // table columns (the reasons column takes what is left)
  readonly property var columns: [
    { key: "score", width: Style.space(62) },
    { key: "proto", width: Style.space(50) },
    { key: "local", width: Style.space(190) },
    { key: "remote", width: Style.space(236) },
    { key: "where", width: Style.space(220) },
    { key: "dir", width: Style.space(108) },
    { key: "process", width: Style.space(170) },
    { key: "reasons", width: -1 }
  ]
  function columnX(i) {
    let x = Style.space(14)
    for (let k = 0; k < i; k++) x += columns[k].width
    return x
  }

  // ───────────────────────── header ─────────────────────────
  Item {
    id: header
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.top: parent.top
    height: Math.max(brand.implicitHeight, meta.implicitHeight)

    Row {
      id: brand
      spacing: Style.space(12)
      anchors.verticalCenter: parent.verticalCenter
      Label {
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0437}"     // md-radar
        color: cv.tone
        font.pixelSize: Style.font.displayLarge
        elide: Text.ElideNone
      }
      Column {
        anchors.verticalCenter: parent.verticalCenter
        Row {
          spacing: Style.space(10)
          Label {
            text: "SSGUARD PRO"
            font.pixelSize: Style.font.display
            font.bold: true
            font.letterSpacing: 5
            elide: Text.ElideNone
          }
          Label {
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("console.title").toUpperCase()
            color: cv.dim
            font.pixelSize: Style.font.title
            font.letterSpacing: 3
            elide: Text.ElideNone
          }
        }
        Label {
          visible: !cv.offline
          text: cv.offline ? "" : ("v" + cv.guard.version + " · "
                + strings.t(cv.guard.isRoot ? "hud.mode.root" : "hud.mode.user")
                + (cv.guard.learning ? " · " + strings.t("hud.learning") : "")
                + (cv.guard.baselineSize > 0
                   ? " · " + strings.tn("footer.baseline", cv.guard.baselineSize).arg(Commons.I18n.formatNumber(cv.guard.baselineSize))
                   : ""))
          color: cv.dim
          font.pixelSize: Style.font.bodySmall
          elide: Text.ElideNone
        }
      }
    }

    Row {
      id: meta
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(14)
      Label {
        anchors.verticalCenter: parent.verticalCenter
        visible: !cv.offline
        readonly property int ago: cv.offline ? 0 : Model.secondsAgo(cv.nowSec, cv.guard.ts)
        text: strings.tn("footer.updated", ago).arg(Commons.I18n.formatNumber(ago))
        color: cv.dim
        font.pixelSize: Style.font.bodySmall
        elide: Text.ElideNone
      }
      Rectangle {
        anchors.verticalCenter: parent.verticalCenter
        width: chipText.implicitWidth + Style.space(22)
        height: chipText.implicitHeight + Style.space(10)
        radius: height / 2
        color: Util.alpha(cv.tone, 0.14)
        border.width: 1
        border.color: Util.alpha(cv.tone, 0.7)
        Label {
          id: chipText
          anchors.centerIn: parent
          text: "● " + strings.t("status." + cv.status).toUpperCase()
          color: cv.tone
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          font.letterSpacing: 1.6
          elide: Text.ElideNone
        }
      }
      ActionChip {
        anchors.verticalCenter: parent.verticalCenter
        text: "ESC"
        tint: cv.dim
        onActivated: cv.dismissRequested()
      }
    }
  }

  Rectangle {
    id: headerRule
    anchors.top: header.bottom
    anchors.topMargin: cv.gap
    anchors.left: parent.left
    anchors.right: parent.right
    height: 1
    color: cv.faint
  }

  // ───────────────────────── sidebar ─────────────────────────
  Column {
    id: sidebar
    anchors.top: headerRule.bottom
    anchors.topMargin: cv.gap
    anchors.left: parent.left
    anchors.bottom: hints.top
    anchors.bottomMargin: cv.gap
    width: cv.sidebarWidth
    spacing: Style.space(10)

    // threat gauge + stats
    Card {
      id: threatCard
      width: parent.width
      title: strings.t("hud.threatLevel")
      icon: "\u{F0565}"        // md-shield_check
      trailing: cv.offline ? "" : Model.meterFill(cv.guard.worstScore) + "/10"
      trailingColor: cv.offline ? cv.dim : cv.levelColor(cv.guard.worstLevel, cv.guard.worstScore)
      highlighted: !cv.offline && cv.guard.worstScore >= 3
      highlight: cv.tone

      Row {
        width: threatCard.bodyWidth
        spacing: Style.space(14)
        RingGauge {
          id: gauge
          width: Style.space(108)
          height: width
          value: cv.offline ? 0 : cv.guard.worstScore
          color: cv.offline ? cv.dim : cv.levelColor(cv.guard.worstLevel, cv.guard.worstScore)
          centerText: cv.offline ? "–" : String(cv.guard.worstScore)
          caption: strings.t("status." + cv.status).toUpperCase()
        }
        Grid {
          anchors.verticalCenter: gauge.verticalCenter
          columns: 2
          rowSpacing: Style.space(10)
          columnSpacing: Style.space(16)
          Repeater {
            model: [
              { key: "sockets", value: cv.offline ? 0 : cv.guard.stats.conns, alert: false },
              { key: "listeners", value: cv.offline ? 0 : cv.guard.stats.listeners, alert: false },
              { key: "inbound", value: cv.offline ? 0 : cv.guard.stats.inbound, alert: false },
              { key: "alerts", value: cv.offline ? 0 : cv.guard.stats.alerts, alert: true }
            ]
            Column {
              id: stat
              required property var modelData
              Label {
                text: Commons.I18n.formatNumber(stat.modelData.value)
                color: stat.modelData.alert && stat.modelData.value > 0 ? Commons.Color.urgent : cv.fg
                font.pixelSize: Style.font.heading
                font.bold: true
                elide: Text.ElideNone
                // the alert count opens the alert list
                MouseArea {
                  anchors.fill: parent
                  anchors.margins: -Style.space(4)
                  enabled: stat.modelData.key === "alerts" && !cv.offline
                  hoverEnabled: enabled
                  cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                  onClicked: cv.setView("alerts")
                }
              }
              Label {
                text: strings.t("stat." + stat.modelData.key).toUpperCase()
                color: cv.dim
                font.pixelSize: Style.font.caption
                font.letterSpacing: 1.1
                elide: Text.ElideNone
              }
            }
          }
        }
      }
    }

    // activity sparkline
    Card {
      id: activityCard
      width: parent.width
      title: strings.t("hud.activity")
      icon: "\u{F0127}"        // md-chart_areaspline
      readonly property int minutes: source.history.length > 1
        ? Math.max(1, Math.round((source.history[source.history.length - 1].ts - source.history[0].ts) / 60)) : 0
      trailing: minutes > 0 ? strings.t("hud.activityRange").arg(Commons.I18n.formatNumber(minutes)) : ""

      Sparkline {
        width: activityCard.bodyWidth
        height: Style.space(70)
        series: [
          { values: Model.series(source.history, "conns"), color: Commons.Color.accent, fill: true },
          { values: Model.series(source.history, "threats"), color: Commons.Color.urgent, fill: false }
        ]
      }
      Row {
        spacing: Style.space(14)
        Repeater {
          model: [
            { key: "sockets", color: Commons.Color.accent },
            { key: "threats", color: Commons.Color.urgent }
          ]
          Row {
            id: legend
            required property var modelData
            spacing: Style.space(5)
            Rectangle { anchors.verticalCenter: parent.verticalCenter; width: Style.space(12); height: 2; color: legend.modelData.color }
            Label { text: strings.t("legend." + legend.modelData.key); color: cv.dim; font.pixelSize: Style.font.caption; elide: Text.ElideNone }
          }
        }
      }
    }

    // event timeline
    Card {
      id: eventsCard
      width: parent.width
      height: sidebar.height - y - (credit.visible ? credit.height + sidebar.spacing : 0)
      title: strings.t("console.events")
      icon: "\u{F11FC}"        // md-timeline_clock_outline
      trailing: cv.events.length > 0 ? Commons.I18n.formatNumber(cv.events.length) : ""

      ListView {
        id: eventList
        width: eventsCard.bodyWidth
        height: eventsCard.height - eventsCard.padding * 2 - Style.space(26)
        clip: true
        spacing: Style.space(4)
        boundsBehavior: Flickable.StopAtBounds
        model: cv.events

        Label {
          visible: eventList.count === 0
          text: cv.offline ? "" : strings.t("hud.noEvents")
          color: cv.dim
        }

        delegate: Rectangle {
          id: ev
          required property var modelData
          readonly property bool isPinned: cv.pinnedEvent !== null && cv.pinnedEvent.ts === modelData.ts
                                           && cv.pinnedEvent.kind === modelData.kind
          readonly property color kindTone: modelData.kind === "ALERT" ? cv.levelColor(modelData.level) : cv.dim
          width: eventList.width
          height: evText.implicitHeight + Style.space(10)
          radius: Style.space(4)
          color: isPinned ? Util.alpha(kindTone, 0.14) : evMouse.containsMouse ? Util.alpha(cv.fg, 0.05) : "transparent"
          border.width: isPinned ? 1 : 0
          border.color: Util.alpha(kindTone, 0.6)

          Rectangle {
            x: Style.space(4)
            width: 2
            height: parent.height - Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            color: ev.modelData.kind === "ALERT" ? ev.kindTone : cv.faint
          }
          Column {
            id: evText
            x: Style.space(14)
            anchors.verticalCenter: parent.verticalCenter
            width: parent.width - x - Style.space(6)
            Row {
              spacing: Style.space(8)
              Label {
                text: new Date(ev.modelData.ts * 1000).toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), "HH:mm:ss")
                color: cv.dim
                font.pixelSize: Style.font.caption
                elide: Text.ElideNone
              }
              Label {
                text: strings.t("kind." + ev.modelData.kind).toUpperCase()
                color: ev.kindTone
                font.pixelSize: Style.font.caption
                font.bold: ev.modelData.kind === "ALERT"
                font.letterSpacing: 0.8
                elide: Text.ElideNone
              }
              Chip { anchors.verticalCenter: parent.verticalCenter; text: ev.modelData.peerInfo.cc; fontSize: Style.font.caption * 0.85 }
            }
            Label {
              width: parent.width
              text: ev.modelData.process + "  " + cv.dirGlyphs[ev.modelData.direction] + " " + Model.peer(ev.modelData)
            }
            Label {
              width: parent.width
              readonly property string where: Model.network(ev.modelData.peerInfo) || Model.place(ev.modelData.peerInfo)
              visible: text !== ""
              text: ev.modelData.kind === "ALERT" ? Model.topReason(ev.modelData) : where
              color: cv.dim
              font.pixelSize: Style.font.caption
            }
          }
          MouseArea {
            id: evMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: cv.pinEvent(ev.modelData)
          }
        }
      }
    }

    Label {
      id: credit
      width: parent.width
      visible: !cv.offline && cv.guard.geo !== null
      text: cv.offline || cv.guard.geo === null ? ""
            : (cv.guard.geo.city || cv.guard.geo.asn ? strings.t("geo.credit") : strings.t("geo.missing"))
      color: Util.alpha(cv.fg, 0.38)
      font.pixelSize: Style.font.caption
      horizontalAlignment: Text.AlignHCenter
    }
  }

  // ───────────────────────── main ─────────────────────────
  Item {
    id: main
    anchors.top: headerRule.bottom
    anchors.topMargin: cv.gap
    anchors.left: sidebar.right
    anchors.leftMargin: cv.gap
    anchors.right: parent.right
    anchors.bottom: hints.top
    anchors.bottomMargin: cv.gap

    // views: a segmented control with icons and counts
    Rectangle {
      id: tabs
      width: tabRow.implicitWidth + Style.space(8)
      height: tabRow.implicitHeight + Style.space(8)
      radius: Style.space(6)
      color: Util.alpha(cv.fg, 0.035)
      border.width: 1
      border.color: cv.faint
      Row {
        id: tabRow
        anchors.centerIn: parent
        spacing: Style.space(2)
        Repeater {
          model: cv.tabViews
          Rectangle {
            id: tab
            required property string modelData
            readonly property bool current: cv.view === modelData
            readonly property bool hot: (modelData === "threats" && cv.counts.threats > 0)
                                        || (modelData === "alerts" && cv.alertCount > 0)
            readonly property color tabTone: !hot ? cv.tone
                                             : modelData === "alerts" ? Commons.Color.urgent : cv.levelColor(cv.guard.worstLevel)
            width: tabContent.implicitWidth + Style.space(20)
            height: tabContent.implicitHeight + Style.space(10)
            radius: Style.space(4)
            color: current ? Util.alpha(tabTone, 0.18) : tabMouse.containsMouse ? Util.alpha(cv.fg, 0.05) : "transparent"
            border.width: current ? 1 : 0
            border.color: Util.alpha(tabTone, 0.8)
            Row {
              id: tabContent
              anchors.centerIn: parent
              spacing: Style.space(6)
              Label {
                text: cv.viewGlyphs[tab.modelData]
                color: tab.current ? tab.tabTone : cv.dim
                font.pixelSize: Style.font.caption
                elide: Text.ElideNone
              }
              Label {
                text: strings.t("view." + tab.modelData).toUpperCase()
                color: tab.current ? tab.tabTone : cv.dim
                font.pixelSize: Style.font.caption
                font.bold: tab.current
                font.letterSpacing: 1.2
                elide: Text.ElideNone
              }
              Label {
                text: Commons.I18n.formatNumber(tab.modelData === "alerts" ? cv.alertCount
                                              : tab.modelData === "rules" ? fwlink.rulesTotal : cv.counts[tab.modelData])
                color: tab.hot ? tab.tabTone : (tab.current ? cv.fg : cv.dim)
                font.pixelSize: Style.font.caption
                font.bold: true
                elide: Text.ElideNone
              }
            }
            MouseArea { id: tabMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: cv.setView(tab.modelData) }
          }
        }
      }
    }

    // filter
    Rectangle {
      id: filterBox
      anchors.right: parent.right
      anchors.verticalCenter: tabs.verticalCenter
      width: Math.min(Style.space(340), parent.width - tabs.width - Style.space(16))
      height: tabs.height
      radius: Style.space(6)
      color: Util.alpha(cv.fg, 0.035)
      border.width: 1
      border.color: cv.query !== "" ? Util.alpha(cv.tone, 0.8) : cv.faint
      Label {
        id: magnifier
        anchors.left: parent.left
        anchors.leftMargin: Style.space(12)
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0349}"      // md-magnify
        color: cv.query !== "" ? cv.tone : cv.dim
        font.pixelSize: Style.font.body
        elide: Text.ElideNone
      }
      FilterInput {
        id: filterInput
        anchors.left: magnifier.right
        anchors.leftMargin: Style.space(8)
        anchors.right: clearMark.visible ? clearMark.left : parent.right
        anchors.rightMargin: clearMark.visible ? Style.space(6) : Style.space(12)
        anchors.verticalCenter: parent.verticalCenter
        keyHandler: keyProxy
        color: cv.fg
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        maximumLength: 120
        onTextChanged: if (text !== cv.query) cv.setQuery(text)
      }
      Label {
        anchors.fill: filterInput
        verticalAlignment: Text.AlignVCenter
        visible: cv.query === "" && filterInput.preeditText === ""
        text: strings.t("console.filter")
        color: cv.dim
        font.pixelSize: Style.font.body
      }
      Label {
        id: clearMark
        anchors.right: parent.right
        anchors.rightMargin: Style.space(10)
        anchors.verticalCenter: parent.verticalCenter
        visible: cv.query !== ""
        text: "\u{F0156}"      // md-close
        color: clearMouse.containsMouse ? cv.fg : cv.dim
        font.pixelSize: Style.font.body
        elide: Text.ElideNone
        MouseArea {
          id: clearMouse
          anchors.fill: parent
          anchors.margins: -Style.space(4)
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: { cv.setQuery(""); cv.focusFilter() }
        }
      }
      // a click anywhere in the box gives it the keyboard
      MouseArea {
        anchors.fill: parent
        z: -1
        cursorShape: Qt.IBeamCursor
        onClicked: cv.focusFilter()
      }
    }

    // FilterInput hands every key here first; what is not used is typed.
    Item {
      id: keyProxy
      Keys.onPressed: function(event) {
        if (cv.handleKey(event)) event.accepted = true
      }
    }

    // table card
    Rectangle {
      id: tableCard
      anchors.top: tabs.bottom
      anchors.topMargin: Style.space(12)
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.bottom: cv.view === "rules" ? parent.bottom : inspectorCard.top
      anchors.bottomMargin: Style.space(12)
      radius: Style.space(6)
      color: Util.alpha(cv.fg, 0.02)
      border.width: 1
      border.color: cv.faint

      // column headings
      Item {
        id: headings
        visible: cv.view !== "alerts" && cv.view !== "rules"
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        height: Style.space(32)
        Repeater {
          model: cv.columns.length
          Label {
            required property int index
            x: cv.columnX(index)
            width: cv.columns[index].width > 0 ? cv.columns[index].width - Style.space(8) : headings.width - x
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("col." + cv.columns[index].key).toUpperCase()
            color: cv.dim
            font.pixelSize: Style.font.caption
            font.bold: true
            font.letterSpacing: 1.4
          }
        }
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: cv.faint }
      }

      // the firewall's rules: yours (50-local.json, "until restart") can be flipped or deleted
      Item {
        id: rulesPane
        visible: cv.view === "rules"
        anchors.fill: parent
        anchors.margins: Style.space(4)

        Item {
          id: rulesHead
          width: parent.width
          height: Math.max(rulesHeadText.implicitHeight, rulesHeadButtons.height + Style.space(8))

        Label {
          id: rulesHeadText
          width: rulesHeadButtons.x - Style.space(12)
          anchors.verticalCenter: parent.verticalCenter
          leftPadding: Style.space(12)
          topPadding: Style.space(6)
          bottomPadding: Style.space(6)
          text: cv.ruleFeedback !== "" ? cv.ruleFeedback
                : !fwlink.connected ? strings.t("fw.notConnected")
                : fwlink.ruleErrors.length > 0 ? strings.t("rules.errors").arg(fwlink.ruleErrors.join("  ·  "))
                : strings.t("rules.hint")
          color: cv.ruleFeedbackBad || !fwlink.connected || fwlink.ruleErrors.length > 0 ? Commons.Color.urgent
                 : cv.ruleFeedback !== "" ? Commons.Color.accent : cv.dim
          font.pixelSize: Style.font.caption
          wrapMode: Text.Wrap
        }

        Row {
          id: rulesHeadButtons
          anchors.right: parent.right
          anchors.rightMargin: Style.space(10)
          anchors.verticalCenter: parent.verticalCenter
          spacing: Style.space(6)
          ActionChip {
            visible: cv.undoOpen && fwlink.restorable
            icon: "\u{F054C}"                                      // md-undo
            text: strings.t("rules.undo")
            tint: Commons.Color.accent
            onActivated: cv.restoreRules()
          }
          ActionChip {
            visible: cv.ownRuleCount > 0
            icon: "\u{F0A7A}"                                      // md-delete_sweep
            text: cv.confirmReset
                  ? strings.tn("rules.resetSure", cv.ownRuleCount).arg(Commons.I18n.formatNumber(cv.ownRuleCount))
                  : strings.t("rules.reset")
            tint: Commons.Color.urgent
            onActivated: cv.resetRules()
          }
        }
        }

        ListView {
          id: rulesList
          anchors.top: rulesHead.bottom
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.bottom: parent.bottom
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          spacing: Style.space(2)
          model: cv.shownRules

          delegate: Rectangle {
            id: rl
            required property var modelData
            required property int index
            readonly property bool isSelected: index === Model.clampIndex(cv.ruleIndex, cv.shownRules.length)
            readonly property color tint: modelData.action === "deny" ? Commons.Color.urgent : Commons.Color.accent
            width: rulesList.width
            height: Math.max(rlCol.implicitHeight, rlButtons.height) + Style.space(14)
            radius: Style.space(4)
            color: isSelected ? Util.alpha(cv.tone, 0.12) : rlMouse.containsMouse ? Util.alpha(cv.fg, 0.05) : "transparent"
            border.width: isSelected ? 1 : 0
            border.color: Util.alpha(cv.tone, 0.5)
            opacity: modelData.expired ? 0.5 : 1

            MouseArea {
              id: rlMouse
              anchors.fill: parent
              hoverEnabled: true
              onClicked: cv.select(rl.index)
            }
            Chip {
              id: rlChip
              x: Style.space(12)
              y: Style.space(8)
              width: Style.space(70)
              text: strings.t(rl.modelData.action === "deny" ? "fw.block" : "fw.allow").toUpperCase()
              tint: rl.tint
              strong: true
            }
            Chip {
              visible: rl.modelData.broad
              anchors.top: rlChip.bottom
              anchors.topMargin: Style.space(4)
              x: rlChip.x
              width: rlChip.width
              text: strings.t("rules.broad")
              tint: Commons.Color.urgent
            }
            Column {
              id: rlCol
              x: rlChip.x + rlChip.width + Style.space(12)
              y: Style.space(7)
              width: rlButtons.x - x - Style.space(12)
              spacing: Style.space(2)
              Label {
                width: parent.width
                text: rl.modelData.describe
                font.bold: true
                wrapMode: Text.WrapAnywhere
              }
              Label {
                width: parent.width
                visible: rl.modelData.broad
                text: "\u{F0026}  " + strings.t("rules.broadHint")       // md-alert
                color: Commons.Color.urgent
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Label {
                width: parent.width
                visible: rl.modelData.note !== ""
                text: rl.modelData.note
                color: cv.fg
                font.pixelSize: Style.font.caption
                wrapMode: Text.Wrap
              }
              Label {
                width: parent.width
                text: [rl.modelData.id,
                       rl.modelData.source === "session" ? strings.t("rules.session") : rl.modelData.source,
                       rl.modelData.created, rl.modelData.by,
                       rl.modelData.until > 0 ? strings.t(rl.modelData.expired ? "rules.expired" : "rules.until")
                         .arg(new Date(rl.modelData.until * 1000).toLocaleString(Qt.locale(Commons.I18n.formatLocale), "dd.MM.yyyy HH:mm")) : ""]
                      .filter(function(x) { return x !== "" }).join("  ·  ")
                color: cv.dim
                font.pixelSize: Style.font.caption
                wrapMode: Text.WrapAnywhere
              }
            }
            Row {
              id: rlButtons
              anchors.right: parent.right
              anchors.rightMargin: Style.space(10)
              y: Style.space(7)
              spacing: Style.space(6)
              Label {
                visible: !rl.modelData.editable
                anchors.verticalCenter: parent.verticalCenter
                text: "\u{F033E}  " + strings.t("rules.locked")       // md-lock
                color: cv.dim
                font.pixelSize: Style.font.caption
              }
              ActionChip {
                visible: rl.modelData.editable
                icon: rl.modelData.action === "deny" ? "\u{F0E1E}" : "\u{F0072}"      // md-check_bold / md-block_helper
                text: strings.t(rl.modelData.action === "deny" ? "rules.makeAllow" : "rules.makeBlock")
                tint: rl.modelData.action === "deny" ? Commons.Color.accent : Commons.Color.urgent
                onActivated: cv.flipRule(rl.modelData)
              }
              ActionChip {
                visible: rl.modelData.editable
                icon: "\u{F01B4}"                                      // md-delete
                text: cv.confirmDelete === rl.modelData.id ? strings.t("rules.sure") : strings.t("rules.delete")
                tint: Commons.Color.urgent
                onActivated: cv.deleteRule(rl.modelData)
              }
            }
          }

          Label {
            anchors.centerIn: parent
            visible: rulesList.count === 0
            text: cv.query !== "" ? strings.t("console.noMatches").arg(cv.query) : strings.t("rules.none")
            color: cv.dim
            font.pixelSize: Style.font.body
          }
        }
      }

      // the alert list: every alert the daemon kept (newest first); a pick shows it below
      ListView {
        id: alertList
        visible: cv.view === "alerts"
        anchors.fill: parent
        anchors.margins: Style.space(4)
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        model: cv.alerts
        spacing: Style.space(2)

        delegate: Rectangle {
          id: al
          required property var modelData
          required property int index
          readonly property bool isSelected: cv.pinnedEvent === null && index === Model.clampIndex(cv.alertIndex, cv.alerts.length)
          readonly property color levelTone: cv.levelColor(modelData.level, modelData.score)
          width: alertList.width
          height: alCol.implicitHeight + Style.space(12)
          radius: Style.space(4)
          color: isSelected ? Util.alpha(levelTone, 0.14) : alMouse.containsMouse ? Util.alpha(cv.fg, 0.05) : "transparent"
          border.width: isSelected ? 1 : 0
          border.color: Util.alpha(levelTone, 0.6)

          Rectangle {
            x: Style.space(4)
            width: 3
            height: parent.height - Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            radius: 1
            color: al.levelTone
          }
          Label {
            id: alScore
            x: Style.space(16)
            y: Style.space(6)
            width: Style.space(28)
            text: String(al.modelData.score)
            color: al.levelTone
            font.pixelSize: Style.font.heading
            font.bold: true
          }
          Column {
            id: alCol
            x: alScore.x + alScore.width + Style.space(10)
            y: Style.space(6)
            width: parent.width - x - Style.space(12)
            spacing: Style.space(2)
            Row {
              width: parent.width
              spacing: Style.space(10)
              Label {
                text: new Date(al.modelData.ts * 1000).toLocaleString(Qt.locale(Commons.I18n.formatLocale), "dd.MM HH:mm:ss")
                color: cv.dim
                elide: Text.ElideNone
              }
              Label {
                text: strings.t("level." + al.modelData.level).toUpperCase()
                color: al.levelTone
                font.bold: true
                elide: Text.ElideNone
              }
              Label {
                text: al.modelData.process
                font.bold: true
                elide: Text.ElideNone
              }
              Label {
                text: cv.dirGlyphs[al.modelData.direction] + " " + Model.endpoint(al.modelData.raddr, al.modelData.rport)
                elide: Text.ElideNone
              }
              Chip { anchors.verticalCenter: parent.verticalCenter; text: al.modelData.peerInfo.cc; fontSize: Style.font.caption * 0.85 }
            }
            Label {
              width: parent.width
              visible: text !== ""
              text: [Model.network(al.modelData.peerInfo), al.modelData.peerInfo.host, Model.place(al.modelData.peerInfo)]
                    .filter(function(x) { return x !== "" }).join("  ·  ")
              color: cv.dim
              font.pixelSize: Style.font.caption
              wrapMode: Text.Wrap
            }
            Label {
              width: parent.width
              text: al.modelData.reasons.join("  ·  ")
              color: al.modelData.score >= 3 ? al.levelTone : cv.dim
              font.pixelSize: Style.font.caption
              wrapMode: Text.Wrap
            }
          }
          MouseArea {
            id: alMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: cv.select(al.index)
          }
        }

        Label {
          anchors.centerIn: parent
          visible: alertList.count === 0
          text: cv.query !== "" ? strings.t("console.noMatches").arg(cv.query) : strings.t("console.noAlerts")
          horizontalAlignment: Text.AlignHCenter
          color: cv.dim
          font.pixelSize: Style.font.body
        }
      }

      ListView {
        id: table
        visible: cv.view !== "alerts" && cv.view !== "rules"
        anchors.top: headings.bottom
        anchors.topMargin: Style.space(2)
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Style.space(2)
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        model: cv.rows

        delegate: Item {
          id: line
          required property var modelData
          required property int index
          readonly property bool isSelected: cv.pinnedEvent === null && index === cv.selectedIndex
          readonly property color levelTone: cv.levelColor(modelData.level, modelData.score)
          readonly property var pinfo: modelData.peerInfo
          width: table.width
          height: cv.rowHeight

          Rectangle {
            anchors.fill: parent
            anchors.leftMargin: Style.space(2)
            anchors.rightMargin: Style.space(2)
            radius: Style.space(4)
            color: line.isSelected ? Util.alpha(cv.tone, 0.14)
                   : rowMouse.containsMouse ? Util.alpha(cv.fg, 0.05)
                   : (line.index % 2 === 1 ? Util.alpha(cv.fg, 0.02) : "transparent")
            border.width: line.isSelected ? 1 : 0
            border.color: Util.alpha(cv.tone, 0.5)
          }
          Rectangle {
            x: Style.space(4)
            width: 3
            height: parent.height - Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            radius: 1
            visible: line.modelData.score > 0
            color: line.levelTone
            opacity: line.modelData.score >= 3 ? 1 : 0.35
          }

          // score with a hairline meter under it
          Item {
            x: cv.columnX(0)
            width: cv.columns[0].width - Style.space(12)
            height: parent.height
            Label {
              anchors.verticalCenter: parent.verticalCenter
              anchors.verticalCenterOffset: -Style.space(2)
              text: String(line.modelData.score)
              color: line.modelData.score >= 3 ? line.levelTone : cv.dim
              font.bold: true
            }
            Rectangle {
              anchors.bottom: parent.bottom
              anchors.bottomMargin: Style.space(6)
              width: parent.width
              height: 2
              radius: 1
              color: cv.faint
              Rectangle {
                width: parent.width * Model.meterFill(line.modelData.score) / 10
                height: parent.height
                radius: 1
                color: line.levelTone
              }
            }
          }

          Label {
            x: cv.columnX(1); width: cv.columns[1].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: line.modelData.proto
            color: cv.dim
          }
          Label {
            x: cv.columnX(2); width: cv.columns[2].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: Model.endpoint(line.modelData.laddr, line.modelData.lport)
          }
          Row {
            x: cv.columnX(3); width: cv.columns[3].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(6)
            Label {
              id: remoteText
              width: Math.min(implicitWidth, parent.width - (rowCc.visible ? rowCc.width + Style.space(6) : 0))
              text: line.modelData.dir === "listen" ? "—" : Model.endpoint(line.modelData.raddr, line.modelData.rport)
            }
            Chip { id: rowCc; anchors.verticalCenter: remoteText.verticalCenter; text: line.pinfo.cc; fontSize: Style.font.caption * 0.85 }
          }
          Label {
            x: cv.columnX(4); width: cv.columns[4].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: line.pinfo.org !== "" ? line.pinfo.org
                  : line.pinfo.host !== "" ? line.pinfo.host
                  : line.pinfo.scope !== "" && line.pinfo.scope !== "internet" ? strings.t("scope." + line.pinfo.scope) : ""
            color: cv.dim
          }
          Label {
            x: cv.columnX(5); width: cv.columns[5].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: cv.dirGlyphs[line.modelData.dir] + " " + strings.t("dir." + line.modelData.dir)
          }
          Label {
            x: cv.columnX(6); width: cv.columns[6].width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: line.modelData.proc
            font.bold: line.modelData.score >= 3
          }
          Label {
            x: cv.columnX(7); width: line.width - x - Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            text: (line.modelData.whitelisted ? "✓ " : line.modelData.known ? "≈ " : "") + line.modelData.reasons
            color: cv.dim
            font.pixelSize: Style.font.caption
          }

          MouseArea {
            id: rowMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: cv.select(line.index)
          }
        }

        Label {
          anchors.centerIn: parent
          visible: table.count === 0
          text: cv.offline ? strings.t("offline.title") + "\n" + strings.t("offline.hint")
                : cv.query !== "" ? strings.t("console.noMatches").arg(cv.query)
                : strings.t("console.empty")
          horizontalAlignment: Text.AlignHCenter
          color: cv.dim
          font.pixelSize: Style.font.body
        }
      }
    }

    // the inspector: the selected socket, or the event picked in the timeline
    Rectangle {
      id: inspectorCard
      visible: cv.view !== "rules"
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      // tall enough that the details read whole; the columns scroll past that
      height: Math.max(Style.space(296), parent.height * 0.46)
      radius: Style.space(6)
      readonly property color edge: cv.inspected && cv.inspected.score >= 3
                                    ? cv.levelColor(cv.inspected.level, cv.inspected.score) : cv.faint
      color: cv.inspected && cv.inspected.score >= 3 ? Util.alpha(edge, 0.05) : Util.alpha(cv.fg, 0.035)
      border.width: 1
      border.color: cv.inspected && cv.inspected.score >= 3 ? Util.alpha(edge, 0.7) : cv.faint

      Rectangle {
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.leftMargin: Style.space(16)
        width: Style.space(30)
        height: 2
        color: inspectorCard.edge === cv.faint ? Commons.Color.accent : inspectorCard.edge
      }

      Inspector {
        anchors.fill: parent
        anchors.margins: Style.space(16)
        visible: cv.inspected !== null
        item: cv.inspected
        isEvent: cv.pinnedEvent !== null || cv.view === "alerts"
        stillOpen: !isEvent || Model.rowForEvent(cv.guard, cv.inspected) !== null
        nowSec: cv.nowSec
        firewallOn: cv.firewallOn
        canSetRule: Model.canSetRule(cv.guard, cv.inspected)
        ruleFeedback: cv.ruleFeedback
        ruleFeedbackBad: cv.ruleFeedbackBad
        onRuleRequested: function(action, target) { cv.requestRule(action, target) }
      }
      Label {
        anchors.centerIn: parent
        visible: cv.inspected === null
        text: cv.offline ? "" : strings.t("console.inspect")
        color: cv.dim
      }
    }
  }

  // key hints
  Label {
    id: hints
    anchors.bottom: parent.bottom
    anchors.left: parent.left
    anchors.right: parent.right
    horizontalAlignment: Text.AlignHCenter
    text: strings.t("console.hints")
    color: cv.dim
    font.pixelSize: Style.font.caption
    font.letterSpacing: 0.6
  }
}

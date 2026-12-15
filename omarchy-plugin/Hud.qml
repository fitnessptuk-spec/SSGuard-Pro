pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// The HUD card's content. Everything it shows comes from `host` (the bar
// widget): parsed state, status and colours. Every string from the daemon is
// untrusted, so all text goes through Label (PlainText).
//
// A threat or an event can be clicked: the console opens on it, with the
// whole story (process, location, network owner, what each point means).
Column {
  id: hud
  required property var host
  spacing: Style.space(10)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // header: radar · SSGUARD PRO · status chip
  Item {
    width: parent.width
    height: Math.max(brand.implicitHeight, chip.height)

    Row {
      id: brand
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(8)
      Label {
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0437}"     // md-radar
        color: hud.host.tone
        font.pixelSize: Style.font.iconLarge
        elide: Text.ElideNone
      }
      Column {
        anchors.verticalCenter: parent.verticalCenter
        Label {
          text: "SSGUARD PRO"
          font.pixelSize: Style.font.title
          font.bold: true
          font.letterSpacing: 3
          elide: Text.ElideNone
        }
        Label {
          visible: !hud.host.offline
          text: hud.host.offline ? "" : ("v" + hud.host.guard.version + " · "
                + strings.t(hud.host.guard.isRoot ? "hud.mode.root" : "hud.mode.user")
                + (hud.host.guard.learning ? " · " + strings.t("hud.learning") : ""))
          color: hud.host.dim
          font.pixelSize: Style.font.caption
          elide: Text.ElideNone
        }
      }
    }

    Rectangle {
      id: chip
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      width: chipText.implicitWidth + Style.space(16)
      height: chipText.implicitHeight + Style.space(6)
      radius: height / 2
      color: Util.alpha(hud.host.tone, 0.14)
      border.width: 1
      border.color: Util.alpha(hud.host.tone, 0.7)
      Label {
        id: chipText
        anchors.centerIn: parent
        text: "● " + strings.t("status." + hud.host.status).toUpperCase()
        color: hud.host.tone
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: 1.4
        elide: Text.ElideNone
      }
    }
  }

  // offline / error message
  Column {
    visible: hud.host.offline || hud.host.status === "error"
    width: parent.width
    spacing: Style.space(4)
    Label {
      width: parent.width
      text: hud.host.offline ? strings.t("offline.title") : strings.t("error.title")
      font.pixelSize: Style.font.body
      font.bold: true
    }
    Label {
      width: parent.width
      wrapMode: Text.Wrap
      maximumLineCount: 3
      text: hud.host.offline ? strings.t("offline.hint") : hud.host.guard.error
      color: hud.host.dim
    }
  }

  // threat gauge + stats + activity
  Card {
    id: hero
    visible: !hud.host.offline
    width: parent.width
    highlighted: !hud.host.offline && hud.host.guard.worstScore >= 3
    highlight: hud.host.tone

    Row {
      width: hero.bodyWidth
      spacing: Style.space(14)
      RingGauge {
        id: gauge
        width: Style.space(92)
        height: width
        value: hud.host.offline ? 0 : hud.host.guard.worstScore
        color: hud.host.offline ? hud.host.dim
               : hud.host.guard.worstScore >= 3 ? hud.host.levelColor(hud.host.guard.worstLevel) : Commons.Color.accent
        centerText: hud.host.offline ? "–" : String(hud.host.guard.worstScore)
        caption: strings.t("status." + hud.host.status).toUpperCase()
        centerSize: width * 0.3
      }
      Column {
        width: parent.width - gauge.width - parent.spacing
        anchors.verticalCenter: gauge.verticalCenter
        spacing: Style.space(8)
        Row {
          spacing: Style.space(14)
          Repeater {
            model: [
              { key: "sockets", value: hud.host.offline ? 0 : hud.host.guard.stats.conns, alert: false },
              { key: "listeners", value: hud.host.offline ? 0 : hud.host.guard.stats.listeners, alert: false },
              { key: "inbound", value: hud.host.offline ? 0 : hud.host.guard.stats.inbound, alert: false },
              { key: "alerts", value: hud.host.offline ? 0 : hud.host.guard.stats.alerts, alert: true }
            ]
            Column {
              id: stat
              required property var modelData
              Label {
                text: Commons.I18n.formatNumber(stat.modelData.value)
                color: stat.modelData.alert && stat.modelData.value > 0 ? Commons.Color.urgent : hud.host.fg
                font.pixelSize: Style.font.title
                font.bold: true
                elide: Text.ElideNone
                // the alert count opens the alert list
                MouseArea {
                  anchors.fill: parent
                  anchors.margins: -Style.space(4)
                  enabled: stat.modelData.key === "alerts" && !hud.host.offline
                  hoverEnabled: enabled
                  cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                  onClicked: hud.host.openConsole({ view: "alerts" })
                }
              }
              Label {
                text: strings.t("stat." + stat.modelData.key).toUpperCase()
                color: hud.host.dim
                font.pixelSize: Style.font.caption * 0.9
                font.letterSpacing: 0.8
                elide: Text.ElideNone
              }
            }
          }
        }
        Sparkline {
          width: parent.width
          height: Style.space(36)
          series: [
            { values: Model.series(hud.host.history, "conns"), color: Commons.Color.accent, fill: true },
            { values: Model.series(hud.host.history, "threats"), color: Commons.Color.urgent, fill: false }
          ]
        }
      }
    }
  }

  // riskiest sockets – click to open the console on one
  Card {
    id: threatCard
    visible: !hud.host.offline
    width: parent.width
    title: strings.t("hud.threats")
    icon: "\u{F0026}"        // md-alert
    trailing: hud.host.threatRows.length > 0 ? Commons.I18n.formatNumber(hud.host.threatRows.length) : ""
    trailingColor: hud.host.tone

    Label {
      visible: hud.host.threatRows.length === 0
      text: hud.host.glyphs.secure + "  " + strings.t("hud.noThreats")
      color: Commons.Color.accent
    }
    Repeater {
      model: hud.host.threatRows
      Rectangle {
        id: threat
        required property var modelData
        readonly property color levelTone: hud.host.levelColor(modelData.level)
        width: threatCard.bodyWidth
        height: threatText.implicitHeight + Style.space(10)
        radius: Style.space(4)
        color: threatMouse.containsMouse ? Util.alpha(levelTone, 0.12) : Util.alpha(levelTone, 0.05)
        border.width: 1
        border.color: Util.alpha(levelTone, threatMouse.containsMouse ? 0.7 : 0.3)

        Label {
          id: scoreText
          x: Style.space(6)
          width: Style.space(28)
          anchors.verticalCenter: parent.verticalCenter
          text: String(threat.modelData.score)
          color: threat.levelTone
          font.pixelSize: Style.font.title
          font.bold: true
          horizontalAlignment: Text.AlignHCenter
        }
        Column {
          id: threatText
          anchors.left: scoreText.right
          anchors.leftMargin: Style.space(8)
          anchors.right: parent.right
          anchors.rightMargin: Style.space(8)
          anchors.verticalCenter: parent.verticalCenter
          Row {
            width: parent.width
            spacing: Style.space(6)
            Label {
              id: threatTitle
              width: Math.min(implicitWidth, parent.width - threatCc.width - Style.space(6))
              text: threat.modelData.proc + "  " + hud.host.dirGlyphs[threat.modelData.dir] + " " + Model.peer(threat.modelData)
              font.bold: true
            }
            Chip { id: threatCc; anchors.verticalCenter: threatTitle.verticalCenter; text: threat.modelData.peerInfo.cc; fontSize: Style.font.caption * 0.85 }
          }
          Label {
            width: parent.width
            visible: text !== ""
            text: [Model.network(threat.modelData.peerInfo), Model.place(threat.modelData.peerInfo)]
                  .filter(function(x) { return x !== "" }).join("  ·  ")
            color: hud.host.dim
            font.pixelSize: Style.font.caption
          }
          Label {
            width: parent.width
            text: "› " + Model.topReason(threat.modelData)
            color: threat.levelTone
            font.pixelSize: Style.font.caption
          }
        }
        MouseArea {
          id: threatMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: hud.host.openConsole({ key: Model.rowKey(threat.modelData) })
        }
      }
    }
  }

  // event timeline – click to open the console on one
  Card {
    id: eventCard
    visible: !hud.host.offline
    width: parent.width
    title: strings.t("hud.events")
    icon: "\u{F11FC}"        // md-timeline_clock_outline

    Label {
      visible: hud.host.eventRows.length === 0
      text: strings.t("hud.noEvents")
      color: hud.host.dim
    }
    Repeater {
      model: hud.host.eventRows
      Rectangle {
        id: ev
        required property var modelData
        readonly property bool isAlert: modelData.kind === "ALERT"
        readonly property color kindTone: isAlert ? hud.host.levelColor(modelData.level) : hud.host.dim
        width: eventCard.bodyWidth
        height: evCol.implicitHeight + Style.space(6)
        radius: Style.space(4)
        color: evMouse.containsMouse ? Util.alpha(hud.host.fg, 0.06) : "transparent"

        Column {
          id: evCol
          x: Style.space(4)
          width: parent.width - Style.space(8)
          anchors.verticalCenter: parent.verticalCenter
          Row {
            width: parent.width
            spacing: Style.space(8)
            Label {
              id: evTime
              anchors.verticalCenter: parent.verticalCenter
              text: new Date(ev.modelData.ts * 1000).toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), "HH:mm:ss")
              color: hud.host.dim
              font.pixelSize: Style.font.caption
              elide: Text.ElideNone
            }
            Label {
              id: evKind
              width: Style.space(58)
              anchors.verticalCenter: parent.verticalCenter
              text: strings.t("kind." + ev.modelData.kind).toUpperCase()
              color: ev.kindTone
              font.pixelSize: Style.font.caption
              font.bold: ev.isAlert
              font.letterSpacing: 0.8
            }
            Label {
              id: evWhat
              anchors.verticalCenter: parent.verticalCenter
              width: Math.min(implicitWidth, parent.width - evTime.width - evKind.width - evCc.width - Style.space(24))
              text: ev.modelData.process + "  " + hud.host.dirGlyphs[ev.modelData.direction] + " " + Model.peer(ev.modelData)
            }
            Chip { id: evCc; anchors.verticalCenter: parent.verticalCenter; text: ev.modelData.peerInfo.cc; fontSize: Style.font.caption * 0.85 }
          }
          Label {
            visible: ev.isAlert
            x: evTime.width + evKind.width + Style.space(16)
            width: parent.width - x
            text: ev.isAlert ? Model.topReason(ev.modelData) : ""
            color: ev.kindTone
            font.pixelSize: Style.font.caption
          }
        }
        MouseArea {
          id: evMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: hud.host.openConsole({ ts: ev.modelData.ts, kind: ev.modelData.kind })
        }
      }
    }
  }

  // footer
  Label {
    id: footerText
    width: parent.width
    visible: !hud.host.offline
    readonly property int ago: hud.host.offline ? 0 : Model.secondsAgo(hud.host.nowSec, hud.host.guard.ts)
    text: hud.host.offline ? "" : strings.tn("footer.updated", ago).arg(Commons.I18n.formatNumber(ago))
          + (hud.host.guard.baselineSize > 0
             ? " · " + strings.tn("footer.baseline", hud.host.guard.baselineSize).arg(Commons.I18n.formatNumber(hud.host.guard.baselineSize))
             : "")
          + (hud.host.guard.geo && (hud.host.guard.geo.city || hud.host.guard.geo.asn) ? " · " + strings.t("geo.credit") : "")
    color: hud.host.dim
    font.pixelSize: Style.font.caption
  }
  Row {
    anchors.right: parent.right
    spacing: Style.space(6)
    Button {
      iconText: "\u{F018D}"    // md-console
      text: strings.t("action.live")
      tooltipText: strings.t("action.liveHint")
      foreground: hud.host.fg
      fontFamily: hud.host.family
      fontSize: Style.font.bodySmall
      bordered: true
      onClicked: {
        hud.host.popupOpen = false
        hud.host.bar.run("setsid uwsm-app -- xdg-terminal-exec --app-id=org.omarchy.terminal --title=SSGuard-Pro -e ssguard-pro")
      }
    }
    Button {
      iconText: "\u{F0437}"    // md-radar
      text: strings.t("action.console")
      tooltipText: strings.t("action.consoleHint")
      foreground: hud.host.fg
      accent: hud.host.tone
      fontFamily: hud.host.family
      fontSize: Style.font.bodySmall
      bordered: true
      onClicked: hud.host.openConsole({})
    }
  }
}

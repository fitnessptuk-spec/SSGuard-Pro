pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// Everything SSGuard Pro knows about one socket or event, in four columns:
//   score · process · the other end (and the firewall) · why (each point
//   explained, and what to check). Used by the console for the selected row or event.
//
// Nothing is cut short: text wraps, and a column with more than fits scrolls
// (wheel), with a fade at the bottom while there is more below.
//
// All of it comes from the daemon and is untrusted: shown as plain text, and
// the only actions (copy, look up, allow/block) take checked values and run
// without a shell.
Item {
  id: insp

  property var item: null          // a Model.row() or Model.event()
  property bool isEvent: false
  property bool stillOpen: true    // for an event: is its socket still in the table?
  property real nowSec: Date.now() / 1000
  // firewall: may this item get a rule, and the last result to show
  property bool canSetRule: false
  property bool firewallOn: false
  property string ruleFeedback: ""
  property bool ruleFeedbackBad: false
  signal ruleRequested(string action, string target)

  readonly property var p: item ? item.peerInfo : null
  readonly property var pr: item ? item.procInfo : null
  readonly property var fw: item ? item.fw : null
  readonly property string dir: item ? (item.dir || item.direction) : ""
  readonly property string procLabel: item ? (item.proc || item.process) : ""
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.1)
  readonly property color tone: item ? levelColor(item.level, item.score) : dim
  readonly property string ip: Model.lookupAddress(item)
  readonly property var codes: item ? Model.adviceCodes(item.breakdown) : []
  readonly property int colGap: Style.space(22)
  // a field may wrap this far before it scrolls
  readonly property int fieldLines: 6
  property string ruleTarget: "destination"
  onItemChanged: ruleTarget = "destination"

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function levelColor(level, score) {
    if (score < 3) return Commons.Color.accent
    if (level === "CRITICAL") return Commons.Color.urgent
    if (level === "WARN") return Commons.Color.warning
    return Commons.Color.accent
  }

  function agoText(ts) {
    if (!ts) return ""
    let a = Model.ago(insp.nowSec, ts)
    return strings.tn("ago." + a.unit, a.n).arg(Commons.I18n.formatNumber(a.n))
  }

  function copy(text) {
    if (text !== "") Util.execArgv(["wl-copy", "--", text])
  }

  function lookUp() {
    if (insp.ip !== "") Util.execArgv(["xdg-open", "https://ipinfo.io/" + insp.ip])
  }

  function fwText(f) {
    if (!f) return ""
    let what = strings.t("fw.status." + f.action)
    if (f.action === "ask") return what
    if (f.rule === "" || f.rule === "default") return what + " · " + strings.t("fw.byDefault")
    if (f.rule === "timeout") return what + " · " + strings.t("fw.byTimeout")
    if (f.rule === "no-client") return what + " · " + strings.t("fw.byNoClient")
    if (f.rule.indexOf("user") === 0) return what + " · " + strings.t("fw.byYou")
    return what + " · " + strings.t("fw.byRule").arg(f.rule)
  }

  function fwColor(f) {
    if (!f) return insp.dim
    return f.action === "deny" ? Commons.Color.urgent : f.action === "allow" ? Commons.Color.accent : Commons.Color.warning
  }

  // ───────────── score ─────────────
  Column {
    id: scoreCol
    width: Style.space(118)
    anchors.top: parent.top
    spacing: Style.space(6)

    RingGauge {
      anchors.horizontalCenter: parent.horizontalCenter
      width: Style.space(96)
      height: width
      value: insp.item ? insp.item.score : 0
      color: insp.tone
      centerText: insp.item ? String(insp.item.score) : ""
      caption: insp.item ? strings.t("level." + insp.item.level).toUpperCase() : ""
    }
    Column {
      anchors.horizontalCenter: parent.horizontalCenter
      spacing: Style.space(4)
      Chip {
        anchors.horizontalCenter: parent.horizontalCenter
        maxWidth: scoreCol.width
        text: insp.isEvent && insp.item ? strings.t("kind." + insp.item.kind).toUpperCase() : ""
        tint: insp.item && insp.item.kind === "ALERT" ? insp.tone : insp.dim
      }
      Label {
        anchors.horizontalCenter: parent.horizontalCenter
        visible: insp.isEvent
        text: insp.isEvent && insp.item ? insp.agoText(insp.item.ts) : ""
        color: insp.dim
        font.pixelSize: Style.font.caption
      }
      Label {
        anchors.horizontalCenter: parent.horizontalCenter
        width: Math.min(implicitWidth, scoreCol.width)
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        maximumLineCount: 3
        visible: insp.isEvent && !insp.stillOpen
        text: strings.t("detail.gone")
        color: insp.dim
        font.pixelSize: Style.font.caption
      }
      Chip { anchors.horizontalCenter: parent.horizontalCenter; maxWidth: scoreCol.width; text: insp.item && insp.item.whitelisted ? strings.t("detail.trusted") : "" }
      Chip { anchors.horizontalCenter: parent.horizontalCenter; maxWidth: scoreCol.width; text: insp.item && insp.item.known ? strings.t("detail.known") : "" }
    }
  }

  Rectangle { x: scoreCol.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── process ─────────────
  Pane {
    id: procPane
    x: scoreCol.width + insp.colGap
    width: (insp.width - x - insp.colGap * 2) * 0.3

    Column {
      width: procPane.width
      spacing: Style.space(4)

      Caption { title: strings.t("detail.process") }
      Label {
        width: parent.width
        text: insp.procLabel !== "" ? insp.procLabel : "?"
        font.pixelSize: Style.font.title
        font.bold: true
        wrapMode: Text.WrapAnywhere
        maximumLineCount: 2
      }
      Label {
        width: parent.width
        visible: insp.pr && insp.pr.exe !== ""
        text: insp.pr ? insp.pr.exe + (insp.pr.deleted ? "  " + strings.t("detail.deleted") : "") : ""
        color: insp.pr && insp.pr.deleted ? Commons.Color.urgent : insp.dim
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
        maximumLineCount: 4
      }
      Item { width: 1; height: Style.space(2) }
      Field { label: strings.t("detail.user"); value: insp.pr ? insp.pr.user : ""; lines: insp.fieldLines }
      Field { label: strings.t("detail.started"); value: insp.pr ? insp.agoText(insp.pr.started) : ""; lines: insp.fieldLines }
      Field { label: strings.t("detail.parents"); value: insp.pr ? insp.pr.parents.join("  ›  ") : ""; lines: insp.fieldLines }
      Field { label: strings.t("detail.unit"); value: insp.pr ? insp.pr.unit : ""; lines: insp.fieldLines }
      Item {
        width: parent.width
        height: Math.max(pkgLabel.implicitHeight, pkgChip.height)
        visible: insp.pr !== null && insp.pr.package !== null
        Label {
          id: pkgLabel
          width: Style.space(78)
          text: strings.t("detail.package")
          color: Util.alpha(insp.fg, 0.5)
          font.pixelSize: Style.font.caption
          font.letterSpacing: 0.6
        }
        Chip {
          id: pkgChip
          anchors.left: pkgLabel.right
          anchors.verticalCenter: pkgLabel.verticalCenter
          maxWidth: parent.width - pkgLabel.width
          text: insp.pr && insp.pr.package !== null
                ? (insp.pr.package !== "" ? insp.pr.package : strings.t("detail.noPackage")) : ""
          tint: insp.pr && insp.pr.package === "" ? Commons.Color.warning : Commons.Color.accent
        }
      }
      Field {
        label: strings.t("detail.command")
        value: insp.pr ? insp.pr.cmdline : ""
        lines: 12
        mono: true
        valueColor: insp.dim
      }
    }
  }

  Rectangle { x: procPane.x + procPane.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── the other end, and the firewall ─────────────
  Pane {
    id: peerPane
    x: procPane.x + procPane.width + insp.colGap
    width: procPane.width

    Column {
      width: peerPane.width
      spacing: Style.space(4)

      Caption { title: insp.dir === "listen" ? strings.t("detail.listening") : strings.t("detail.remote") }
      Flow {
        width: parent.width
        spacing: Style.space(8)
        Label {
          width: Math.min(implicitWidth, parent.width)
          text: insp.item ? Model.peer(insp.item) : ""
          font.pixelSize: Style.font.title
          font.bold: true
          wrapMode: Text.WrapAnywhere
        }
        Chip { text: insp.p ? insp.p.cc : ""; strong: true }
      }
      Label {
        width: parent.width
        text: insp.item ? insp.item.proto + "  ·  " + strings.t("dir." + insp.dir)
              + (insp.p && insp.p.scope !== "" ? "  ·  " + strings.t("scope." + insp.p.scope) : "")
              + (insp.p && insp.p.service !== "" ? "  ·  " + insp.p.service : "") : ""
        color: insp.dim
        font.pixelSize: Style.font.caption
        wrapMode: Text.Wrap
      }
      // firewall: what the rules say, and a change of mind
      Column {
        width: parent.width
        visible: insp.firewallOn && insp.dir === "out"
        spacing: Style.space(5)
        topPadding: Style.space(6)
        bottomPadding: Style.space(6)

        Caption { title: strings.t("fw.title") }
        Label {
          width: parent.width
          visible: insp.fw !== null
          text: insp.fwText(insp.fw)
          color: insp.fwColor(insp.fw)
          font.bold: true
          wrapMode: Text.Wrap
        }
        Label {
          width: parent.width
          visible: insp.fw !== null && insp.fw.describe !== ""
          text: insp.fw ? insp.fw.describe + (insp.fw.note !== "" ? "  ·  " + insp.fw.note : "") : ""
          color: insp.dim
          font.pixelSize: Style.font.caption
          wrapMode: Text.WrapAnywhere
        }
        Label {
          width: parent.width
          visible: !insp.canSetRule
          text: strings.t("fw.cannot")
          color: insp.dim
          font.pixelSize: Style.font.caption
          wrapMode: Text.Wrap
        }
        // where the new decision applies
        Flow {
          width: parent.width
          visible: insp.canSetRule
          spacing: Style.space(6)
          Repeater {
            model: insp.fw && insp.fw.names.length > 0 ? ["host", "destination", "anywhere"] : ["destination", "anywhere"]
            delegate: Choice {
              required property string modelData
              text: modelData === "host" ? strings.t("fw.target.host").arg(insp.fw.names[0])
                    : modelData === "destination" ? strings.t("fw.target.destination") : strings.t("fw.target.anywhere")
              selected: insp.ruleTarget === modelData
              onActivated: insp.ruleTarget = modelData
            }
          }
        }
        Flow {
          width: parent.width
          visible: insp.canSetRule
          spacing: Style.space(6)
          ActionChip {
            icon: "\u{F0E1E}"          // md-check_bold
            text: strings.t("fw.allow")
            tint: Commons.Color.accent
            onActivated: insp.ruleRequested("allow", insp.ruleTarget)
          }
          ActionChip {
            icon: "\u{F0072}"          // md-block_helper
            text: strings.t("fw.block")
            tint: Commons.Color.urgent
            onActivated: insp.ruleRequested("deny", insp.ruleTarget)
          }
        }
        Label {
          width: parent.width
          visible: insp.ruleFeedback !== ""
          text: insp.ruleFeedback
          color: insp.ruleFeedbackBad ? Commons.Color.urgent : Commons.Color.accent
          font.pixelSize: Style.font.caption
          wrapMode: Text.WrapAnywhere
        }
      }
      Item { width: 1; height: Style.space(2) }
      Field { label: strings.t("detail.place"); value: insp.p ? [insp.p.city, insp.p.region, insp.p.country].filter(function(x) { return x !== "" }).join(", ") : ""; lines: insp.fieldLines }
      Field { label: strings.t("detail.network"); value: Model.network(insp.p); lines: insp.fieldLines }
      Field { label: strings.t("detail.dnsName"); value: insp.fw ? insp.fw.names.join(", ") : ""; lines: insp.fieldLines }
      Field { label: strings.t("detail.host"); value: insp.p ? insp.p.host : ""; lines: insp.fieldLines }
      Field {
        label: strings.t("detail.firstSeen")
        lines: insp.fieldLines
        value: insp.p && insp.p.firstSeen ? insp.agoText(insp.p.firstSeen)
               + (insp.p.seen > 1 ? "  ·  " + strings.tn("detail.seenTimes", insp.p.seen).arg(Commons.I18n.formatNumber(insp.p.seen)) : "") : ""
      }
      Field {
        label: strings.t("detail.local")
        value: insp.item && insp.dir !== "listen" ? Model.endpoint(insp.item.laddr, insp.item.lport) : ""
        valueColor: insp.dim
      }
      Flow {
        width: parent.width
        visible: insp.ip !== ""
        spacing: Style.space(6)
        topPadding: Style.space(4)
        ActionChip { icon: "\u{F018F}"; text: strings.t("action.copyIp"); onActivated: insp.copy(insp.ip) }       // md-content_copy
        ActionChip { icon: "\u{F03CC}"; text: strings.t("action.lookUp"); onActivated: insp.lookUp() }          // md-open_in_new
      }

    }
  }

  Rectangle { x: peerPane.x + peerPane.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── why ─────────────
  Pane {
    id: whyPane
    x: peerPane.x + peerPane.width + insp.colGap
    width: insp.width - x

    Column {
      id: why
      width: whyPane.width
      spacing: Style.space(5)

      Caption { title: strings.t("detail.why") }
      Label {
        visible: insp.item !== null && Model.scoreParts(insp.item).length === 0
        width: parent.width
        text: "\u{F0565}  " + strings.t("detail.noReasons")      // md-shield_check
        color: Commons.Color.accent
        wrapMode: Text.Wrap
      }
      Repeater {
        model: Model.scoreParts(insp.item)
        Column {
          id: part
          required property var modelData
          width: why.width
          spacing: Style.space(1)
          Row {
            width: parent.width
            spacing: Style.space(8)
            Label {
              id: pts
              width: Style.space(28)
              text: part.modelData.code === "other" && part.modelData.points === 0 ? "›"
                    : (part.modelData.points > 0 ? "+" : "") + part.modelData.points
              color: part.modelData.points >= 4 ? Commons.Color.urgent
                     : part.modelData.points >= 2 ? Commons.Color.warning : insp.dim
              font.bold: true
              horizontalAlignment: Text.AlignRight
            }
            Label {
              width: parent.width - pts.width - Style.space(8)
              text: part.modelData.reason
              font.bold: part.modelData.points >= 3
              wrapMode: Text.Wrap
            }
          }
          Label {
            visible: insp.codes.indexOf(part.modelData.code) >= 0
            x: pts.width + Style.space(8)
            width: parent.width - x
            text: visible ? strings.t("why." + part.modelData.code) : ""
            color: insp.dim
            font.pixelSize: Style.font.caption
            wrapMode: Text.Wrap
          }
        }
      }
      Item { width: 1; height: Style.space(4); visible: insp.codes.length > 0 }
      Rectangle {
        visible: insp.codes.length > 0 && insp.item.score >= 3
        width: parent.width
        height: adviceCol.implicitHeight + Style.space(14)
        radius: Style.space(4)
        color: Util.alpha(insp.tone, 0.08)
        border.width: 1
        border.color: Util.alpha(insp.tone, 0.35)
        Column {
          id: adviceCol
          x: Style.space(10)
          y: Style.space(7)
          width: parent.width - Style.space(20)
          spacing: Style.space(3)
          Label {
            text: "\u{F06E9}  " + strings.t("detail.advice").toUpperCase()     // md-lightbulb_on_outline
            color: insp.tone
            font.pixelSize: Style.font.caption
            font.bold: true
            font.letterSpacing: 1.2
          }
          Repeater {
            model: insp.codes
            Label {
              required property string modelData
              width: adviceCol.width
              text: "› " + strings.t("advice." + modelData)
              wrapMode: Text.Wrap
              font.pixelSize: Style.font.caption
            }
          }
        }
      }
      Label {
        visible: insp.item !== null && insp.item.sig !== undefined && insp.item.sig !== ""
        width: parent.width
        text: insp.item && insp.item.sig ? strings.t("detail.pattern").arg(insp.item.sig) : ""
        color: insp.dim
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
      }
    }
  }

  // A column of the inspector: its own strip, scrolled with the wheel when its
  // content is taller, and a fade at the bottom while there is more below.
  component Pane: Flickable {
    id: pane
    height: insp.height
    contentWidth: width
    contentHeight: contentItem.childrenRect.height
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    flickableDirection: Flickable.VerticalFlick
    // a new item starts at the top
    Connections {
      target: insp
      function onItemChanged() { pane.contentY = 0 }
    }
    Rectangle {
      parent: pane
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      height: Style.space(28)
      visible: pane.contentY + pane.height < pane.contentHeight - 2
      gradient: Gradient {
        GradientStop { position: 0; color: "transparent" }
        GradientStop { position: 1; color: Commons.Color.popups.background }
      }
    }
  }

  // A small-caps column title.
  component Caption: Label {
    property string title: ""
    text: title.toUpperCase()
    color: insp.dim
    font.pixelSize: Style.font.caption
    font.bold: true
    font.letterSpacing: 1.4
  }

  // A selectable rounded label (the rule's target).
  component Choice: Rectangle {
    id: choice
    property string text: ""
    property bool selected: false
    signal activated()
    implicitWidth: choiceText.implicitWidth + Style.space(14)
    implicitHeight: choiceText.implicitHeight + Style.space(6)
    width: implicitWidth
    height: implicitHeight
    radius: Style.space(4)
    color: selected ? Util.alpha(Commons.Color.accent, 0.16) : choiceMouse.containsMouse ? Util.alpha(Commons.Color.accent, 0.08) : "transparent"
    border.width: 1
    border.color: selected || choiceMouse.containsMouse ? Util.alpha(Commons.Color.accent, 0.8) : Util.alpha(insp.fg, 0.16)
    Label {
      id: choiceText
      anchors.centerIn: parent
      text: choice.text
      color: choice.selected ? Commons.Color.accent : insp.fg
      font.pixelSize: Style.font.caption
      font.bold: choice.selected
      elide: Text.ElideNone
    }
    MouseArea {
      id: choiceMouse
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: choice.activated()
    }
  }
}

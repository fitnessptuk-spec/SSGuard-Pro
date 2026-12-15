pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// Everything SSGuard Pro knows about one socket or event, in four columns:
//   score · process · the other end · why (each point explained, and what
//   to check). Used by the console for the selected row or event.
//
// All of it comes from the daemon and is untrusted: shown as plain text,
// and the only actions (copy, look up) take a validated IP address and run
// without a shell.
Item {
  id: insp

  property var item: null          // a Model.row() or Model.event()
  property bool isEvent: false
  property bool stillOpen: true    // for an event: is its socket still in the table?
  property real nowSec: Date.now() / 1000

  readonly property var p: item ? item.peerInfo : null
  readonly property var pr: item ? item.procInfo : null
  readonly property string dir: item ? (item.dir || item.direction) : ""
  readonly property string procLabel: item ? (item.proc || item.process) : ""
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.1)
  readonly property color tone: item ? levelColor(item.level, item.score) : dim
  readonly property string ip: Model.lookupAddress(item)
  readonly property var codes: item ? Model.adviceCodes(item.breakdown) : []
  // Explain the two parts that weigh most; the rest stay one line each, so
  // the advice below them is always in view.
  readonly property var explained: codes.slice(0, 2)
  readonly property int colGap: Style.space(22)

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
        text: insp.isEvent ? strings.t("kind." + insp.item.kind).toUpperCase() : ""
        tint: insp.item && insp.item.kind === "ALERT" ? insp.tone : insp.dim
      }
      Label {
        anchors.horizontalCenter: parent.horizontalCenter
        visible: insp.isEvent
        text: insp.isEvent ? insp.agoText(insp.item.ts) : ""
        color: insp.dim
        font.pixelSize: Style.font.caption
      }
      Label {
        anchors.horizontalCenter: parent.horizontalCenter
        width: Math.min(implicitWidth, scoreCol.width)
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        maximumLineCount: 2
        visible: insp.isEvent && !insp.stillOpen
        text: strings.t("detail.gone")
        color: insp.dim
        font.pixelSize: Style.font.caption
      }
      Chip { anchors.horizontalCenter: parent.horizontalCenter; maxWidth: scoreCol.width; text: insp.item && insp.item.whitelisted ? strings.t("detail.trusted") : "" }
      Chip { anchors.horizontalCenter: parent.horizontalCenter; maxWidth: scoreCol.width; text: insp.item && insp.item.known ? strings.t("detail.known") : "" }
    }
  }

  Rectangle { id: rule1; x: scoreCol.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── process ─────────────
  Column {
    id: procCol
    x: scoreCol.width + insp.colGap
    width: (insp.width - x - insp.colGap * 2) * 0.29
    // a column never draws outside its own strip of the card
    height: insp.height
    clip: true
    spacing: Style.space(4)

    Label {
      text: strings.t("detail.process").toUpperCase()
      color: insp.dim
      font.pixelSize: Style.font.caption
      font.bold: true
      font.letterSpacing: 1.4
    }
    Label {
      width: parent.width
      text: insp.procLabel !== "" ? insp.procLabel : "?"
      font.pixelSize: Style.font.title
      font.bold: true
    }
    Label {
      width: parent.width
      visible: insp.pr && insp.pr.exe !== ""
      text: insp.pr ? insp.pr.exe + (insp.pr.deleted ? "  " + strings.t("detail.deleted") : "") : ""
      color: insp.pr && insp.pr.deleted ? Commons.Color.urgent : insp.dim
      font.pixelSize: Style.font.caption
      elide: Text.ElideMiddle
    }
    Item { width: 1; height: Style.space(2) }
    Field { label: strings.t("detail.user"); value: insp.pr ? insp.pr.user : "" }
    Field { label: strings.t("detail.started"); value: insp.pr ? insp.agoText(insp.pr.started) : "" }
    Field { label: strings.t("detail.parents"); value: insp.pr ? insp.pr.parents.join("  ›  ") : ""; lines: 2 }
    Field { label: strings.t("detail.unit"); value: insp.pr ? insp.pr.unit : "" }
    Item {
      width: parent.width
      height: pkgLabel.implicitHeight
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
      lines: 3
      mono: true
      valueColor: insp.dim
    }
  }

  Rectangle { x: procCol.x + procCol.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── the other end ─────────────
  Column {
    id: peerCol
    x: procCol.x + procCol.width + insp.colGap
    width: procCol.width
    height: insp.height
    clip: true
    spacing: Style.space(4)

    Label {
      text: (insp.dir === "listen" ? strings.t("detail.listening") : strings.t("detail.remote")).toUpperCase()
      color: insp.dim
      font.pixelSize: Style.font.caption
      font.bold: true
      font.letterSpacing: 1.4
    }
    Row {
      width: parent.width
      spacing: Style.space(8)
      Label {
        id: endpointText
        width: Math.min(implicitWidth, parent.width - ccChip.width - Style.space(8))
        text: insp.item ? Model.peer(insp.item) : ""
        font.pixelSize: Style.font.title
        font.bold: true
      }
      Chip {
        id: ccChip
        anchors.verticalCenter: endpointText.verticalCenter
        text: insp.p ? insp.p.cc : ""
        strong: true
      }
    }
    Label {
      width: parent.width
      text: insp.item ? insp.item.proto + "  ·  " + strings.t("dir." + insp.dir)
            + (insp.p && insp.p.scope !== "" ? "  ·  " + strings.t("scope." + insp.p.scope) : "")
            + (insp.p && insp.p.service !== "" ? "  ·  " + insp.p.service : "") : ""
      color: insp.dim
      font.pixelSize: Style.font.caption
      wrapMode: Text.Wrap
      maximumLineCount: 2
    }
    Item { width: 1; height: Style.space(2) }
    Field { label: strings.t("detail.place"); value: insp.p ? [insp.p.city, insp.p.region, insp.p.country].filter(function(x) { return x !== "" }).join(", ") : ""; lines: 2 }
    Field { label: strings.t("detail.network"); value: Model.network(insp.p); lines: 2 }
    Field { label: strings.t("detail.host"); value: insp.p ? insp.p.host : ""; lines: 2 }
    Field {
      label: strings.t("detail.firstSeen")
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

  Rectangle { x: peerCol.x + peerCol.width + insp.colGap / 2; width: 1; height: parent.height; color: insp.faint }

  // ───────────── why ─────────────
  Flickable {
    id: whyCol
    x: peerCol.x + peerCol.width + insp.colGap
    width: insp.width - x
    height: insp.height
    contentHeight: why.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds

    Column {
      id: why
      width: whyCol.width
      spacing: Style.space(5)

      Label {
        text: strings.t("detail.why").toUpperCase()
        color: insp.dim
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: 1.4
      }
      Label {
        visible: insp.item !== null && Model.scoreParts(insp.item).length === 0
        width: parent.width
        text: "\u{F0565}  " + strings.t("detail.noReasons")      // md-shield_check
        color: Commons.Color.accent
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
            }
          }
          Label {
            visible: insp.explained.indexOf(part.modelData.code) >= 0
            x: pts.width + Style.space(8)
            width: parent.width - x
            text: visible ? strings.t("why." + part.modelData.code) : ""
            color: insp.dim
            font.pixelSize: Style.font.caption
            wrapMode: Text.Wrap
            maximumLineCount: 2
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
            model: insp.codes.slice(0, 2)
            Label {
              required property string modelData
              width: adviceCol.width
              text: "› " + strings.t("advice." + modelData)
              wrapMode: Text.Wrap
              maximumLineCount: 3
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
      }
    }
  }
}

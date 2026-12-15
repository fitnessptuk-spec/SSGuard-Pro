pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// The firewall's question: a program wants to connect; allow or block it, and
// how long to remember the answer. Everything shown comes from the daemon via
// Model.parseControl and goes through Label (PlainText): program names, command
// lines and host names are chosen by whoever runs or owns them.
Column {
  id: card
  required property var host          // the bar widget
  required property var link          // FirewallLink
  spacing: Style.space(10)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  readonly property var prompt: link.prompts.length > 0 ? link.prompts[0] : null
  readonly property var app: prompt ? prompt.app : null
  readonly property var peer: prompt ? prompt.peer : null
  readonly property color tone: Commons.Color.warning
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)

  // the choices, reset for every new prompt: "always" + this destination, since the
  // point of answering is usually not to be asked again
  property string target: "destination"
  property string scope: "forever"
  // the name the program asked DNS for: a rule for it follows the host across addresses
  readonly property string hostName: prompt && prompt.names.length > 0 ? prompt.names[0] : ""
  onPromptChanged: {
    target = prompt && prompt.names.length > 0 ? "host" : "destination"
    scope = "forever"
    nowSec = Date.now() / 1000
  }

  property real nowSec: Date.now() / 1000
  readonly property int remaining: Model.secondsLeft(prompt, nowSec)
  readonly property bool held: prompt !== null && prompt.held
  Timer {
    interval: 1000
    repeat: true
    running: card.visible && card.prompt !== null
    onTriggered: card.nowSec = Date.now() / 1000
  }

  function decide(action) {
    if (!prompt) return
    link.answer(prompt.id, action, scope, target)
    if (link.prompts.length === 0) host.closePrompt()
  }

  // ───────────────────────── header ─────────────────────────
  Item {
    width: parent.width
    height: Math.max(headRow.implicitHeight, timeChip.height)

    Row {
      id: headRow
      anchors.left: parent.left
      anchors.right: timeChip.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(10)
      Label {
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F088F}"      // md-shield_account
        color: card.tone
        font.pixelSize: Style.font.iconLarge
        elide: Text.ElideNone
      }
      Column {
        width: headRow.width - Style.font.iconLarge - Style.space(14)
        anchors.verticalCenter: parent.verticalCenter
        Label {
          width: parent.width
          text: card.prompt === null ? ""
                : Model.appTitle(card.prompt) !== "" ? strings.t("prompt.title").arg(Model.appTitle(card.prompt))
                : strings.t("prompt.titleUnknown")
          font.pixelSize: Style.font.title
          font.bold: true
        }
        Label {
          width: parent.width
          text: card.prompt === null ? ""
                : strings.t("prompt.to").arg((card.hostName !== "" ? card.hostName + "  (" + card.prompt.daddr + ")" : card.prompt.daddr)
                                             + " : " + card.prompt.dport)
                  + (card.peer && card.peer.scope ? " · " + strings.t("prompt.scope." + card.peer.scope) : "")
          color: card.dim
          font.pixelSize: Style.font.bodySmall
        }
      }
    }

    Rectangle {
      id: timeChip
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      width: timeText.implicitWidth + Style.space(16)
      height: timeText.implicitHeight + Style.space(6)
      radius: height / 2
      color: Util.alpha(card.tone, 0.14)
      border.width: 1
      border.color: Util.alpha(card.tone, 0.7)
      Label {
        id: timeText
        anchors.centerIn: parent
        text: (card.held ? "\u{F03E4}  " + strings.t("prompt.held")       // md-pause
                         : strings.t("prompt.left").arg(Commons.I18n.formatNumber(card.remaining)))
              + (card.link.prompts.length > 1
                 ? "  ·  " + strings.t("prompt.queue").arg(Commons.I18n.formatNumber(card.link.prompts.length))
                 : "")
        color: card.tone
        font.pixelSize: Style.font.caption
        font.bold: true
        elide: Text.ElideNone
      }
    }
  }

  // countdown
  Rectangle {
    width: parent.width
    height: Style.space(3)
    radius: height / 2
    color: Util.alpha(card.fg, 0.1)
    Rectangle {
      height: parent.height
      radius: parent.radius
      color: card.held ? Util.alpha(card.tone, 0.45) : card.tone
      width: !card.prompt ? 0 : card.held ? parent.width
             : parent.width * Math.min(1, card.remaining / Math.max(1, card.prompt.timeout))
      Behavior on width { NumberAnimation { duration: Style.duration(240); easing.type: Easing.OutCubic } }
    }
  }

  // ───────────────────────── program ─────────────────────────
  Card {
    width: parent.width
    title: strings.t("prompt.program")
    icon: "\u{F0675}"          // md-application_cog
    Column {
      width: parent.width
      spacing: Style.space(4)
      Field { label: strings.t("prompt.f.path"); value: card.app ? card.app.exe : ""; mono: true; lines: 2 }
      Field {
        label: strings.t("prompt.f.user")
        value: !card.app ? ""
               : card.app.user !== "" ? card.app.user
               : card.app.uid >= 0 ? strings.t("prompt.uid").arg(card.app.uid) : ""
      }
      Field { label: strings.t("prompt.f.service"); value: card.app ? card.app.unit : "" }
      Field { label: strings.t("prompt.f.command"); value: card.app ? card.app.cmdline : ""; mono: true; lines: 3 }
      Field {
        label: strings.t("prompt.f.parents")
        value: card.app ? card.app.parents.join("  ←  ") : ""
        valueColor: card.dim
      }
      Label {
        width: parent.width
        visible: card.app !== null && card.app.exe === "" && card.app.name === ""
        text: strings.t("prompt.noProcess")
        color: card.dim
        wrapMode: Text.WordWrap
        font.pixelSize: Style.font.caption
      }
    }
  }

  // ───────────────────────── destination ─────────────────────────
  Card {
    width: parent.width
    title: strings.t("prompt.destination")
    icon: "\u{F059F}"          // md-web
    Column {
      width: parent.width
      spacing: Style.space(4)
      Field {
        label: strings.t("prompt.f.address")
        value: card.prompt ? card.prompt.daddr + " : " + card.prompt.dport + "  " + card.prompt.proto.toUpperCase()
                             + (card.peer && card.peer.service ? "  (" + card.peer.service + ")" : "") : ""
        mono: true
      }
      Field { label: strings.t("prompt.f.name"); value: card.prompt ? card.prompt.names.join(", ") : ""; lines: 2 }
      Field { label: strings.t("prompt.f.host"); value: card.peer ? card.peer.host : "" }
      Field { label: strings.t("prompt.f.place"); value: Model.place(card.peer) }
      Field { label: strings.t("prompt.f.network"); value: Model.network(card.peer) }
    }
  }

  // ───────────────────────── the answer ─────────────────────────
  SectionTitle { title: strings.t("prompt.remember") }

  Label {
    width: parent.width
    visible: card.prompt !== null && !card.prompt.appKnown
    text: "\u{F0026}  " + strings.t("prompt.unknownApp")          // md-alert
          .arg(card.app && card.app.user !== "" ? card.app.user : card.app ? String(card.app.uid) : "?")
    color: Commons.Color.urgent
    wrapMode: Text.Wrap
    font.pixelSize: Style.font.caption
  }

  Flow {
    width: parent.width
    spacing: Style.space(6)
    // "this time only" makes no rule, so where it would apply does not matter
    opacity: card.scope === "once" ? 0.4 : 1
    enabled: card.scope !== "once"
    Behavior on opacity { NumberAnimation { duration: Style.duration(120); easing.type: Easing.OutCubic } }
    Repeater {
      model: !card.prompt ? []
             : (card.hostName !== "" ? ["host", "destination", "port", "anywhere"] : ["destination", "port", "anywhere"])
               .filter(function(t) { return card.prompt.targets.indexOf(t) >= 0 })
      delegate: Choice {
        required property string modelData
        text: !card.prompt ? ""
              : modelData === "host" ? strings.t("prompt.target.host").arg(card.hostName).arg(card.prompt.dport)
              : modelData === "destination" ? strings.t("prompt.target.destination").arg(card.prompt.daddr).arg(card.prompt.dport)
              : modelData === "port" ? strings.t("prompt.target.port").arg(card.prompt.dport)
              : strings.t("prompt.target.anywhere")
        selected: card.target === modelData
        onActivated: card.target = modelData
      }
    }
  }

  Flow {
    width: parent.width
    spacing: Style.space(6)
    Repeater {
      model: ["once", "session", "forever"]
      delegate: Choice {
        required property string modelData
        text: strings.t("prompt.when." + modelData)
        selected: card.scope === modelData
        onActivated: card.scope = modelData
      }
    }
  }

  Item {
    width: parent.width
    height: buttons.implicitHeight

    // not at the screen all the time: stop the countdown, answer later
    Choice {
      id: waitButton
      anchors.left: parent.left
      anchors.verticalCenter: parent.verticalCenter
      visible: !card.held
      text: "\u{F03E4}  " + strings.t("prompt.wait")       // md-pause
      tint: card.tone
      big: true
      onActivated: if (card.prompt) card.link.hold(card.prompt.id)
    }
    Label {
      anchors.left: waitButton.visible ? waitButton.right : parent.left
      anchors.leftMargin: waitButton.visible ? Style.space(8) : 0
      anchors.right: buttons.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      wrapMode: Text.Wrap
      maximumLineCount: 3
      text: !(card.link.connected || card.link.fixture !== "") ? strings.t("prompt.disconnected")
            : card.held ? strings.t("prompt.heldHint") : ""
      color: card.link.connected || card.link.fixture !== "" ? card.dim : Commons.Color.urgent
      font.pixelSize: Style.font.caption
    }

    Row {
      id: buttons
      anchors.right: parent.right
      spacing: Style.space(8)
      Choice {
        text: strings.t("prompt.deny")
        tint: Commons.Color.urgent
        big: true
        onActivated: card.decide("deny")
      }
      Choice {
        text: strings.t("prompt.allow")
        tint: Commons.Color.accent
        big: true
        strong: true
        onActivated: card.decide("allow")
      }
    }
  }

  // A selectable or pressable rounded label.
  component Choice: Rectangle {
    id: choice
    property string text: ""
    property color tint: Commons.Color.accent
    property bool selected: false
    property bool strong: false
    property bool big: false
    signal activated()

    implicitWidth: choiceText.implicitWidth + Style.space(big ? 28 : 16)
    implicitHeight: choiceText.implicitHeight + Style.space(big ? 12 : 6)
    width: implicitWidth
    height: implicitHeight
    radius: Style.space(4)
    color: strong ? Util.alpha(tint, mouse.containsMouse ? 0.32 : 0.22)
         : selected ? Util.alpha(tint, 0.16)
         : mouse.containsMouse ? Util.alpha(tint, 0.08) : "transparent"
    border.width: 1
    border.color: selected || strong || mouse.containsMouse ? Util.alpha(tint, 0.8) : Util.alpha(card.fg, 0.16)
    Behavior on color { ColorAnimation { duration: Style.duration(120) } }

    Label {
      id: choiceText
      anchors.centerIn: parent
      text: choice.text
      color: choice.selected || choice.strong || choice.big ? choice.tint : card.fg
      font.pixelSize: choice.big ? Style.font.body : Style.font.caption
      font.bold: choice.selected || choice.big
      elide: Text.ElideNone
    }
    MouseArea {
      id: mouse
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: choice.activated()
    }
  }
}

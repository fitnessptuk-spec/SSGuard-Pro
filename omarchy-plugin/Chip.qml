import QtQuick
import qs.Commons
import qs.Commons as Commons

// A small rounded tag: a country code, "no package", "trusted", a level.
Rectangle {
  id: chip
  property string text: ""
  property color tint: Commons.Color.accent
  property bool strong: false
  property real fontSize: Style.font.caption
  // longer text is cut with "…" so the chip never runs past its column; < 0: no limit
  property real maxWidth: -1

  implicitWidth: chipText.implicitWidth + Style.space(12)
  implicitHeight: chipText.implicitHeight + Style.space(3)
  width: maxWidth >= 0 ? Math.min(implicitWidth, maxWidth) : implicitWidth
  height: implicitHeight
  radius: Style.space(3)
  color: Util.alpha(tint, strong ? 0.22 : 0.12)
  border.width: strong ? 1 : 0
  border.color: Util.alpha(tint, 0.7)
  visible: text !== ""

  Label {
    id: chipText
    anchors.centerIn: parent
    width: Math.min(implicitWidth, chip.width - Style.space(12))
    text: chip.text
    color: chip.tint
    font.pixelSize: chip.fontSize
    font.bold: true
    font.letterSpacing: 0.6
    elide: Text.ElideRight
  }
}

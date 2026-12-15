import QtQuick
import qs.Commons
import qs.Commons as Commons

// One "label  value" line of the inspector. Hidden when there is no value.
Item {
  id: field
  property string label: ""
  property string value: ""
  property color valueColor: Commons.Color.popups.text
  property int labelWidth: Style.space(78)
  property int lines: 1
  property bool mono: false

  width: parent ? parent.width : 0
  implicitHeight: Math.max(labelText.implicitHeight, valueText.implicitHeight)
  visible: value !== ""

  Label {
    id: labelText
    width: field.labelWidth
    text: field.label
    color: Util.alpha(Commons.Color.popups.text, 0.5)
    font.pixelSize: Style.font.caption
    font.letterSpacing: 0.6
    topPadding: Math.max(0, (valueText.font.pixelSize - font.pixelSize) / 2)
  }
  Label {
    id: valueText
    anchors.left: labelText.right
    anchors.right: parent.right
    text: field.value
    color: field.valueColor
    wrapMode: field.lines > 1 ? Text.Wrap : Text.NoWrap
    maximumLineCount: field.lines
    font.pixelSize: field.mono ? Style.font.caption : Style.font.bodySmall
  }
}

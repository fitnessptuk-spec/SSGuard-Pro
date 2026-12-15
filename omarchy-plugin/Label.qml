import QtQuick
import qs.Commons
import qs.Commons as Commons

// Plugin text: always PlainText, because much of what SSGuard Pro shows (process
// names, reasons) comes from the programs being watched.
Text {
  textFormat: Text.PlainText
  font.family: Style.font.family
  font.pixelSize: Style.font.bodySmall
  color: Commons.Color.popups.text
  elide: Text.ElideRight
}

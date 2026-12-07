' M saeed Network - فتح اللوحة (ويشغّل السيرفر لو مش شغال)
Set sh = CreateObject("WScript.Shell")
dir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
Function IsUp()
  On Error Resume Next
  Set x = CreateObject("MSXML2.ServerXMLHTTP")
  x.setTimeouts 1500, 1500, 1500, 1500
  x.Open "GET", "http://127.0.0.1:8080/api/license", False
  x.Send
  IsUp = (Err.Number = 0 And x.Status = 200)
End Function
If Not IsUp() Then
  sh.Run "wscript.exe """ & dir & "\launcher.vbs""", 0, False
  For i = 1 To 20
    WScript.Sleep 1000
    If IsUp() Then Exit For
  Next
End If
sh.Run "http://localhost:8080"

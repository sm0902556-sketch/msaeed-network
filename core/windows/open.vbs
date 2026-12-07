' M saeed Core - فتح البرنامج (ويشغّله لو مش شغال)
Set sh = CreateObject("WScript.Shell")
dir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
Function IsUp()
  On Error Resume Next
  Set x = CreateObject("MSXML2.ServerXMLHTTP")
  x.setTimeouts 1500, 1500, 1500, 1500
  x.Open "GET", "http://127.0.0.1:8585/api/hello", False
  x.Send
  IsUp = (Err.Number = 0 And x.Status = 200)
End Function
If Not IsUp() Then
  sh.Run "wscript.exe """ & dir & "\launcher.vbs""", 0, False
  For i = 1 To 30
    WScript.Sleep 1000
    If IsUp() Then Exit For
  Next
End If
sh.Run "http://localhost:8585"

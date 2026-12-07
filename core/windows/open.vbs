' M saeed Core - فتح البرنامج في كروم (ويشغّله لو مش شغال) — المبرمج محمد سعيد 01123840671
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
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
url = "http://localhost:8585"
chrome = ""
For Each p In Array(sh.ExpandEnvironmentStrings("%ProgramFiles%") & "\Google\Chrome\Application\chrome.exe", sh.ExpandEnvironmentStrings("%ProgramFiles(x86)%") & "\Google\Chrome\Application\chrome.exe", sh.ExpandEnvironmentStrings("%LocalAppData%") & "\Google\Chrome\Application\chrome.exe")
  If chrome = "" And fso.FileExists(p) Then chrome = p
Next
If chrome <> "" Then
  sh.Run """" & chrome & """ --app=" & url & " --autoplay-policy=no-user-gesture-required", 1, False
Else
  sh.Run url
End If

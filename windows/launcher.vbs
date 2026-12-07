' M saeed Network - تشغيل السيرفر في الخلفية (المبرمج محمد سعيد 01123840671)
Set sh = CreateObject("WScript.Shell")
dir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = dir
Do
  code = sh.Run("""" & dir & "\runtime\msaeed-network.exe"" """ & dir & "\server.js""", 0, True)
  If code = 3 Then WScript.Quit
  WScript.Sleep 3000
Loop

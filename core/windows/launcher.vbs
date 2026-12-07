' M saeed Core - تشغيل البرنامج في الخلفية (المبرمج محمد سعيد 01123840671)
' لو البرنامج قفل (بعد تحديث أو استرجاع باك أب) بيرجّعه تاني لوحده
Set sh = CreateObject("WScript.Shell")
dir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = dir
sh.Environment("PROCESS")("MSC_LAUNCHER") = "1"
Do
  code = sh.Run("""" & dir & "\runtime\msaeed-core.exe"" """ & dir & "\server.js""", 0, True)
  If code = 3 Then WScript.Quit
  WScript.Sleep 3000
Loop

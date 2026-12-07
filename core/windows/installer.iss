; M saeed Core — ملف التسطيب — المبرمج محمد سعيد 01123840671
#ifndef MyVer
  #define MyVer "1.0.0"
#endif
[Setup]
AppId={{3B1F7C20-9D44-4E8B-A6C1-MSAEEDCORE01}
AppName=M saeed Core
AppVersion={#MyVer}
AppPublisher=M saeed - 01123840671
AppPublisherURL=https://wa.me/201123840671
DefaultDirName={sd}\MSaeedCore
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=MSaeed-Core-Setup-{#MyVer}
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no

[Dirs]
Name: "{app}"; Permissions: users-modify
Name: "{app}\data"; Permissions: users-modify; Flags: uninsneveruninstall

[Files]
Source: "..\stage\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion; Permissions: users-modify
Source: "launcher.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "open.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autodesktop}\M saeed Core"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; IconFilename: "{app}\icon.ico"
Name: "{autoprograms}\M saeed Core"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; IconFilename: "{app}\icon.ico"
Name: "{commonstartup}\M saeed Core"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\launcher.vbs"""; IconFilename: "{app}\icon.ico"

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""M saeed Core"""; Flags: runhidden; StatusMsg: "Firewall..."
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""M saeed Core"" dir=in action=allow protocol=TCP localport=8585"; Flags: runhidden
Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; Description: "Open M saeed Core"; Flags: postinstall nowait shellexec runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM msaeed-core.exe"; Flags: runhidden; RunOnceId: "kill"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""M saeed Core"""; Flags: runhidden; RunOnceId: "fw"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var R: Integer;
begin
  if CurStep = ssInstall then
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM msaeed-core.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
end;

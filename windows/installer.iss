; M saeed Network — ملف التسطيب — المبرمج محمد سعيد 01123840671
#ifndef MyVer
  #define MyVer "1.0.0"
#endif
[Setup]
AppId={{8E6C1B52-5A1D-4C55-9B7E-MSAEEDNET01}
AppName=M saeed Network
AppVersion={#MyVer}
AppPublisher=M saeed - 01123840671
AppPublisherURL=https://wa.me/201123840671
DefaultDirName={sd}\MSaeedNetwork
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=MSaeed-Network-Setup-{#MyVer}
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
Name: "{autodesktop}\M saeed Network"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; IconFilename: "{app}\icon.ico"
Name: "{autoprograms}\M saeed Network"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; IconFilename: "{app}\icon.ico"
Name: "{commonstartup}\M saeed Network"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\launcher.vbs"""; IconFilename: "{app}\icon.ico"

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""M saeed Network"""; Flags: runhidden; StatusMsg: "Firewall..."
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""M saeed Network"" dir=in action=allow protocol=TCP localport=8080"; Flags: runhidden
Filename: "{sys}\wscript.exe"; Parameters: """{app}\open.vbs"""; Description: "Open M saeed Network"; Flags: postinstall nowait shellexec runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM wscript.exe"; Flags: runhidden; RunOnceId: "killvbs"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM msaeed-network.exe"; Flags: runhidden; RunOnceId: "kill"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""M saeed Network"""; Flags: runhidden; RunOnceId: "fw"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var R: Integer;
begin
  if CurStep = ssInstall then
  begin
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM wscript.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM msaeed-network.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  end;
end;

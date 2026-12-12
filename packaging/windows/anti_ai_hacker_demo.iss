; Inno Setup 6 — Anti AI Hacker Demo installer
; Wraps the PyInstaller one-file EXE with a standard Windows Setup.exe
; (progress bar, Start Menu, Add/Remove Programs). Double-click to install.

#define MyAppName "Anti AI Hacker Demo"
#define MyAppVersion "0.1.28"
#define MyAppPublisher "Anti AI Hacker"
#define MyAppExeName "AntiAIHacker-Demo.exe"
#define MyAppId "{{A7C3E1F0-9B42-4D8E-A1C5-2F8D6E0B4A19}"
#ifndef DistDir
  #define DistDir "..\..\dist"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\AntiAIHackerDemo
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#OutputDir}
OutputBaseFilename=AntiAIHacker-Demo-Setup
SetupIconFile=AntiAIHacker.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
CloseApplicationsFilter=AntiAIHacker*.exe
RestartApplications=no
DirExistsWarning=no
UsedUserAreasWarning=no
InfoBeforeFile=
; Progress bar is the standard Inno Setup install page (StatusMsg + gauge).

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WelcomeLabel2=This will install [name/ver] on your computer.%n%nSetup places the Demo tray app (Live Threat Monitor + 7-day trial) under Start Menu. No PowerShell script is required.%n%nDefault folder:%n%LOCALAPPDATA%\Programs\AntiAIHackerDemo\%nApp data / consent:%n%LOCALAPPDATA%\AntiAIHacker\
FinishedLabel=Setup finished installing [name].%n%nThe app runs in the system tray (not a full-screen window). Use Start Menu → Anti AI Hacker Demo, or Launch below, then Open Status… from the tray icon. In-app updates replace the installed EXE in place — you do not need to re-run Setup.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#DistDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "AntiAIHacker.ico"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\AntiAIHacker.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\AntiAIHacker.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
var
  MissConsentPage: TInputOptionWizardPage;

function AppDataDir: string;
begin
  Result := ExpandConstant('{localappdata}\AntiAIHacker');
end;

function ExistingMissConsentDecision: string;
var
  Path: string;
  Content: AnsiString;
begin
  Result := '';
  Path := AppDataDir + '\miss_consent.json';
  if FileExists(Path) and LoadStringFromFile(Path, Content) then
  begin
    if Pos('"decision": "approved"', Content) > 0 then
      Result := 'approved'
    else if Pos('"decision": "denied"', Content) > 0 then
      Result := 'denied';
  end;
end;

procedure InitializeWizard;
var
  Existing: string;
begin
  MissConsentPage := CreateInputOptionPage(
    wpSelectTasks,
    'Research sharing for miss reports',
    'One-time choice during Setup (does not block install)',
    'Anti AI Hacker is reactionary: Live Threat Monitor watches host signals ' +
    'and surfaces Status; quarantine/delete only after you confirm (never silent).' + #13#10#13#10 +
    'Miss / FP / FN reports may be sent to the research bot for analysis ' +
    'and detection fixes (major = out-of-cycle build; minor = 2 PM Pacific).' + #13#10#13#10 +
    'Approve = automatic research handoff for future reports.' + #13#10 +
    'Deny = keep reports on this PC only (local log; never send).' + #13#10 +
    'Denying does NOT block install or using Anti AI Hacker.' + #13#10#13#10 +
    'Re-running Setup keeps your previous choice selected when one already exists.',
    True, False);
  MissConsentPage.Add('Approve — share miss reports for research');
  MissConsentPage.Add('Deny — keep miss reports local only');
  Existing := ExistingMissConsentDecision;
  if Existing = 'approved' then
  begin
    MissConsentPage.Values[0] := True;
    MissConsentPage.Values[1] := False;
  end
  else
  begin
    { Fresh install (or prior deny): default Deny. }
    MissConsentPage.Values[0] := False;
    MissConsentPage.Values[1] := True;
  end;
end;

procedure WriteMissConsent(const Decision: string);
var
  Path, Json, DecidedAt: string;
begin
  ForceDirectories(AppDataDir);
  Path := AppDataDir + '\miss_consent.json';
  DecidedAt := GetDateTimeString('yyyy-mm-dd"T"hh:nn:ss', '-', ':') + 'Z';
  Json :=
    '{' + #13#10 +
    '  "schema_version": 1,' + #13#10 +
    '  "decision": "' + Decision + '",' + #13#10 +
    '  "decided_at": "' + DecidedAt + '",' + #13#10 +
    '  "prompt_version": 2,' + #13#10 +
    '  "source": "AntiAIHacker-Demo-Setup.exe"' + #13#10 +
    '}';
  SaveStringToFile(Path, Json, False);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Decision: string;
begin
  if CurStep = ssPostInstall then
  begin
    if MissConsentPage.Values[0] then
      Decision := 'approved'
    else
      Decision := 'denied';
    WriteMissConsent(Decision);
    ForceDirectories(ExpandConstant('{app}'));
  end;
end;

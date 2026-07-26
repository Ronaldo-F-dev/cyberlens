; Inno Setup script for the CyberLens Windows installer.
;
; Expects the PyInstaller-frozen cyberlens.exe (see packaging/pyinstaller/cyberlens.spec)
; to already exist at packaging\windows\input\cyberlens.exe before compiling — the CI
; workflow (.github/workflows/release.yml) builds it first and copies it there.
;
; Compile with: iscc packaging\windows\installer.iss
; (CyberLensVersion is passed in via /DCyberLensVersion=x.y.z; defaults below if omitted.)

#ifndef CyberLensVersion
  #define CyberLensVersion "0.1.0"
#endif

[Setup]
AppId={{B6B6E1D6-6C2B-4B7B-9C5B-CYBERLENS0001}
AppName=CyberLens
AppVersion={#CyberLensVersion}
AppPublisher=CyberLens Project
DefaultDirName={autopf}\CyberLens
UninstallDisplayIcon={app}\cyberlens.exe
DisableProgramGroupPage=yes
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\dist
OutputBaseFilename=cyberlens-{#CyberLensVersion}-setup
SetupIconFile=..\icon\cyberlens.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
DisableWelcomePage=no
DisableFinishedPage=no

[Tasks]
Name: "addtopath"; Description: "Add CyberLens to PATH (recommended — lets you run 'cyberlens' from any terminal)"; Flags: checkedonce

[Files]
Source: "input\cyberlens.exe"; DestDir: "{app}"; Flags: ignoreversion

[Code]
const
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

procedure EnvAddPath(Path: string);
var
  Paths: string;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvironmentKey, 'Path', Paths) then
    Paths := '';
  if Paths = '' then
    Paths := Path
  else if Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';') = 0 then
    Paths := Paths + ';' + Path;
  RegWriteStringValue(HKEY_LOCAL_MACHINE, EnvironmentKey, 'Path', Paths);
end;

procedure EnvRemovePath(Path: string);
var
  Paths: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvironmentKey, 'Path', Paths) then
    exit;
  P := Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';');
  if P > 0 then begin
    if P > 1 then P := P - 1;
    Delete(Paths, P, Length(Path) + 1);
    RegWriteStringValue(HKEY_LOCAL_MACHINE, EnvironmentKey, 'Path', Paths);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    EnvAddPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    EnvRemovePath(ExpandConstant('{app}'));
end;

[Messages]
FinishedLabel=Setup has finished installing CyberLens on your computer.%n%nIf you didn't check "Add to PATH", or PATH changes don't take effect until you open a new terminal, add it manually:%n1. Search "Environment Variables" in the Start menu.%n2. Edit the "Path" variable (System variables).%n3. Add: {app}%n%nThen open a NEW terminal window and run: cyberlens --help%n%nBefore your first scan using storage/clickjacking/xss, also run: cyberlens install-browsers

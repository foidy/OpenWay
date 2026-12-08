#ifndef MyAppVersion
#define MyAppVersion "1.0.0"
#endif

#ifndef MyOutputDir
#define MyOutputDir "dist"
#endif

#define MyAppId "openway"
#define MyAppName "Foidy OpenWay"
#define MyAppPublisher "Foidy Technologies"
#define MyAppURL "https://github.com/foidy/OpenWay"
#define MyAppExeName "FoidyOpenWay.exe"
#define MyServiceName "FoidyOpenWayService"

[Setup]
; Уникальный GUID приложения (сохранять неизменным между версиями для корректных обновлений)
AppId={{A7C4E912-3B5D-4F81-9E20-6D4B8C1F5A33}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableWelcomePage=no
DisableProgramGroupPage=yes

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

AppMutex=FoidyOpenWay_Rust_SingleInstance
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no

PrivilegesRequired=admin

ShowLanguageDialog=no
LanguageDetectionMethod=uilanguage

OutputDir={#MyOutputDir}
OutputBaseFilename=FoidyOpenWay_Setup
SetupIconFile=icons\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoVersion={#MyAppVersion}
VersionInfoCopyright=Copyright © 2026 {#MyAppPublisher}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"; LicenseFile: "installer_license_ru.txt"
Name: "english"; MessagesFile: "compiler:Default.isl"; LicenseFile: "installer_license_en.txt"

[CustomMessages]
english.CreateStartMenuIcon=Add shortcut to Start Menu
russian.CreateStartMenuIcon=Создать ярлык в меню «Пуск»

[Tasks]
Name: "startmenuicon"; Description: "{cm:CreateStartMenuIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[InstallDelete]
Type: filesandordirs; Name: "{autoprograms}\{#MyAppName}"

[Files]
Source: "{#MyOutputDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "icons\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "NOTICE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\FoidyTechnologies\Apps\{#MyAppId}"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\FoidyTechnologies\Apps\{#MyAppId}"; ValueType: string; ValueName: "Exe"; ValueData: "{#MyAppExeName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\FoidyTechnologies\Apps\{#MyAppId}"; ValueType: string; ValueName: "Version"; ValueData: "{#MyAppVersion}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\FoidyTechnologies\Apps\{#MyAppId}"; ValueType: string; ValueName: "Uninstaller"; ValueData: "{uninstallexe}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\FoidyTechnologies\Apps\{#MyAppId}"; ValueType: string; ValueName: "InstallerType"; ValueData: "inno"; Flags: uninsdeletekey

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-service"; Flags: runhidden waituntilterminated
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""FoidyOpenWayAutostart"""; Flags: runhidden
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall runasoriginaluser skipifsilent
Filename: "{app}\{#MyAppExeName}"; Parameters: "--updated"; Flags: nowait runasoriginaluser skipifnotsilent; Check: ShouldAutoRelaunch

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallOpenWayService"
Filename: "reg.exe"; Parameters: "delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v ""{#MyAppName}"" /f"; Flags: runhidden; RunOnceId: "RemoveOpenWayRunKey"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""FoidyOpenWayAutostart"""; Flags: runhidden; RunOnceId: "RemoveOpenWayAutostartTask"

[Code]
const
  SW_RESTORE_WIN = 9;
  HWND_TOPMOST = -1;
  HWND_NOTOPMOST = -2;
  SWP_NOSIZE = $0001;
  SWP_NOMOVE = $0002;
  SWP_SHOWWINDOW = $0040;
  ASFW_ANY = $FFFFFFFF;

var
  WizardForegroundApplied: Boolean;

function AllowSetForegroundWindow(dwProcessId: DWORD): BOOL;
  external 'AllowSetForegroundWindow@user32.dll stdcall';
function SetForegroundWindow(hWnd: HWND): BOOL;
  external 'SetForegroundWindow@user32.dll stdcall';
function GetForegroundWindow(): HWND;
  external 'GetForegroundWindow@user32.dll stdcall';
function GetWindowThreadProcessId(hWnd: HWND; lpdwProcessId: Integer): DWORD;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function GetCurrentThreadId(): DWORD;
  external 'GetCurrentThreadId@kernel32.dll stdcall';
function AttachThreadInput(idAttach, idAttachTo: DWORD; fAttach: BOOL): BOOL;
  external 'AttachThreadInput@user32.dll stdcall';
function ShowWindow(hWnd: HWND; nCmdShow: Integer): BOOL;
  external 'ShowWindow@user32.dll stdcall';
function BringWindowToTop(hWnd: HWND): BOOL;
  external 'BringWindowToTop@user32.dll stdcall';
function SetWindowPos(hWnd: HWND; hWndInsertAfter: Integer; X, Y, cx, cy: Integer; uFlags: UINT): BOOL;
  external 'SetWindowPos@user32.dll stdcall';

procedure ForceWindowAboveAll(FormHandle: HWND);
var
  FgHwnd: HWND;
  FgThread: DWORD;
  CurThread: DWORD;
  Attached: Boolean;
begin
  if FormHandle = 0 then
    Exit;

  AllowSetForegroundWindow(ASFW_ANY);
  ShowWindow(FormHandle, SW_RESTORE_WIN);
  ShowWindow(FormHandle, SW_SHOWNORMAL);

  // Импульс HWND_TOPMOST -> HWND_NOTOPMOST + AttachThreadInput гарантированно поднимает окно поверх всех остальных в Windows 10/11
  SetWindowPos(FormHandle, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);

  FgHwnd := GetForegroundWindow();
  CurThread := GetCurrentThreadId();
  FgThread := 0;
  Attached := False;
  if FgHwnd <> 0 then
    FgThread := GetWindowThreadProcessId(FgHwnd, 0);
  if (FgThread <> 0) and (FgThread <> CurThread) then
    Attached := AttachThreadInput(CurThread, FgThread, True);

  BringWindowToTop(FormHandle);
  SetForegroundWindow(FormHandle);

  if Attached then
    AttachThreadInput(CurThread, FgThread, False);

  SetWindowPos(FormHandle, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);
end;

procedure WizardFormShow(Sender: TObject);
begin
  if not WizardSilent then
  begin
    WizardForm.BringToFront;
    ForceWindowAboveAll(WizardForm.Handle);
    WizardForegroundApplied := True;
  end;
end;

procedure UninstallFormShow(Sender: TObject);
begin
  if not UninstallSilent then
  begin
    UninstallProgressForm.BringToFront;
    ForceWindowAboveAll(UninstallProgressForm.Handle);
  end;
end;

function InitializeSetup(): Boolean;
begin
  AllowSetForegroundWindow(ASFW_ANY);
  WizardForegroundApplied := False;
  Result := True;
end;

function InitializeUninstall(): Boolean;
begin
  AllowSetForegroundWindow(ASFW_ANY);
  Result := True;
end;

procedure InitializeWizard();
begin
  if not WizardSilent then
  begin
    WizardForm.OnShow := @WizardFormShow;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (not WizardSilent) and (not WizardForegroundApplied) then
  begin
    WizardForm.BringToFront;
    ForceWindowAboveAll(WizardForm.Handle);
    WizardForegroundApplied := True;
  end;
end;

procedure InitializeUninstallProgressForm();
begin
  if not UninstallSilent then
  begin
    UninstallProgressForm.OnShow := @UninstallFormShow;
    UninstallProgressForm.BringToFront;
    ForceWindowAboveAll(UninstallProgressForm.Handle);
  end;
end;

function ShouldAutoRelaunch: Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;

procedure StopOpenWayServiceIfRunning();
var
  ResultCode: Integer;
begin
  // Останавливаем фоновую службу FoidyOpenWayService, чтобы разблокировать FoidyOpenWay.exe перед обновлением/удалением
  if Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    if ResultCode = 0 then
    begin
      Sleep(1200);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Retries: Integer;
  ResultCode: Integer;
begin
  Result := '';
  StopOpenWayServiceIfRunning();

  if WizardSilent then
  begin
    Retries := 0;
    while CheckForMutexes('FoidyOpenWay_Rust_SingleInstance') and (Retries < 25) do
    begin
      Sleep(200);
      Retries := Retries + 1;
    end;
    if CheckForMutexes('FoidyOpenWay_Rust_SingleInstance') then
    begin
      Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(400);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopOpenWayServiceIfRunning();
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(300);
  end;
end;

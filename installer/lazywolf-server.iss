; Three independently owned roles. Only the two machine roles elevate.
#define MyAppName "LazyWolf"
#define MyAppPublisher "懒狼 LazyWolf · 龙"
#ifdef HostBootstrap
  #ifndef LazyWolfSignWindows
    #error The host-only installer requires Windows signing
  #endif
  #define RelayHash ""
  #define ClientHash ""
  #define DesktopVersion "0.0.0"
#else
  #ifndef SourceDesktopExe
    #error Build this installer using build.ps1 -Target installer
  #endif
  #define RelayHash GetSHA256OfFile(SourceRelayExe)
  #define ClientHash GetSHA256OfFile(SourceDesktopExe)
#endif
#ifndef SetupIPOrigin
  #define SetupIPOrigin ""
#endif
#define RelayFile "lazywolf-relay.exe"
#define HostHash GetSHA256OfFile(SourceExe)
#define HostFile "lazywolf.exe"
#define ClientFile "lazywolf-desktop.exe"

[Setup]
#ifdef LazyWolfSignWindows
SignTool=LazyWolfPublisher
SignedUninstaller=yes
#endif
AppId={code:RoleId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppCopyright=© 2026 龙
DefaultDirName={code:RoleDir}
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableWelcomePage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
UsePreviousPrivileges=no
UsePreviousLanguage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
#ifdef HostBootstrap
OutputBaseFilename=LazyWolf-Setup-Host-{#MyAppVersion}
#else
OutputBaseFilename=LazyWolf-Setup-{#MyAppVersion}
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern windows11
SetupIconFile=assets\lazywolf.ico
WizardImageFile=assets\wizard-panel.png
WizardSmallImageFile=assets\wizard-small.png
WizardImageBackColor=#17171A
UninstallDisplayName={code:RoleTitle}
UninstallDisplayIcon={app}\{code:RoleFile}
CloseApplications=no
RestartIfNeededByRun=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
SetupAppTitle=懒狼安装
SetupWindowTitle=懒狼安装 {#MyAppName} {#MyAppVersion}
UninstallAppTitle=懒狼卸载
UninstallAppFullTitle=懒狼卸载 %1
ButtonBack=< 上一步(&B)
ButtonNext=下一步(&N) >
ButtonInstall=安装(&I)
ButtonOK=确定
ButtonCancel=取消
ButtonYes=是(&Y)
ButtonNo=否(&N)
ButtonFinish=完成(&F)
ButtonBrowse=浏览(&R)...
ButtonWizardBrowse=浏览(&R)...
ButtonNewFolder=新建文件夹(&M)
ClickNext=
ClickFinish=点击“完成”退出安装程序。
SelectDirBrowseLabel=若要更换文件夹，点“浏览”。
WelcomeLabel1=欢迎安装懒狼
WelcomeLabel2=安装程序会把懒狼装到这台电脑上。
WizardSelectDir=选择安装位置
SelectDirDesc=懒狼要装到哪里？
SelectDirLabel3=程序将安装到下面的文件夹：
WizardReady=准备安装
ReadyLabel1=可以开始安装懒狼了。
ReadyLabel2a=点“安装”继续。
ReadyLabel2b=点“安装”继续。
WizardPreparing=正在准备
WizardInstalling=正在安装
FinishedHeadingLabel=安装完成
FinishedLabelNoIcons=懒狼已经装好。
FinishedLabel=懒狼已经装好。
StatusExtractFiles=正在写入文件...
StatusCreateDirs=正在创建文件夹...
StatusCreateIcons=正在创建快捷方式...
StatusCreateIniEntries=正在写入配置...
StatusRunProgram=正在完成安装...
StatusRollback=正在撤销更改...
StatusUninstalling=正在卸载...
ConfirmUninstall=确定要从这台电脑卸载 %1 吗？
UninstalledAll=%1 已从这台电脑卸载。
ExitSetupTitle=退出安装
ExitSetupMessage=安装尚未完成。现在退出的话，懒狼还没有装好。%n%n可以稍后再运行安装程序。%n%n确定退出吗？
ErrorTitle=错误
DiskSpaceMBLabel=至少需要 [mb] MB 可用磁盘空间。
ReadyMemoDir=安装位置：
ConfirmTitle=确认
SetupFileCorrupt=安装包文件已损坏，请重新获取安装包。
SetupFileCorruptOrWrongVer=安装包文件已损坏，或与当前 Windows 版本不兼容。请重新获取安装包。

[Files]
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
; Preflight uses the bundled helper, never an unknown executable found on disk.
Source: "{#SourceExe}"; DestName: "lw-preflight.exe"; Flags: dontcopy
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "{#HostFile}"; Flags: ignoreversion; Check: IsHost
#ifndef HostBootstrap
Source: "{#SourceDesktopExe}"; DestName: "lw-role-check.exe"; Flags: dontcopy
Source: "{#SourceDesktopExe}"; DestDir: "{app}"; DestName: "{#ClientFile}"; Flags: ignoreversion; Check: IsJoin

Source: "{#SourceRelayExe}"; DestName: "lw-relay-check.exe"; Flags: dontcopy
Source: "{#SourceRelayExe}"; DestDir: "{app}"; DestName: "{#RelayFile}"; Flags: ignoreversion; Check: IsRelay
#endif

[Registry]
Root: HKA; Subkey: "Software\LazyWolf\Setup\{code:RoleKey}"; ValueType: string; ValueName: "Path"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\LazyWolf\Setup\{code:RoleKey}"; ValueType: string; ValueName: "FileHash"; ValueData: "{code:RoleHash}"
Root: HKA; Subkey: "Software\LazyWolf\Setup\{code:RoleKey}"; ValueType: string; ValueName: "Version"; ValueData: "{#MyAppVersion}"

[Icons]
Name: "{commonprograms}\懒狼管理"; Filename: "https://127.0.0.1:7660/"; Check: IsHost
#ifndef HostBootstrap
Name: "{userprograms}\懒狼"; Filename: "{app}\{#ClientFile}"; Check: IsJoin
Name: "{commonprograms}\懒狼中继"; Filename: "{app}\{#RelayFile}"; Parameters: "manage"; Check: IsRelay
#endif

[Run]
#ifndef HostBootstrap
Filename: "{app}\{#RelayFile}"; Parameters: "manage"; Description: "打开中继管理"; Flags: postinstall nowait skipifsilent runascurrentuser; Check: CanOpenRelay
Filename: "{app}\{#ClientFile}"; Description: "打开懒狼"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: CanLaunchDesktop
#endif
Filename: "https://127.0.0.1:7660/"; Description: "打开管理页面"; Flags: postinstall shellexec nowait skipifsilent runasoriginaluser; Check: CanOpenConsole

[Code]
const
  AttrDirectory = $10;
  AttrReparse = $400;
  HostId = '{6B38420C-354B-4AEB-B127-4925F4603862}';
  RelayId = '{E88160F0-3522-4A6F-8A81-225A4376F123}';
  JoinId = '{E60F5590-C264-4EAD-B64E-F67528FCF323}';
  { SHA-256 of the empty record left by a first failed desktop update
    through 0.1.25. An arbitrary empty-looking JSON object is not equivalent. }
  LegacyEmptyJournal = '4c8673a560467bb45e141326f08e6a2ed0f65effa4a22a5d7d7ad434182bb752';
  SetupKey = 'Software\LazyWolf\Setup\';
var
  NewHost, Started, Extracted, RetryStart: Boolean;
  LockHandle: THandle;
  InstallProblem, SelectedRole, RelayArgs, PreviousRelay, PreviousVersion, RelayBackup: String;
  RelayPage: TInputQueryWizardPage;
  Advanced: TNewCheckBox;
  NewRelay, StartRelay, RestartOnAbort, LaunchMachine: Boolean;
  Picker: TSetupForm;
  JoinButton, HostButton, RelayButton, DetectButton, CancelChoice, PublicButton, DetailsButton: TNewButton;
  ModeButton: TNewButton;
  PickerTitle, AddressLine, RoleAdvice, RelayFeedback, PublicLine: TNewStaticText;
  RepairMode: Boolean;
  DesktopRole, HomeRole, EmbeddedRole, IndependentRole: String;
  ClientState, HostState, RelayState, IPKind, LocalIP, CurrentRouteIP, AutoRelayHost: String;
  LocalAddresses: TArrayOfString;
#if SetupIPOrigin != ""
  ReachLines: TArrayOfString;
  ReachError, ReachReadySeen, ReachContinued: Boolean;
#endif

function SetSetupEnv(Name, Value: String): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';
function UnsetSetupEnv(Name: String; NullValue: THandle): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';
function SetupEnvSize(Name: String; NullBuffer: THandle; Size: LongWord): LongWord;
  external 'GetEnvironmentVariableW@kernel32.dll stdcall';

function MoveImage(FromName, ToName: String; Flags: LongWord): Boolean;
  external 'MoveFileExW@kernel32.dll stdcall';

function FileAttrs(Name: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function OpenExclusive(Name: String; Access, ShareMode: LongWord; Security: THandle;
  Creation, Flags: LongWord; Template: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function CloseExclusive(H: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';
#if SetupIPOrigin != ""
function OpenReachEvent(Access, InheritHandle: LongWord; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SignalReachEvent(H: THandle): LongWord;
  external 'SetEvent@kernel32.dll stdcall';
#endif

function HasSwitch(Name: String): Boolean;
var I: Integer;
begin
  Result := True;
  for I := 1 to ParamCount do if CompareText(ParamStr(I), Name) = 0 then Exit;
  Result := False;
end;

function ValidRelayHost(S: String; var LocalOnly: Boolean): Boolean; forward;

function ValidDisplayIP(S: String): Boolean;
var
  I: Integer;
  LocalOnly: Boolean;
begin
  Result := False;
  if (Length(S) < 7) or (Length(S) > 15) then Exit;
  for I := 1 to Length(S) do if Pos(S[I], '0123456789.') = 0 then Exit;
  Result := ValidRelayHost(S, LocalOnly) and (Pos('127.', S) <> 1) and
    (Pos('169.254.', S) <> 1);
end;

{ Only commit a complete list. No adapter names or untrusted text enter the dialog. }
function ReadLocalAddresses(Preferred, Addresses: String): Boolean;
var
  I, N, Separator: Integer;
  Item: String;
  Items: TArrayOfString;
  Found: Boolean;
begin
  Result := False;
  if Addresses = '-' then
  begin
    Result := Preferred = '-';
    Exit;
  end;
  if (Addresses = '') or (Length(Addresses) > 511) then Exit;
  Found := Preferred = '-';
  Addresses := Addresses + ',';
  while Addresses <> '' do
  begin
    N := GetArrayLength(Items);
    if N >= 32 then Exit;
    Separator := Pos(',', Addresses);
    Item := Copy(Addresses, 1, Separator - 1);
    Delete(Addresses, 1, Separator);
    if not ValidDisplayIP(Item) then Exit;
    for I := 0 to N - 1 do if Items[I] = Item then Exit;
    if Item = Preferred then Found := True;
    SetArrayLength(Items, N + 1);
    Items[N] := Item;
  end;
  if not Found then Exit;
  LocalAddresses := Items;
  if Preferred <> '-' then LocalIP := Preferred;
  Result := True;
end;

{ Read-only setup hints. Only use the bundled, hash-checked image, never
  an image on PATH or a path taken from a registration. Do not log IPs. }
function InspectSetup: Boolean;
var
  Helper: String;
  RC: Integer;
  Output: TExecOutput;
begin
  Result := False;
  ClientState := 'unknown';
  HostState := 'unknown';
  RelayState := 'unknown';
  IPKind := 'unknown';
  LocalIP := '';
  CurrentRouteIP := '';
  SetArrayLength(LocalAddresses, 0);
  try
    Helper := ExpandConstant('{tmp}\lw-preflight.exe');
    if not FileExists(Helper) then ExtractTemporaryFile('lw-preflight.exe');
    if CompareText(GetSHA256OfFile(Helper), '{#HostHash}') <> 0 then Exit;
    if not ExecAndCaptureOutput(Helper, 'service setup-info', ExpandConstant('{tmp}'),
      SW_HIDE, ewWaitUntilTerminated, RC, Output) then Exit;
    if (RC <> 0) or Output.Error or (GetArrayLength(Output.StdOut) <> 7) then Exit;
    if Output.StdOut[0] <> 'LW2' then Exit;
    if not ReadLocalAddresses(Output.StdOut[5], Output.StdOut[6]) then Exit;
    ClientState := Output.StdOut[1];
    HostState := Output.StdOut[2];
    RelayState := Output.StdOut[3];
    IPKind := Output.StdOut[4];
    Result := True;
  except
    Log('Optional role detection unavailable.');
  end;
end;

{ The network helper can report footprints, never permission to launch.
  The desktop helper rechecks the fixed target on every explicit open. }
function CheckedRoleHelper(var Helper: String): Boolean;
begin
  Result := False;
#ifndef HostBootstrap
  if WizardSilent then Exit;
  Helper := ExpandConstant('{tmp}\lw-role-check.exe');
  if not FileExists(Helper) then ExtractTemporaryFile('lw-role-check.exe');
  Result := CompareText(GetSHA256OfFile(Helper), '{#ClientHash}') = 0;
#endif
end;

function FootprintState(State: String): String;
begin
  if State = 'new' then Result := 'absent'
  else if State = 'retained' then Result := 'retained'
  else Result := 'review';
end;

function MachineStateValid(State: String): Boolean;
begin
  Result := (State = 'running') or (State = 'stopped') or (State = 'review') or (State = 'absent');
end;

function MergeFootprint(State, Footprint: String): String;
begin
  Result := State;
  if (State = 'absent') and (Footprint <> 'unknown') then Result := FootprintState(Footprint);
end;

procedure ReadRoles;
var
  Helper, Desktop, Home, Embedded, Independent: String;
  RC: Integer;
  Output: TExecOutput;
begin
  DesktopRole := FootprintState(ClientState);
  HomeRole := FootprintState(HostState);
  IndependentRole := FootprintState(RelayState);
  EmbeddedRole := 'review';
  try
    if not CheckedRoleHelper(Helper) then Exit;
    if not ExecAndCaptureOutput(Helper, '-setup-roles', ExpandConstant('{tmp}'),
      SW_HIDE, ewWaitUntilTerminated, RC, Output) then Exit;
    if (RC <> 0) or Output.Error or (GetArrayLength(Output.StdOut) <> 5) then Exit;
    if Output.StdOut[0] <> 'LWROLES1' then Exit;
    Desktop := Output.StdOut[1];
    Home := Output.StdOut[2];
    Embedded := Output.StdOut[3];
    Independent := Output.StdOut[4];
    if (Desktop <> 'absent') and (Desktop <> 'installed') and (Desktop <> 'managed') and
      (Desktop <> 'both') and (Desktop <> 'review') and (Desktop <> 'older') and (Desktop <> 'newer') then Exit;
    if not MachineStateValid(Home) or not MachineStateValid(Independent) then Exit;
    if (Embedded <> 'running') and (Embedded <> 'absent') and (Embedded <> 'review') then Exit;
    DesktopRole := MergeFootprint(Desktop, ClientState);
    HomeRole := MergeFootprint(Home, HostState);
    EmbeddedRole := Embedded;
    IndependentRole := MergeFootprint(Independent, RelayState);
  except
    Log('Local management shortcuts unavailable.');
  end;
end;

function OpenLocalRole(Role: String): Boolean;
var
  Helper: String;
  RC: Integer;
begin
  Result := False;
  if (Role <> 'desktop') and (Role <> 'host') and (Role <> 'relay') then Exit;
  try
    if CheckedRoleHelper(Helper) then
      if Exec(Helper, '-setup-open ' + Role, ExpandConstant('{tmp}'),
        SW_HIDE, ewWaitUntilTerminated, RC) then
      begin
        Result := RC = 0;
        if Result then Exit;
        if (Role = 'desktop') and (RC = 3) then
        begin
          MsgBox('已安装桌面客户端。请从开始菜单打开「懒狼」，无需重新安装。', mbInformation, MB_OK);
          Exit;
        end;
      end;
  except
    Log('Could not open local component.');
  end;
  MsgBox('暂时无法打开。请刷新本机状态，或从原来的入口打开。', mbError, MB_OK);
end;

function RoleButton(Choice: Integer): TNewButton;
begin
  Result := TNewButton.Create(Picker);
  Result.Parent := Picker;
  Result.Style := bsCommandLink;
  Result.Font.Size := 11;
  Result.Left := ScaleX(20);
  Result.Width := Picker.ClientWidth - ScaleX(40);
  Result.ModalResult := Choice;
end;

{ Keep the displayed verb and the click destination in one decision.
  A stale or unverified installation is never an implicit repair. }
function RoleAction(Role, State: String): String;
begin
  Result := 'install';
  if State = 'newer' then Result := 'help'
  else if RepairMode then Exit
  else if (State = 'review') or ((Role = 'host') and (State = 'stopped')) then Result := 'help'
  else if (State = 'installed') or (State = 'both') or
    (State = 'running') or ((Role = 'relay') and (State = 'stopped')) then Result := 'open';
end;

function DescribeRole(B: TNewButton; Y: Integer; Role, State, Title, Hint: String): Integer;
var
  Action, Name: String;
begin
  if Role = 'desktop' then Name := '桌面客户端'
  else if Role = 'host' then Name := '家庭主机'
  else Name := '独立中继';
  Action := RoleAction(Role, State);
  B.ElevationRequired := not IsAdmin and (((Action = 'install') and (Role <> 'desktop')) or
    ((Action = 'open') and (Role = 'relay')));
  if Action = 'open' then
  begin
    if Role = 'desktop' then
    begin
      Title := '打开懒狼';
      if State = 'both' then Hint := '桌面客户端和后台客户端均已安装。'
      else Hint := '桌面客户端已安装，可直接使用。';
    end
    else if Role = 'host' then
    begin
      Title := '管理家庭主机';
      Hint := '运行中。管理设备和应用权限。';
      if EmbeddedRole = 'running' then Hint := '运行中，已启用内置中继。管理设备和应用权限。'
      else if EmbeddedRole = 'review' then Hint := '运行中。请在管理页核对内置中继状态。';
    end
    else
    begin
      Title := '管理独立中继';
      if State = 'stopped' then Hint := '已停止。打开中继管理查看详情。'
      else Hint := '运行中。查看家庭主机的配对和连接状态。';
    end;
  end
  else if Action = 'help' then
  begin
    if State = 'newer' then
    begin
      Title := Name + '   ·   已有更新版本';
      Hint := '请从开始菜单打开「懒狼」。点此查看更新说明。';
    end
    else if State = 'stopped' then
    begin
      Title := Name + '   ·   已停止';
      Hint := '查看如何启动原来的家庭主机，无需重装。';
    end
    else
    begin
      Title := Name + '   ·   需要核对';
      Hint := '暂时无法确认安装状态。点此查看处理方法。';
      if (Role = 'host') and (EmbeddedRole = 'running') then
        Hint := '内置中继运行中。点此查看如何管理原来的家庭主机。';
    end;
  end
  else if State = 'managed' then
  begin
    Title := '补装桌面客户端';
    Hint := '已安装后台客户端，原来的连接会保留。';
  end
  else if State = 'retained' then
  begin
    Title := '重新安装' + Name;
    Hint := '检测到原有设置，安装前会核对。';
  end
  else if State = 'review' then
  begin
    Title := '安装或修复' + Name;
    Hint := '安装前会核对已有程序。无法确认归属时不会覆盖。';
  end
  else if State <> 'absent' then
  begin
    Title := '重新安装' + Name;
    if State = 'older' then Title := '更新' + Name;
    if Role = 'desktop' then Hint := '保留原来的连接。请先退出桌面客户端。'
    else if Role = 'host' then
    begin
      if State = 'running' then Hint := '请先停止家庭主机服务。原设备和权限会保留。'
      else Hint := '保留原来的设备和权限。装好后需自行启动服务。';
    end
    else if State = 'running' then Hint := '保留地址和配对。重启中继前会先征求确认。'
    else Hint := '保留地址和配对。中继仍会保持停止。';
  end
  else if (Role = 'relay') and (EmbeddedRole = 'running') then
  begin
    Title := '另装独立中继';
    Hint := '家庭主机已启用内置中继，通常无需另装。';
  end;
  B.Caption := Title;
  B.CommandLinkHint := Hint;
  B.Top := Y;
  B.AdjustHeightIfCommandLink;
  if B.Height < ScaleY(62) then B.Height := ScaleY(62);
  Result := Y + B.Height + ScaleY(7);
end;

function MainAddress: String;
begin
  Result := CurrentRouteIP;
  if Result = '' then Result := LocalIP;
end;

function NetworkSummary: String;
begin
  if CurrentRouteIP <> '' then Result := '联网地址   ' + CurrentRouteIP
  else if LocalIP <> '' then Result := '本机地址   ' + LocalIP
  else if IPKind = 'multiple' then Result := '暂未确认联网地址'
  else if IPKind = 'none' then Result := '未找到可用的 IPv4 地址'
  else Result := '暂时无法获取本机地址';
end;

function OtherAddresses: String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(LocalAddresses) - 1 do
  begin
    if LocalAddresses[I] = MainAddress then Continue;
    if Result <> '' then Result := Result + #13#10;
    Result := Result + LocalAddresses[I];
  end;
end;

procedure ShowNetworkDetails(Sender: TObject);
var
  Dialog: TSetupForm;
  Primary, Heading: TNewStaticText;
  Addresses: TNewMemo;
  Done: TNewButton;
  Rows: Integer;
begin
  if WizardSilent or (OtherAddresses = '') then Exit;
  Dialog := CreateCustomForm(ScaleX(330), ScaleY(245), False, True);
  try
    Dialog.Caption := '网络详情';
    Dialog.Font.Name := 'Microsoft YaHei UI';
    Dialog.Color := clWindow;
    Primary := TNewStaticText.Create(Dialog);
    Primary.Parent := Dialog;
    Primary.Left := ScaleX(18);
    Primary.Top := ScaleY(16);
    Primary.Font.Style := [fsBold];
    Primary.Caption := NetworkSummary;
    Heading := TNewStaticText.Create(Dialog);
    Heading.Parent := Dialog;
    Heading.Left := Primary.Left;
    Heading.Top := Primary.Top + Primary.Height + ScaleY(16);
    if MainAddress = '' then Heading.Caption := '本机 IPv4 地址'
    else Heading.Caption := '其他本机地址';
    Addresses := TNewMemo.Create(Dialog);
    Addresses.Parent := Dialog;
    Addresses.ReadOnly := True;
    Addresses.WordWrap := False;
    Addresses.Text := OtherAddresses;
    Rows := Addresses.Lines.Count;
    if Rows > 5 then
    begin
      Rows := 5;
      Addresses.ScrollBars := ssVertical;
    end;
    Addresses.SetBounds(Primary.Left, Heading.Top + Heading.Height + ScaleY(6),
      Dialog.ClientWidth - 2 * Primary.Left, Rows * (Heading.Height + ScaleY(3)) + ScaleY(9));
    Done := TNewButton.Create(Dialog);
    Done.Parent := Dialog;
    Done.SetBounds(Dialog.ClientWidth - Primary.Left - ScaleX(78),
      Addresses.Top + Addresses.Height + ScaleY(14), ScaleX(78), ScaleY(27));
    Done.Caption := '关闭';
    Done.Default := True;
    Done.Cancel := True;
    Done.ModalResult := mrOk;
    Dialog.ClientHeight := Done.Top + Done.Height + ScaleY(16);
    Dialog.ActiveControl := Done;
    Dialog.ShowModal;
  finally
    Dialog.Free;
  end;
end;

procedure AddNetworkDetails(Parent: TWinControl; X, Y: Integer);
begin
  DetailsButton := TNewButton.Create(Parent);
  DetailsButton.Parent := Parent;
  DetailsButton.SetBounds(X, Y, ScaleX(86), ScaleY(27));
  DetailsButton.Caption := '网络详情';
  DetailsButton.OnClick := @ShowNetworkDetails;
end;

procedure ShowNetworkAddress(RouteIP: String);
begin
  CurrentRouteIP := RouteIP;
  if RelayPage = nil then AddressLine.Caption := NetworkSummary
  else
  begin
    RelayPage.Description := NetworkSummary;
    if WizardForm.CurPageID = RelayPage.ID then
      WizardForm.PageDescriptionLabel.Caption := NetworkSummary;
  end;
  DetailsButton.Visible := OtherAddresses <> '';
end;

function KnownRole(State: String): Boolean;
begin
  Result := (State = 'installed') or (State = 'managed') or (State = 'both') or
    (State = 'retained');
end;

procedure RelayChanged(Sender: TObject); forward;

{ Only the signed website installer can request a callback. Never pass a
  user-entered address or port to the helper. }
function CheckDefaultPorts: Boolean;
begin
#if SetupIPOrigin != ""
  Result := True;
  if RelayPage = nil then Exit;
  if Advanced = nil then begin Result := False; Exit; end;
  if Advanced.Checked then
    Result := (Trim(RelayPage.Values[1]) = '39743') and (Trim(RelayPage.Values[2]) = '39744');
#else
  Result := False;
#endif
end;

#if SetupIPOrigin != ""
{ The helper already owns both sockets. Only the user's decision starts
  the network deadline. Never change a Windows setting on their behalf. }
procedure ConfirmReachReady(EventID: String);
var
  GoEvent, StopEvent: THandle;
  ContinueCheck: Boolean;
begin
  StopEvent := OpenReachEvent($0002, 0, 'Local\LazyWolfReach-Stop-' + EventID);
  if StopEvent = 0 then Exit;
  try
    GoEvent := OpenReachEvent($0002, 0, 'Local\LazyWolfReach-Go-' + EventID);
    if GoEvent = 0 then Exit;
    try
      { Never reuse an earlier answer when Windows may be prompting again. }
      PublicLine.Caption := '正在等待确认，尚未开始外网检测。';
      PublicLine.Update;
      ContinueCheck := TaskDialogMsgBox('先处理 Windows 防火墙提示',
        '如有 lw-preflight.exe 的系统提示，请先处理。没有提示可直接继续。' + #13#10 +
        '请在 90 秒内确认，取消不会影响安装。', mbConfirmation,
        MB_OKCANCEL, ['继续检测', '取消'], 0) = IDOK;
      if ContinueCheck then
        ReachContinued := SignalReachEvent(GoEvent) <> 0;
      if ReachContinued then
        PublicLine.Caption := '正在请官网从外网连接这台电脑…'
      else
        PublicLine.Caption := '正在结束本次检测…';
      PublicLine.Update;
    finally
      CloseExclusive(GoEvent);
    end;
  finally
    if not ReachContinued then SignalReachEvent(StopEvent);
    CloseExclusive(StopEvent);
  end;
end;

{ A non-nil callback receives lines as they arrive instead of logging the
  helper's output. Never record the event ID or the public address. }
procedure CollectReachLine(const S: String; const Error, FirstLine: Boolean);
var
  I, N: Integer;
  EventID: String;
begin
  if Error or ReachError or WizardSilent or (Length(S) > 40) then
  begin
    ReachError := True;
    Exit;
  end;
  N := GetArrayLength(ReachLines);
  if Copy(S, 1, 8) = 'LWREADY:' then
  begin
    ReachError := True;
    if not FirstLine or (N <> 0) or ReachReadySeen or (Length(S) <> 40) then Exit;
    EventID := Copy(S, 9, 32);
    for I := 1 to 32 do
      if Pos(EventID[I], '0123456789abcdef') = 0 then Exit;
    ReachReadySeen := True;
    ConfirmReachReady(EventID);
    ReachError := False;
    Exit;
  end;
  if N >= 6 then
  begin
    ReachError := True;
    Exit;
  end;
  SetArrayLength(ReachLines, N + 1);
  ReachLines[N] := S;
end;
#endif

{ A generic package also overrides any inherited origin. Only the bundled
  helper classifies public IPv4 ranges. Reject malformed output here too. }
function ReadPublicIP(CheckPorts: Boolean; var Address, Provider, Comparison, Reach, RouteIP: String): Boolean;
var
  Helper, Previous, Command: String;
  HadOrigin, LocalOnly: Boolean;
  RC, I: Integer;
  Output: TExecOutput;
begin
  Result := False;
  if WizardSilent then Exit;
  Command := 'service setup-public-ip';
#if SetupIPOrigin != ""
  if CheckPorts then Command := 'service setup-reach';
#else
  if CheckPorts then Exit;
#endif
  try
    Helper := ExpandConstant('{tmp}\lw-preflight.exe');
    if not FileExists(Helper) then ExtractTemporaryFile('lw-preflight.exe');
    if CompareText(GetSHA256OfFile(Helper), '{#HostHash}') <> 0 then Exit;
    HadOrigin := SetupEnvSize('LAZYWOLF_SETUP_IP_ORIGIN', 0, 0) <> 0;
    Previous := GetEnv('LAZYWOLF_SETUP_IP_ORIGIN');
    if not SetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', '{#SetupIPOrigin}') then Exit;
    try
#if SetupIPOrigin != ""
      if CheckPorts then
      begin
        SetArrayLength(ReachLines, 0);
        ReachError := False;
        ReachReadySeen := False;
        ReachContinued := False;
        if not ExecAndLogOutput(Helper, Command, ExpandConstant('{tmp}'),
          SW_HIDE, ewWaitUntilTerminated, RC, @CollectReachLine) then Exit;
        if ReachError or (GetArrayLength(ReachLines) <> 6) then Exit;
        Output.Error := False;
        SetArrayLength(Output.StdOut, 6);
        for I := 0 to 5 do Output.StdOut[I] := ReachLines[I];
      end
      else
#endif
        if not ExecAndCaptureOutput(Helper, Command, ExpandConstant('{tmp}'),
          SW_HIDE, ewWaitUntilTerminated, RC, Output) then Exit;
    finally
#if SetupIPOrigin != ""
      SetArrayLength(ReachLines, 0);
#endif
      if HadOrigin then SetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', Previous)
      else UnsetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', 0);
    end;
    if (RC <> 0) or Output.Error then Exit;
    if GetArrayLength(Output.StdOut) <> 6 then Exit;
    if Output.StdOut[0] <> 'LWIP4' then Exit;
    Provider := Output.StdOut[1];
    Address := Output.StdOut[2];
    Comparison := Output.StdOut[3];
    Reach := Output.StdOut[4];
    RouteIP := '';
    if CheckPorts then
    begin
      if (Reach <> 'ok') and (Reach <> 'control') and (Reach <> 'device') and
         (Reach <> 'self') and (Reach <> 'same') and (Reach <> 'cooldown') and
         (Reach <> 'changed') and (Reach <> 'expired') and (Reach <> 'cancelled') and
         (Reach <> 'firewall') and (Reach <> 'misrouted') and
         (Reach <> 'blocked') and (Reach <> 'busy') and (Reach <> 'proxy') and (Reach <> 'unknown') then Exit;
      if (Reach <> 'unknown') and (Reach <> 'self') and (Provider <> 'official') then Exit;
#if SetupIPOrigin != ""
      if ReachReadySeen and not ReachContinued and
         ((Reach = 'ok') or (Reach = 'control') or (Reach = 'device') or (Reach = 'blocked') or
          (Reach = 'firewall') or (Reach = 'misrouted')) then Exit;
#endif
    end
    else if Reach <> 'lookup' then Exit;
    if Output.StdOut[5] <> '-' then
    begin
      if CheckPorts then
      begin
        if (Reach <> 'blocked') and (Reach <> 'control') and (Reach <> 'device') and
           (Reach <> 'firewall') and (Reach <> 'misrouted') and (Reach <> 'ok') then Exit;
      end
      else if (Provider <> 'official') and (Provider <> 'pair') then Exit;
      if not ValidDisplayIP(Output.StdOut[5]) then Exit;
      RouteIP := Output.StdOut[5];
    end;
    if (Provider = 'conflict') or (Provider = 'unknown') then
    begin
      Result := (Address = '-') and (Comparison = 'unknown');
      Exit;
    end;
    if (Provider <> 'official') and (Provider <> 'pair') and
       (Provider <> 'oray') and (Provider <> '3322') and (Provider <> 'ip111') then Exit;
    if (Comparison <> 'match') and (Comparison <> 'different') and (Comparison <> 'unknown') then Exit;
    if (Length(Address) < 7) or (Length(Address) > 15) then Exit;
    for I := 1 to Length(Address) do
      if Pos(Address[I], '0123456789.') = 0 then Exit;
    Result := ValidRelayHost(Address, LocalOnly) and not LocalOnly;
  except
    Log('Optional public address check unavailable.');
  end;
end;

procedure UpdateDetectedRelayHost(Value: String);
begin
  if RelayPage = nil then Exit;
  if ExpandConstant('{param:RELAYHOST|}') <> '' then Exit;
  if (RelayPage.Values[0] <> AutoRelayHost) or (AutoRelayHost = Value) then Exit;
  { OnChange runs synchronously. Reclaim ownership only after our write. }
  RelayPage.Values[0] := Value;
  AutoRelayHost := Value;
end;

procedure ShowRelayResult(Address, Comparison, Reach, RouteIP: String);
var
  Status, Advice, Prefix, Ports: String;
  LocalOnly: Boolean;
begin
  PublicLine.Font.Color := $214DA2;
  Prefix := '出口 ' + Address + '  ·  ';
  if Address = RouteIP then Prefix := '';
  if Reach = 'ok' then
  begin
    PublicLine.Font.Color := $396D17;
    Status := '可以搭建中继';
    Advice := '官网已连通这台电脑的两个默认端口。';
    if RelayPage <> nil then
      if (RelayPage.Values[0] <> AutoRelayHost) and (Trim(RelayPage.Values[0]) <> Address) then
      begin
        Status := '两个端口已连通';
        Advice := '已保留你填写的地址，请另行验证该地址。';
        PublicLine.Font.Color := $70594A;
      end;
  end
  else if Reach = 'self' then
  begin
    Prefix := '';
    Status := '这台电脑就是官网检测端，无法自测。';
    Advice := '请从其他网络验证能否连接中继。';
  end
  else if Reach = 'same' then
  begin
    Status := '可能共用网络出口';
    Advice := '请从其他网络验证能否连接中继。';
  end
  else if Reach = 'cooldown' then
  begin
    Status := '检测太频繁';
    Advice := '请等 5 秒再试。';
  end
  else if Reach = 'changed' then
  begin
    Status := '网络出口已变化';
    Advice := '请等网络稳定后重新检测。';
  end
  else if Reach = 'expired' then
  begin
    Status := '等待确认超时';
    Advice := '准备好后，请重新检测。';
  end
  else if Reach = 'cancelled' then
  begin
    PublicLine.Font.Color := $70594A;
    Status := '已取消检测';
    Advice := '可以继续安装，或稍后重新检测。';
  end
  else if Reach = 'firewall' then
  begin
    Status := '未连通，有防火墙阻止规则';
    Advice := '请核对 lw-preflight.exe 的入站权限。';
  end
  else if Reach = 'misrouted' then
  begin
    Status := '端口转发有误';
    Advice := '请将 39743 和 39744 分别转到本机同号端口。';
  end
  else if Reach = 'busy' then
  begin
    Status := '无法临时使用端口';
    if KnownRole(RelayState) then
      Advice := '可能已在运行，请打开「懒狼中继」查看。'
    else
      Advice := '检查 39743、39744 是否已被占用。';
  end
  else if Reach = 'proxy' then
  begin
    Status := '无法确认直连';
    Advice := '请检查代理设置，稍后再试。';
  end
  else if Reach = 'unknown' then
  begin
    Status := '外网连接未确认';
    Advice := '官网暂时无法验证，请稍后重试。';
  end
  else
  begin
    if Reach = 'control' then Ports := '39744'
    else if Reach = 'device' then Ports := '39743'
    else Ports := '39743、39744';
    if Reach = 'blocked' then Status := '两个端口均未连通'
    else Status := Ports + ' 未连通';
    LocalOnly := False;
    if RouteIP <> '' then ValidRelayHost(RouteIP, LocalOnly);
    if LocalOnly and (Pos('100.', RouteIP) = 1) then
      Advice := '请向运营商确认能否从外网连接这台电脑。'
    else if LocalOnly or ((RouteIP = '') and (Comparison = 'different')) then
      Advice := '核对路由器是否把 TCP ' + Ports + ' 转到本机。'
    else
      Advice := '请核对防火墙是否允许 TCP ' + Ports + ' 入站。';
  end;
  PublicLine.Caption := Prefix + Status + #13#10 + Advice;
end;

procedure DetectPublicIP(Sender: TObject);
var
  Address, Provider, Comparison, Reach, RouteIP, SourceName, DetectedHost: String;
  CheckPorts, ReadOK: Boolean;
  I: Integer;
begin
  if WizardSilent or not PublicButton.Enabled then Exit;
  CheckPorts := CheckDefaultPorts;
  PublicButton.Enabled := False;
  DetailsButton.Enabled := False;
  DetectedHost := '';
  try
    if RelayPage = nil then
    begin
      DetectButton.Enabled := False;
      ModeButton.Enabled := False;
      if CheckPorts and not ModeButton.Visible then RoleAdvice.Caption := '自己建网才需要「提供家里的应用」。';
    end
    else
    begin
      Advanced.Enabled := False;
      for I := 0 to 2 do RelayPage.Edits[I].Enabled := False;
      WizardForm.NextButton.Enabled := False;
    end;
    PublicLine.Font.Color := $70594A;
    if CheckPorts then PublicLine.Caption := '正在准备检测，可能会出现 Windows 防火墙提示…'
    else PublicLine.Caption := '正在查询公网 IPv4…';
    ShowNetworkAddress('');
    PublicLine.Update;
    ReadOK := ReadPublicIP(CheckPorts, Address, Provider, Comparison, Reach, RouteIP);
    { The user may have switched networks while Windows was waiting for
      confirmation. Refresh once after the request, including on cancellation. }
    InspectSetup;
    ShowNetworkAddress('');
    if not ReadOK then
    begin
      PublicLine.Caption := '检测未完成。请稍后重试。';
      Exit;
    end;
    if CheckPorts and (Reach = 'self') then
    begin
      ShowRelayResult(Address, Comparison, Reach, RouteIP);
      Exit;
    end;
    if Provider = 'unknown' then
    begin
      PublicLine.Caption := '未查到公网 IPv4。请稍后重试。';
      Exit;
    end;
    if Provider = 'conflict' then
    begin
      PublicLine.Font.Color := $214DA2;
      PublicLine.Caption := '查询结果不一致，可能有多个网络出口。' + #13#10 +
        '请手动核实外网能访问的地址。';
      Exit;
    end;
    ShowNetworkAddress(RouteIP);
    if CheckPorts then
    begin
      ShowRelayResult(Address, Comparison, Reach, RouteIP);
      if (Provider = 'official') and (Reach = 'ok') then
      begin
        DetectedHost := Address;
        if RelayPage = nil then
          if not ModeButton.Visible then RoleAdvice.Caption := '需要转接外网连接？选「搭建中继服务器」。';
      end;
      Exit;
    end;
    if Provider = 'official' then SourceName := '懒狼官网'
    else if Provider = 'pair' then SourceName := '两家结果一致'
    else if Provider = 'oray' then SourceName := '花生壳'
    else if Provider = 'ip111' then SourceName := 'IP111'
    else SourceName := '3322';
    if Address = RouteIP then PublicLine.Caption := '本机地址与公网出口一致（' + SourceName + '）'
    else PublicLine.Caption := '公网 IPv4   ' + Address + '（' + SourceName + '）';
    PublicLine.Caption := PublicLine.Caption + #13#10 + '仅查询出口地址。请从外网验证端口。';
  finally
    UpdateDetectedRelayHost(DetectedHost);
    PublicButton.Enabled := True;
    DetailsButton.Enabled := True;
    if RelayPage = nil then
    begin
      DetectButton.Enabled := True;
      ModeButton.Enabled := True;
    end
    else
    begin
      Advanced.Enabled := True;
      for I := 0 to 2 do RelayPage.Edits[I].Enabled := True;
      RelayChanged(nil);
    end;
  end;
end;

procedure ResetPublicHint;
begin
  PublicLine.Font.Color := $70594A;
  PublicButton.Caption := '检测公网 IP';
#if SetupIPOrigin != ""
  PublicButton.Hint := '先查官网，查不到时用花生壳、3322 和 IP111 补查出口 IPv4。';
  if CheckDefaultPorts then
  begin
    PublicButton.Caption := '检测中继';
    PublicLine.Caption := '点击后由官网临时测试 TCP 39743 和 39744。' + #13#10;
    if RelayPage = nil then
      PublicLine.Caption := PublicLine.Caption + '仅检测这台电脑，不改网络设置。'
    else
      PublicLine.Caption := PublicLine.Caption + '通过后自动填入空白地址，不改网络设置。';
  end
  else
    PublicLine.Caption := '自定义端口需自行从外网验证。' + #13#10 +
      '点击后只查询这台电脑的公网 IPv4。';
#else
  PublicLine.Caption := '点击后只查询公网 IPv4，不验证端口。' + #13#10 +
    '先查花生壳和 3322，必要时补查 IP111。';
#endif
end;

procedure AddPublicCheck(Parent: TWinControl; X, Y, W: Integer);
begin
  PublicButton := TNewButton.Create(Parent);
  PublicButton.Parent := Parent;
  PublicButton.SetBounds(X + W - ScaleX(96), Y, ScaleX(96), ScaleY(27));
  PublicButton.ShowHint := True;
  PublicButton.OnClick := @DetectPublicIP;
  PublicLine := TNewStaticText.Create(Parent);
  PublicLine.Parent := Parent;
  PublicLine.AutoSize := False;
  PublicLine.WordWrap := True;
  PublicLine.Font.Color := $70594A;
  PublicLine.SetBounds(X, Y + ScaleY(3), W - ScaleX(100), ScaleY(40));
  ResetPublicHint;
end;

procedure ShowRoleChoices;
var
  Y: Integer;
  Existing: Boolean;
begin
  Existing := (DesktopRole <> 'absent') or (HomeRole <> 'absent') or (IndependentRole <> 'absent');
  if not Existing then RepairMode := False;
  ModeButton.Visible := Existing;
  if RepairMode then
  begin
    PickerTitle.Caption := '安装或修复';
    ModeButton.Caption := '返回常用操作';
    RoleAdvice.Caption := '仅更改所选组件。';
  end
  else if Existing then
  begin
    PickerTitle.Caption := '这台电脑上的懒狼';
    ModeButton.Caption := '安装或修复';
    RoleAdvice.Caption := '已有组件无需重复安装。';
  end
  else
  begin
    PickerTitle.Caption := '这台电脑用来做什么？';
    RoleAdvice.Caption := '一个网络只需一台家庭主机。';
  end;
  Y := DescribeRole(JoinButton, PublicLine.Top + PublicLine.Height + ScaleY(3), 'desktop', DesktopRole,
    '安装桌面客户端', '访问其他网络的应用。只管理本机无需加入网络。');
  Y := DescribeRole(HostButton, Y, 'host', HomeRole,
    '提供家里的应用', '用这台电脑创建网络，管理设备和应用权限。');
  Y := DescribeRole(RelayButton, Y, 'relay', IndependentRole,
    '搭建中继服务器', '安装独立中继。下一步可用公网地址或域名。');
  CancelChoice.Top := Y + ScaleY(7);
  ModeButton.Top := CancelChoice.Top;
  RoleAdvice.Top := CancelChoice.Top + ScaleY(5);
  Picker.ClientHeight := CancelChoice.Top + CancelChoice.Height + ScaleY(16);
end;

procedure ToggleRepair(Sender: TObject);
begin
  RepairMode := not RepairMode;
  ShowRoleChoices;
end;

procedure CheckThisComputer(Sender: TObject);
begin
  DetectButton.Enabled := False;
  try
    InspectSetup;
    ShowNetworkAddress('');
    ReadRoles;
    ResetPublicHint;
    ShowRoleChoices;
  finally
    DetectButton.Enabled := True;
  end;
end;

procedure RoleHelp(Role, State: String);
var
  Help: String;
begin
  if State = 'newer' then
    Help := '这台电脑上的客户端比安装包更新。请从开始菜单打开「懒狼」。如需修复，请使用最新版安装包。'
  else if State = 'stopped' then
    Help := '请让管理员在 Windows「服务」中启动「LazyWolf」。启动后点「刷新本机」，再选「管理家庭主机」。'
  else
  begin
    if Role = 'host' then Help := '旧版或手动部署的家庭主机，请用原来的管理地址打开。'
    else if Role = 'relay' then Help := '旧版或手动部署的独立中继，请从原来的管理入口打开。'
    else Help := '请先用安装时的 Windows 账户，从开始菜单打开「懒狼」。';
    Help := Help + #13#10 + '如需安装或修复，请选择「安装或修复」。无法核实的程序不会被覆盖。';
  end;
  MsgBox(Help, mbInformation, MB_OK);
end;

function ChooseRole: String;
var
  Role, State, Action: String;
begin
  Result := '';
  RepairMode := False;
  Picker := CreateCustomForm(ScaleX(490), ScaleY(352), False, True);
  try
    Picker.Caption := '安装懒狼  {#MyAppVersion}';
    Picker.Font.Name := 'Microsoft YaHei UI';
    Picker.Color := clWindow;
    PickerTitle := TNewStaticText.Create(Picker);
    PickerTitle.Parent := Picker;
    PickerTitle.Left := ScaleX(22);
    PickerTitle.Top := ScaleY(16);
    PickerTitle.Font.Size := 14;
    PickerTitle.Font.Style := [fsBold];
    PickerTitle.Caption := '这台电脑用来做什么？';
    JoinButton := RoleButton(mrOk);
    HostButton := RoleButton(mrYes);
    RelayButton := RoleButton(mrNo);
    DetectButton := TNewButton.Create(Picker);
    DetectButton.Parent := Picker;
    DetectButton.SetBounds(Picker.ClientWidth - ScaleX(116), PickerTitle.Top + PickerTitle.Height + ScaleY(8),
      ScaleX(96), ScaleY(27));
    DetectButton.Caption := '刷新本机';
    DetectButton.OnClick := @CheckThisComputer;
    AddNetworkDetails(Picker, DetectButton.Left - ScaleX(94), DetectButton.Top);
    AddressLine := TNewStaticText.Create(Picker);
    AddressLine.Parent := Picker;
    AddressLine.Left := PickerTitle.Left;
    AddressLine.Top := DetectButton.Top + ScaleY(5);
    AddressLine.Font.Color := $70594A;
    AddPublicCheck(Picker, PickerTitle.Left, DetectButton.Top + DetectButton.Height + ScaleY(6),
      Picker.ClientWidth - PickerTitle.Left - ScaleX(20));
    ModeButton := TNewButton.Create(Picker);
    ModeButton.Parent := Picker;
    ModeButton.SetBounds(DetectButton.Left - ScaleX(112), 0, ScaleX(104), ScaleY(27));
    ModeButton.OnClick := @ToggleRepair;
    CancelChoice := TNewButton.Create(Picker);
    CancelChoice.Parent := Picker;
    CancelChoice.SetBounds(DetectButton.Left, 0, DetectButton.Width, ScaleY(27));
    CancelChoice.Caption := '取消';
    CancelChoice.ModalResult := mrCancel;
    CancelChoice.Cancel := True;
    RoleAdvice := TNewStaticText.Create(Picker);
    RoleAdvice.Parent := Picker;
    RoleAdvice.Left := PickerTitle.Left;
    RoleAdvice.Font.Color := $70594A;
    CheckThisComputer(nil);
    if RoleAction('desktop', DesktopRole) = 'open' then Picker.ActiveControl := JoinButton
    else if RoleAction('host', HomeRole) = 'open' then Picker.ActiveControl := HostButton
    else if RoleAction('relay', IndependentRole) = 'open' then Picker.ActiveControl := RelayButton;
    repeat
      case Picker.ShowModal of
        mrOk: begin Role := 'desktop'; State := DesktopRole; end;
        mrYes: begin Role := 'host'; State := HomeRole; end;
        mrNo: begin Role := 'relay'; State := IndependentRole; end;
      else
        Exit;
      end;
      Action := RoleAction(Role, State);
      if Action = 'install' then
      begin
        if Role = 'desktop' then Result := 'join' else Result := Role;
        Exit;
      end;
      if Action = 'help' then RoleHelp(Role, State)
      else if OpenLocalRole(Role) then Exit;
      CheckThisComputer(nil);
    until False;
  finally
    Picker.Free;
  end;
end;

{ Let Inno perform its own machine-mode elevation. Never forward the
  caller's arbitrary arguments, a directory override or any credential. }
function InitializeSetup: Boolean;
begin
  Result := False;
  SelectedRole := Lowercase(ExpandConstant('{param:ROLE|}'));
#ifdef HostBootstrap
  { This image is only for the desktop's explicit fresh-host request. }
  if (SelectedRole <> 'host') or not WizardSilent or not IsAdminInstallMode then Exit;
#endif
  if (SelectedRole <> 'relay') and ((ExpandConstant('{param:RELAYHOST|}') <> '') or
    (ExpandConstant('{param:CONTROLPORT|}') <> '') or (ExpandConstant('{param:PUBLICPORT|}') <> '') or
    HasSwitch('/RESTARTRELAY')) then Exit;
  if SelectedRole = '' then
  begin
    if IsAdminInstallMode then SelectedRole := 'host'
    else if WizardSilent or HasSwitch('/CURRENTUSER') then SelectedRole := 'join'
    else SelectedRole := ChooseRole;
  end;
  if (SelectedRole <> 'host') and (SelectedRole <> 'join') and (SelectedRole <> 'relay') then Exit;
  if (SelectedRole = 'join') and IsAdminInstallMode then Exit;
  if (SelectedRole <> 'join') and not IsAdminInstallMode then
  begin
    if WizardSilent or HasSwitch('/CURRENTUSER') then Exit;
    LaunchMachine := True;
    Result := True;
    Exit;
  end;
  if CheckForMutexes('Global\LazyWolfRoleSetup') then
  begin
    SuppressibleMsgBox('已有安装程序正在运行。请完成上一次安装后再试。', mbError, MB_OK, IDOK);
    Exit;
  end;
  CreateMutex('Global\LazyWolfRoleSetup');
  Result := True;
end;

{ Inno protects the source executable until ssInstall. The selecting
  process never installs files or registers a role. Abort it at that
  boundary and let the machine-mode instance own the entire installation. }
procedure OpenMachineSetup;
var
  RC: Integer;
  Source, Params: String;
  Launched: Boolean;
begin
  WizardForm.Hide;
  Source := ExpandConstant('{srcexe}');
  Params := '/ALLUSERS /ROLE=' + SelectedRole;
  if IsAdmin then
    Launched := Exec(Source, Params, ExtractFileDir(Source), SW_SHOWNORMAL, ewNoWait, RC)
  else
    Launched := ShellExec('runas', Source, Params, ExtractFileDir(Source), SW_SHOWNORMAL, ewNoWait, RC);
  if not Launched and (RC <> 1223) then
  begin
    Log(Format('Role setup launch failed with Windows error %d', [RC]));
    MsgBox('未能继续安装。' + #13#10 + SysErrorMessage(RC), mbError, MB_OK);
  end;
  Abort;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := LaunchMachine;
end;

function IsRelay: Boolean;
begin
  Result := SelectedRole = 'relay';
end;

function IsHost: Boolean;
begin
  Result := SelectedRole = 'host';
end;

function IsJoin: Boolean;
begin
  Result := SelectedRole = 'join';
end;

function CanLaunchDesktop: Boolean;
begin
  Result := IsJoin and not IsAdmin;
end;

function RoleKey(Param: String): String;
begin
  if IsRelay then Result := 'Relay' else if IsHost then Result := 'Host' else Result := 'Desktop';
end;

function RoleHash(Param: String): String;
begin
  if IsRelay then Result := '{#RelayHash}' else if IsHost then Result := '{#HostHash}' else Result := '{#ClientHash}';
end;

function RoleFile(Param: String): String;
begin
  if IsRelay then Result := '{#RelayFile}' else if IsHost then Result := '{#HostFile}' else Result := '{#ClientFile}';
end;

function RoleId(Param: String): String;
begin
  if IsRelay then Result := RelayId else if IsHost then Result := HostId else Result := JoinId;
end;

function RoleTitle(Param: String): String;
begin
  if IsRelay then Result := '懒狼 · 独立中继' else if IsHost then Result := '懒狼 · 家庭主机' else Result := '懒狼 · 桌面客户端';
end;

function RoleDir(Param: String): String;
begin
  if IsRelay then Result := ExpandConstant('{commonpf}\LazyWolfRelay')
  else if IsHost then Result := ExpandConstant('{commonpf}\LazyWolf')
  else Result := ExpandConstant('{localappdata}\Programs\LazyWolfDesktop');
end;

function SamePath(Left, Right: String): Boolean;
begin
  Result := CompareText(RemoveBackslashUnlessRoot(ExpandFileName(Left)),
    RemoveBackslashUnlessRoot(ExpandFileName(Right))) = 0;
end;

{ Neither command-line overrides nor links may redirect one role to another.
  Do not follow a dangling link when testing a non-existent directory. }
function PlainPath(Path: String; Directory: Boolean): Boolean;
var
  Parent: String;
  Attr: LongWord;
begin
  Result := False;
  if (Length(Path) < 3) or (Copy(Path, 2, 2) <> ':\') then Exit;
  while Length(Path) > 3 do
  begin
    Attr := FileAttrs(Path);
    if Attr = LongWord(-1) then
    begin
      if (DLLGetLastError <> 2) and (DLLGetLastError <> 3) then Exit;
    end
    else if ((Attr and AttrReparse) <> 0) or (((Attr and AttrDirectory) <> 0) <> Directory) then Exit;
    Parent := RemoveBackslashUnlessRoot(ExtractFileDir(Path));
    if Length(Parent) >= Length(Path) then Exit;
    Path := Parent;
    Directory := True;
  end;
  Result := True;
end;

function RegisteredHere(Dir: String): Boolean;
var
  Prior: String;
begin
  Result := RegQueryStringValue(HKA, SetupKey + RoleKey(''), 'Path', Prior) and
    (Prior <> '') and SamePath(Dir, Prior);
end;

function CommittedDesktop(Exe: String; var OldHash: String): Boolean;
var
  Journal, Hash, Text, Tail: String;
  Start, I: Integer;
  Body: AnsiString;
  Size: Int64;
begin
  { Only the unprivileged installation can have changed through an OTA.
    Require the committed current image, never a previous digest or an
    interrupted transaction. This is an ownership check, not a trust root. }
  Result := False;
  Journal := Exe + '.ota.json';
  if not PlainPath(Journal, False) or not FileSize64(Journal, Size) or
    (Size < 1) or (Size > 8192) or not LoadStringFromFile(Journal, Body) then Exit;
  Hash := Lowercase(GetSHA256OfFile(Exe));
  Text := String(Body);
  { Pending records also contain a committed Before. Only accept the
    canonical, flat commit written by otawindows.install.commit. }
  if (Pos('{"Current":{"manifest":{"product":"windows-amd64","version":"', Text) <> 1) or
    (Pos('"Before":', Text) <> 0) or (Pos('"Pending":true', Text) <> 0) or
    (Pos('"sha256":"' + Hash + '","rollback":false},"signature":"', Text) = 0) or
    (Pos('"sha256":"' + Hash + '"', Text) > Pos('"Previous":', Text)) then Exit;
  Start := Pos(',"OldHash":"', Text);
  if Start = 0 then Exit;
  OldHash := Copy(Text, Start + Length(',"OldHash":"'), 64);
  if (Length(OldHash) <> 64) or (OldHash = Hash) then Exit;
  for I := 1 to 64 do
    if Pos(Copy(OldHash, I, 1), '0123456789abcdef') = 0 then Exit;
  Tail := ',"OldHash":"' + OldHash + '","OldVersion":"","Pending":false,"Running":false,"Connected":false,"Profile":""}';
  Result := Copy(Text, Start, Length(Text)) = Tail;
end;

function DesktopImage(Exe: String): Boolean;
var
  OldHash: String;
begin
  Result := CommittedDesktop(Exe, OldHash);
end;

function OwnedImage(Dir, Exe: String): Boolean;
var
  Hash: String;
begin
  Result := False;
  if not RegisteredHere(Dir) or not FileExists(Exe) or not PlainPath(Exe, False) then Exit;
  if not RegQueryStringValue(HKA, SetupKey + RoleKey(''), 'FileHash', Hash) then Exit;
  Result := (Length(Hash) = 64) and (CompareText(GetSHA256OfFile(Exe), Hash) = 0);
  { A successful, user-scoped OTA changes the desktop image. Never accept a
    different host executable on this basis or execute the desktop elevated. }
  if IsJoin and not Result then Result := DesktopImage(Exe);
end;

{ A desktop installer must not overwrite an active or interrupted OTA. }
function HoldDesktop(Exe: String): Boolean;
var
  Journal, LockName: String;
  LengthOnDisk: Int64;
begin
  Result := False;
  Journal := Exe + '.ota.json';
  LockName := Exe + '.ota.lock';
  if not PlainPath(Journal, False) or not PlainPath(LockName, False) then Exit;
  if (LockHandle = 0) and FileExists(LockName) and
    (not FileSize64(LockName, LengthOnDisk) or (LengthOnDisk <> 0)) then Exit;
  if LockHandle = 0 then
  begin
    LockHandle := OpenExclusive(LockName, $80000000, 0, 0, 4, $00200080, 0);
    if LockHandle = THandle(-1) then begin LockHandle := 0; Exit; end;
  end;
  Result := not FileExists(Journal) or DesktopImage(Exe) or
    (FileSize64(Journal, LengthOnDisk) and (LengthOnDisk = 320) and
     (CompareText(GetSHA256OfFile(Journal), LegacyEmptyJournal) = 0) and
     OwnedImage(ExtractFileDir(Exe), Exe));
end;

{ The old image may have been busy when the updater exited. Keep the
  journal until that exact, hash-matched file can be removed. }
function ReleaseRetainedImage(Exe: String): Boolean;
var
  Hash, Path: String;
begin
  Result := LockHandle <> 0;
  if not Result or not CommittedDesktop(Exe, Hash) then Exit;
  Path := Exe + '.ota.previous.' + Hash;
  Result := PlainPath(Path, False) and
    (not FileExists(Path) or ((CompareText(GetSHA256OfFile(Path), Hash) = 0) and DeleteFile(Path)));
end;

procedure ReleaseDesktop;
begin
  if LockHandle <> 0 then begin CloseExclusive(LockHandle); LockHandle := 0; end;
end;

procedure DiscardBackup;
begin
  if (RelayBackup <> '') and PlainPath(RelayBackup, False) and FileExists(RelayBackup) and
    (CompareText(GetSHA256OfFile(RelayBackup), PreviousRelay) = 0) then DeleteFile(RelayBackup);
  RelayBackup := '';
end;

function RestoreRelay: Boolean;
var Dir, Exe, Hash: String; RC: Integer;
begin
  Result := False;
  if not RestartOnAbort then Exit;
  Dir := RoleDir('');
  Exe := AddBackslash(Dir) + '{#RelayFile}';
  if not RegisteredHere(Dir) or not PlainPath(Exe, False) then Exit;
  if FileExists(Exe) then Hash := GetSHA256OfFile(Exe) else Hash := '';
  if CompareText(Hash, PreviousRelay) <> 0 then
  begin
    if (RelayBackup = '') or not PlainPath(RelayBackup, False) or not FileExists(RelayBackup) or
      (CompareText(GetSHA256OfFile(RelayBackup), PreviousRelay) <> 0) then Exit;
    if Hash <> '' then
      if (CompareText(Hash, RoleHash('')) <> 0) or
        not Exec(Exe, 'service stop', '', SW_HIDE, ewWaitUntilTerminated, RC) or (RC <> 0) then Exit;
    if not MoveImage(RelayBackup, Exe, 9) then Exit;
  end;
  if (CompareText(GetSHA256OfFile(Exe), PreviousRelay) <> 0) or
     not RegWriteStringValue(HKLM, SetupKey + 'Relay', 'FileHash', PreviousRelay) or
     not RegWriteStringValue(HKLM, SetupKey + 'Relay', 'Version', PreviousVersion) then Exit;
  DiscardBackup;
  Result := OwnedImage(Dir, Exe) and Exec(Exe, 'service start', '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0);
  if Result then
  begin
    RegDeleteValue(HKLM, SetupKey + 'Relay', 'Incomplete');
    RestartOnAbort := False;
  end;
end;

procedure DeinitializeSetup;
begin
  ReleaseDesktop;
  if RestartOnAbort then RestoreRelay else DiscardBackup;
end;

procedure DeinitializeUninstall;
begin
  ReleaseDesktop;
end;

function RetainedData(Dir: String): Boolean;
var
  Path, Registered, Key: String;
begin
  Result := False;
  if IsRelay then Key := 'Software\LazyWolf\RelayData'
  else if IsHost then Key := 'Software\LazyWolf\HomeData' else Exit;
  Path := AddBackslash(Dir) + 'DATA';
  Result := PlainPath(Path, True) and DirExists(Path) and
    RegQueryStringValue(HKLM, Key, 'Path', Registered) and
    (Registered <> '') and SamePath(Path, Registered);
end;

function RetryHostStart: Boolean;
var
  Failed: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM, SetupKey + 'Host', 'Incomplete', Failed) and (Failed = 1);
end;

function CanOpenConsole: Boolean;
var
  ExitCode: Integer;
  Exe: String;
begin
  Result := False;
  if not IsHost or not Started then Exit;
  Exe := ExpandConstant('{app}\{#HostFile}');
  if not OwnedImage(ExpandConstant('{app}'), Exe) then Exit;
  Result := Exec(Exe, 'service ready -name LazyWolf -console 127.0.0.1:7660',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function HasEntries(Dir: String): Boolean;
var
  Found: TFindRec;
begin
  Result := False;
  if not DirExists(Dir) then Exit;
  if not FindFirst(AddBackslash(Dir) + '*', Found) then
  begin Result := DLLGetLastError <> 2; Exit; end;
  try
    repeat
      if (Found.Name <> '.') and (Found.Name <> '..') then
      begin
        if (CompareText(Found.Name, 'DATA') <> 0) or not RetainedData(Dir) then
          begin Result := True; Exit; end;
      end;
    until not FindNext(Found);
  finally
    FindClose(Found);
  end;
end;

function RelayRetained: Boolean;
begin
  Result := IsRelay and RetainedData(RoleDir('')) and
    FileExists(AddBackslash(RoleDir('')) + 'DATA\relay.json');
end;

function RelayReady: Boolean;
var
  Exe: String;
  RC: Integer;
begin
  Result := False;
  if not IsRelay then Exit;
  Exe := ExpandConstant('{app}\{#RelayFile}');
  Result := OwnedImage(ExpandConstant('{app}'), Exe) and
    Exec(Exe, 'service ready', '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0);
  Log(Format('Relay readiness result %d', [RC]));
end;

function CanOpenRelay: Boolean;
begin
  Result := Started and RelayReady;
end;

function ValidPort(S: String): Boolean;
var N: Integer;
begin
  N := StrToIntDef(S, 0);
  Result := (N >= 1) and (N <= 65535) and (S = IntToStr(N));
end;

{ Validate the structure as the user types. A local address is a warning,
  never a barrier to installing a private or externally mapped relay. }
function ValidRelayHost(S: String; var LocalOnly: Boolean): Boolean;
var
  I, Start, Count, N, First, Second: Integer;
  Part: String;
  Numeric, AllNumeric: Boolean;
begin
  Result := False;
  LocalOnly := False;
  if (S = '') or (Length(S) > 253) then Exit;
  Start := 1;
  Count := 0;
  AllNumeric := True;
  Numeric := True;
  First := -1;
  Second := -1;
  S := S + '.';
  for I := 1 to Length(S) do
  begin
    if S[I] = '.' then
    begin
      Part := Copy(S, Start, I-Start);
      if (Length(Part) < 1) or (Length(Part) > 63) then Exit;
      if (Part[1] = '-') or (Part[Length(Part)] = '-') or (Copy(Part,1,4) = 'xn--') then Exit;
      Count := Count + 1;
      if not Numeric then AllNumeric := False;
      if Numeric then
      begin
        N := StrToIntDef(Part, -1);
        if (N < 0) or (N > 255) or (IntToStr(N) <> Part) then AllNumeric := False;
        if Count = 1 then First := N;
        if Count = 2 then Second := N;
      end;
      if I = Length(S) then Break;
      Start := I + 1;
      Numeric := True;
    end
    else
    begin
      if Pos(S[I], 'abcdefghijklmnopqrstuvwxyz0123456789-') = 0 then Exit;
      if Pos(S[I], '0123456789') = 0 then Numeric := False;
    end;
  end;
  if Numeric then
  begin
    if not AllNumeric or (Count <> 4) or (First = 0) or (First >= 224) then Exit;
    LocalOnly := (First = 10) or (First = 127) or ((First = 192) and (Second = 168)) or
      ((First = 169) and (Second = 254)) or ((First = 172) and (Second >= 16) and (Second <= 31)) or
      ((First = 100) and (Second >= 64) and (Second <= 127));
  end
  else LocalOnly := (Count = 1);
  Result := True;
end;

function RelayParameters(var Args: String): String;
var
  Address, ControlPort, PublicPort: String;
  LocalOnly: Boolean;
begin
  Args := '';
  Result := '';
  ControlPort := '39743';
  PublicPort := '39744';
  if RelayPage = nil then
  begin
    Address := Lowercase(Trim(ExpandConstant('{param:RELAYHOST|}')));
    if (Address = '') and (ExpandConstant('{param:CONTROLPORT|}') = '') and
       (ExpandConstant('{param:PUBLICPORT|}') = '') then Exit;
    ControlPort := ExpandConstant('{param:CONTROLPORT|39743}');
    PublicPort := ExpandConstant('{param:PUBLICPORT|39744}');
  end
  else
  begin
    Address := Lowercase(Trim(RelayPage.Values[0]));
    if Advanced.Checked then
    begin
      ControlPort := Trim(RelayPage.Values[1]);
      PublicPort := Trim(RelayPage.Values[2]);
    end;
  end;
  Result := '只填 IPv4 或域名，例如 relay.example.com，不加网址前缀或端口。';
  if not ValidRelayHost(Address, LocalOnly) then Exit;
  Result := '请填写两个不同的端口，范围为 1 到 65535。';
  if not ValidPort(ControlPort) or not ValidPort(PublicPort) or (ControlPort = PublicPort) then Exit;
  Args := ' -host ' + Address + ' -control-port ' + ControlPort + ' -public-port ' + PublicPort;
  Result := '';
end;

procedure RelayChanged(Sender: TObject);
var
  Args, Problem, Address: String;
  LocalOnly: Boolean;
begin
  if (RelayPage = nil) or (RelayFeedback = nil) then Exit;
  if (Sender <> nil) and PublicButton.Enabled then
  begin
    ResetPublicHint;
    if Sender = RelayPage.Edits[0] then AutoRelayHost := ''
    else UpdateDetectedRelayHost('');
  end;
  if WizardForm.CurPageID <> RelayPage.ID then Exit;
  Address := Lowercase(Trim(RelayPage.Values[0]));
  Problem := RelayParameters(Args);
  WizardForm.NextButton.Enabled := Problem = '';
  RelayFeedback.Font.Color := $70594A;
  if Address = '' then
    RelayFeedback.Caption := '填写外网能访问的地址，例如 relay.example.com。'
  else if Problem <> '' then
  begin
    RelayFeedback.Font.Color := $214DA2;
    RelayFeedback.Caption := Problem;
  end
  else if ValidRelayHost(Address, LocalOnly) and LocalOnly then
  begin
    RelayFeedback.Font.Color := $214DA2;
    RelayFeedback.Caption := '这是本地地址，外面的设备通常连不上。仅在内网使用可以继续。';
  end
  else
    RelayFeedback.Caption := '';
end;

procedure ShowAdvanced(Sender: TObject);
var I: Integer;
begin
  for I := 1 to 2 do
  begin
    RelayPage.PromptLabels[I].Visible := Advanced.Checked;
    RelayPage.Edits[I].Visible := Advanced.Checked;
  end;
  if Advanced.Checked then
    RelayFeedback.Top := RelayPage.Edits[1].Top + RelayPage.Edits[1].Height + ScaleY(8)
  else RelayFeedback.Top := Advanced.Top + Advanced.Height + ScaleY(10);
  RelayChanged(Sender);
end;

procedure AddRelayPage;
var
  ControlPort, PublicPort: String;
  I: Integer;
begin
  if not IsRelay or RelayRetained then Exit;
  { The elevated installer probes again. No detected value crosses the
    elevation boundary, and silent installs never infer an address. }
  if not WizardSilent then InspectSetup;
  RelayPage := CreateInputQueryPage(wpWelcome, '设置中继地址', NetworkSummary, '');
  RelayPage.Add('公网 IP 或域名', False);
  RelayPage.Add('家庭主机连接端口', False);
  RelayPage.Add('设备访问端口', False);
  RelayPage.Values[0] := ExpandConstant('{param:RELAYHOST|}');
  RelayPage.Edits[0].MaxLength := 253;
  ControlPort := ExpandConstant('{param:CONTROLPORT|39743}');
  PublicPort := ExpandConstant('{param:PUBLICPORT|39744}');
  RelayPage.Values[1] := ControlPort;
  RelayPage.Values[2] := PublicPort;
  Advanced := TNewCheckBox.Create(RelayPage);
  Advanced.Parent := RelayPage.Surface;
  Advanced.Caption := '自定义端口';
  Advanced.Checked := (ControlPort <> '39743') or (PublicPort <> '39744');
  AddPublicCheck(RelayPage.Surface, 0, RelayPage.Edits[0].Top + RelayPage.Edits[0].Height + ScaleY(8), RelayPage.SurfaceWidth);
  Advanced.SetBounds(0, PublicLine.Top + PublicLine.Height + ScaleY(2), ScaleX(200), ScaleY(20));
  AddNetworkDetails(RelayPage.Surface, RelayPage.SurfaceWidth - ScaleX(86), Advanced.Top - ScaleY(3));
  ShowNetworkAddress('');
  for I := 1 to 2 do
  begin
    RelayPage.PromptLabels[I].Top := Advanced.Top + ScaleY(32);
    RelayPage.PromptLabels[I].Width := (RelayPage.SurfaceWidth - ScaleX(16)) div 2;
    RelayPage.PromptLabels[I].Left := (I-1) * (RelayPage.PromptLabels[I].Width + ScaleX(16));
    RelayPage.Edits[I].SetBounds(RelayPage.PromptLabels[I].Left,
      RelayPage.PromptLabels[I].Top + RelayPage.PromptLabels[I].Height + ScaleY(4),
      RelayPage.PromptLabels[I].Width, RelayPage.Edits[0].Height);
  end;
  RelayFeedback := TNewStaticText.Create(RelayPage);
  RelayFeedback.Parent := RelayPage.Surface;
  RelayFeedback.AutoSize := False;
  RelayFeedback.WordWrap := True;
  RelayFeedback.Width := RelayPage.SurfaceWidth;
  RelayFeedback.Height := ScaleY(42);
  for I := 0 to 2 do RelayPage.Edits[I].OnChange := @RelayChanged;
  Advanced.OnClick := @ShowAdvanced;
  ShowAdvanced(nil);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var Args, Problem: String;
begin
  Result := True;
  if RelayPage = nil then Exit;
  if CurPageID = RelayPage.ID then
  begin
    Problem := RelayParameters(Args);
    if Problem <> '' then
    begin
      SuppressibleMsgBox(Problem, mbError, MB_OK, IDOK);
      Result := False;
    end;
  end;
end;

procedure InitializeWizard;
begin
  WizardForm.Font.Name := 'Microsoft YaHei UI';
  WizardForm.Caption := RoleTitle('');
  WizardForm.ReadyMemo.Font.Name := WizardForm.Font.Name;
  if not LaunchMachine then AddRelayPage;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  if LaunchMachine then
  begin
    Result := '正在打开' + RoleTitle('') + '安装向导…';
    Exit;
  end;
  if IsRelay then
  begin
    Result := '搭建中继服务器' + NewLine + NewLine;
    if RelayPage <> nil then
      Result := Result + Trim(RelayPage.Values[0]) + NewLine + '开机自动运行。装好后在「懒狼中继」中管理配对。'
    else Result := Result + '保留原有地址、端口和配对。';
  end
  else if IsHost then
  begin
    Result := '提供家里的应用' + NewLine + NewLine;
    if RegisteredHere(WizardDirValue) then
      Result := Result + '保留已有设备、应用和服务设置。'
    else Result := Result + '这台电脑将成为家庭主机，开机自动运行。只想加入别人的网络？请取消安装，选择「安装桌面客户端」。';
  end
  else if RegisteredHere(WizardDirValue) then
    Result := '更新或修复桌面客户端' + NewLine + NewLine + '已有连接会保留。请先退出桌面客户端。'
  else Result := '安装桌面客户端' + NewLine + NewLine +
    '使用或分享应用。已有连接会保留。';
  Result := Result + NewLine + NewLine + WizardDirValue;
end;

function PrepareRelay(Dir, Exe: String; Existing: Boolean): String;
var
  Helper: String;
  ExitCode: Integer;
  Retry: Cardinal;
  Incomplete: Boolean;
begin
  Result := '请先关闭中继管理窗口，再继续安装。';
  if CheckForMutexes('Global\LazyWolfRelayPanel') then Exit;
  Result := RelayParameters(RelayArgs);
  if Result <> '' then Exit;
  Result := '无法核对中继服务。原来的程序和设置已保留。';
  if not IsAdmin or not PlainPath(AddBackslash(Dir) + 'DATA', True) then Exit;
  if not Extracted then begin ExtractTemporaryFile('lw-relay-check.exe'); Extracted := True; end;
  Helper := ExpandConstant('{tmp}\lw-relay-check.exe');
  if CompareText(GetSHA256OfFile(Helper), RoleHash('')) <> 0 then Exit;
  if not Exec(Helper, 'service check -target "' + Exe + '"' + RelayArgs,
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then Exit;
  Incomplete := RegQueryDWordValue(HKLM, SetupKey + 'Relay', 'Incomplete', Retry) and (Retry = 1);
  case ExitCode of
    0: if (not Existing or Incomplete) and (RelayArgs <> '') then begin NewRelay := True; Result := ''; end;
    10: if Existing then begin StartRelay := Incomplete or RestartOnAbort; Result := ''; end;
    11: if Existing then
    begin
      Result := '更新前需要暂时断开中继。请在方便时重新安装。';
      if WizardSilent then
      begin
        if not HasSwitch('/RESTARTRELAY') then Exit;
      end
      else if MsgBox('更新会让这台中继短暂断开，完成后自动恢复。现在更新吗？',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then Exit;
      if not OwnedImage(Dir, Exe) then Exit;
      if not RegQueryStringValue(HKLM, SetupKey + 'Relay', 'Version', PreviousVersion) then Exit;
      PreviousRelay := GetSHA256OfFile(Exe);
      if CompareText(PreviousRelay, RoleHash('')) <> 0 then
      begin
        Result := '无法备份原程序，中继仍在运行。请检查安装目录。';
        if not PlainPath(Exe + '.upgrade', False) or not CopyFile(Exe, Exe + '.upgrade', True) then Exit;
        RelayBackup := Exe + '.upgrade';
        if CompareText(GetSHA256OfFile(RelayBackup), PreviousRelay) <> 0 then Exit;
      end;
      RestartOnAbort := True;
      Result := '无法安全停止中继。请稍后重试。';
      if not Exec(Exe, 'service stop', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then
      begin RestoreRelay; Exit; end;
      StartRelay := True;
      Result := '';
    end;
    12: Result := '已有其他中继服务或安装记录，无法覆盖。';
    13: Result := '端口已被占用。请返回上一步，更换端口或关闭占用它的程序。';
    14: Result := '请检查中继的公网 IP、域名和端口。';
    15: if RelayRetained and (not Existing or Incomplete) then begin NewRelay := True; Result := ''; end;
  end;
end;

procedure FinishRelay;
var
  Exe, Args: String;
  ExitCode: Integer;
begin
  if not NewRelay and not StartRelay then Exit;
  Exe := ExpandConstant('{app}\{#RelayFile}');
  if not OwnedImage(ExpandConstant('{app}'), Exe) then RaiseException('无法核对中继程序。');
  if not RegWriteStringValue(HKLM, 'Software\LazyWolf\RelayData', 'Path', ExpandConstant('{app}\DATA')) or
    not RegWriteDWordValue(HKLM, SetupKey + 'Relay', 'Incomplete', 1) then
    RaiseException('无法保存中继安装记录。');
  if NewRelay then Args := 'service install' + RelayArgs else Args := 'service start';
  Started := Exec(Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  Log(Format('Relay startup result %d', [ExitCode]));
  if Started then Started := RelayReady;
  if Started then
  begin
    RestartOnAbort := False;
    DiscardBackup;
    RegDeleteValue(HKLM, SetupKey + 'Relay', 'Incomplete');
  end
  else if RestoreRelay then InstallProblem := '已恢复原来的中继服务和设置。请稍后再试。'
  else InstallProblem := '请检查端口是否可用，再运行一次安装程序。中继设置会保留。';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Dir, Exe, Helper, OldVersion: String;
  ExitCode: Integer;
  Old, Latest: Int64;
  Existing: Boolean;
begin
  if LaunchMachine then begin Result := ''; Exit; end;
  NewRelay := False;
  StartRelay := False;
  NewHost := False;
  RetryStart := False;
  ReleaseDesktop;
  Dir := RemoveBackslashUnlessRoot(WizardDirValue);
  Exe := AddBackslash(Dir) + RoleFile('');
  Result := '安装位置不匹配。请重新打开安装程序。';
  if not SamePath(Dir, RoleDir('')) or not PlainPath(Dir, True) or not PlainPath(Exe, False) then Exit;
  Existing := RegisteredHere(Dir);
#ifdef HostBootstrap
  { A role or retained configuration may have appeared during elevation. }
  if Existing or RegKeyExists(HKLM, 'Software\LazyWolf\HomeData') or
    DirExists(AddBackslash(Dir) + 'DATA') then
  begin
    Result := '已检测到家庭主机或旧数据，请使用完整安装包。';
    Exit;
  end;
#endif
  Result := '这个文件夹不属于当前安装，已保留原文件。请先检查安装位置。';
  if Existing then
  begin
    if not FileExists(Exe) then Exit;
    if IsJoin and not HoldDesktop(Exe) then
    begin Result := '懒狼更新尚未完成。请打开懒狼，等更新结束后重试。'; Exit; end;
    if not OwnedImage(Dir, Exe) then Exit;
    if not RegQueryStringValue(HKA, SetupKey + RoleKey(''), 'Version', OldVersion) then Exit;
    Result := '已有更新的版本，请使用最新版安装包。';
    if not StrToVersion(OldVersion, Old) or not StrToVersion('{#MyAppVersion}', Latest) or
      (ComparePackedVersion(Old, Latest) > 0) then Exit;
  end
  else if RegKeyExists(HKA, SetupKey + RoleKey('')) or HasEntries(Dir) then
  begin
    if RetainedData(Dir) and FileExists(AddBackslash(Dir) + 'unins000.exe') then
      Result := '上次卸载可能还没结束。请稍等片刻再试，原有数据会保留。';
    Exit;
  end;
  if IsJoin then
  begin
    if Existing then
    begin
      Result := '这台电脑已有更新的客户端。请直接打开懒狼。';
      if not GetPackedVersion(Exe, Old) or not StrToVersion('{#DesktopVersion}', Latest) or
        (ComparePackedVersion(Old, Latest) > 0) then Exit;
      Result := '无法清理上次更新。请先退出懒狼再重试。';
      if not ReleaseRetainedImage(Exe) then Exit;
    end;
    Result := '';
    Exit;
  end;
  if IsRelay then begin Result := PrepareRelay(Dir, Exe, Existing); Exit; end;
  Result := '无法核对家庭主机。原有服务和设置没有改变。';
  if not IsAdmin or not PlainPath(AddBackslash(Dir) + 'DATA', True) then Exit;
  if not Extracted then begin ExtractTemporaryFile('lw-preflight.exe'); Extracted := True; end;
  Helper := ExpandConstant('{tmp}\lw-preflight.exe');
  if CompareText(GetSHA256OfFile(Helper), RoleHash('')) <> 0 then Exit;
  if not Exec(Helper, 'service check -name LazyWolf -target "' + Exe + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then Exit;
  case ExitCode of
    0: if not Existing or RetryHostStart then begin NewHost := True; Result := ''; end
       else Result := '原来的家庭主机服务未找到，请先修复原安装。';
    10: if Existing then begin RetryStart := RetryHostStart; Result := ''; end;
    11: Result := '家庭主机正在使用中。请先停止懒狼服务再安装，现有连接未中断。';
    12: Result := '这台电脑已有其他懒狼服务，不能覆盖。';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Exe, Args, Helper: String;
  ExitCode: Integer;
begin
  if LaunchMachine and (CurStep = ssInstall) then OpenMachineSetup;
  if CurStep <> ssPostInstall then Exit;
  if IsRelay then begin FinishRelay; Exit; end;
  if IsJoin and (LockHandle <> 0) then
  begin
    Exe := ExpandConstant('{app}\{#ClientFile}');
    if FileExists(Exe + '.ota.json') and not DesktopImage(Exe) and OwnedImage(ExpandConstant('{app}'), Exe) then
      DeleteFile(Exe + '.ota.json');
    ReleaseDesktop;
  end;
  { Both fresh installs and stopped upgrades must verify the image before
    executing it. Never give a discovered program the ability to self-repair. }
  if IsHost then
  begin
    Exe := ExpandConstant('{app}\{#HostFile}');
    Helper := ExpandConstant('{tmp}\lw-preflight.exe');
    if not IsAdmin or not Extracted or not PlainPath(Helper, False) or
      not OwnedImage(ExpandConstant('{app}'), Exe) or
      (CompareText(GetSHA256OfFile(Helper), '{#HostHash}') <> 0) or
      (CompareText(GetSHA256OfFile(Exe), '{#HostHash}') <> 0) or
      not Exec(Helper, 'service setup-image -sha256 {#HostHash}', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
      (ExitCode <> 0) then
      RaiseException('家庭主机程序权限未通过检查。请使用原管理员账户重新安装。');
  end;
  if not IsHost or not (NewHost or RetryStart) then Exit;
  Exe := ExpandConstant('{app}\{#HostFile}');
  if not OwnedImage(ExpandConstant('{app}'), Exe) then RaiseException('无法核对服务程序。');
  if not RegWriteStringValue(HKLM, 'Software\LazyWolf\HomeData', 'Path', ExpandConstant('{app}\DATA')) or
    not RegWriteDWordValue(HKLM, SetupKey + 'Host', 'Incomplete', 1) then
    RaiseException('无法保存家庭主机安装记录。');
  if RetryStart then Args := 'service start -name LazyWolf -console 127.0.0.1:7660'
  else Args := 'service install -name LazyWolf -display LazyWolf -data "' + ExpandConstant('{app}\DATA') +
    '" -console 127.0.0.1:7660 -wg-listen 0.0.0.0 -allow-lan -start';
  Started := Exec(Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  if Started then RegDeleteValue(HKLM, SetupKey + 'Host', 'Incomplete')
  else InstallProblem := '家庭主机服务未能启动。检查系统服务和端口后，请重新打开安装程序。';
end;

function GetCustomSetupExitCode: Integer;
begin
  if InstallProblem <> '' then Result := 1 else Result := 0;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if RelayPage <> nil then
  begin
    if CurPageID = RelayPage.ID then RelayChanged(nil)
    else WizardForm.NextButton.Enabled := True;
  end;
  { Inno shows a fallback page when every interactive page was skipped.
    Advance only the handoff. Never accept the actual install for the user. }
  if LaunchMachine and (CurPageID = wpReady) then
  begin
    WizardForm.NextButton.Caption := '继续';
    PostMessage(WizardForm.NextButton.Handle, $00F5, 0, 0);
    Exit;
  end;
  if CurPageID <> wpFinished then Exit;
  if InstallProblem <> '' then
  begin
    if IsRelay then WizardForm.FinishedHeadingLabel.Caption := '中继安装未完成'
    else WizardForm.FinishedHeadingLabel.Caption := '家庭主机尚未启动';
    WizardForm.FinishedLabel.Caption := InstallProblem;
  end
  else if IsRelay then
  begin
    if Started then WizardForm.FinishedLabel.Caption := '独立中继已就绪。在「懒狼中继」中查看连接和配对状态。'
    else WizardForm.FinishedLabel.Caption := '已保留原有设置。中继服务仍处于停止状态。';
  end
  else if IsJoin and not CanLaunchDesktop then
    WizardForm.FinishedLabel.Caption := '请从 Windows 开始菜单打开「懒狼」。管理本机组件无需加入网络。'
  else if IsHost and not Started then
    WizardForm.FinishedLabel.Caption := '已保留原来的设置。家庭主机服务仍处于停止状态。';
end;

function InitializeUninstall: Boolean;
var
  Dir, Exe: String;
begin
  Dir := ExpandConstant('{app}');
  if not IsAdminInstallMode then SelectedRole := 'join'
  else if SamePath(Dir, ExpandConstant('{commonpf}\LazyWolfRelay')) then SelectedRole := 'relay'
  else SelectedRole := 'host';
  Exe := AddBackslash(Dir) + RoleFile('');
  Result := SamePath(Dir, RoleDir('')) and PlainPath(Dir, True) and OwnedImage(Dir, Exe);
  if Result and IsRelay and CheckForMutexes('Global\LazyWolfRelayPanel') then
  begin
    SuppressibleMsgBox('请先关闭中继管理窗口，再卸载中继。', mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  if Result and IsJoin then Result := HoldDesktop(Exe);
  if not Result then
    SuppressibleMsgBox('无法确认安装归属，或更新尚未结束。请用安装时的账户重试。程序和数据已保留。', mbError, MB_OK, IDOK);
end;

{ Inno can report a successful uninstall even if an in-use program is
  left behind. Do this before Setup removes the ownership registration,
  so a blocked removal can be safely retried by the same uninstaller. }
procedure RemoveOwnedProgram(Exe: String);
begin
  if OwnedImage(ExpandConstant('{app}'), Exe) and DeleteFile(Exe) then Exit;
  SuppressibleMsgBox('未能移除程序。请退出懒狼后重试卸载。原有数据已保留。', mbError, MB_OK, IDOK);
  Abort;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Exe: String;
  ExitCode: Integer;
begin
  if IsJoin then
  begin
    Exe := ExpandConstant('{app}\{#ClientFile}');
    if CurUninstallStep = usUninstall then
    begin
      if not OwnedImage(ExpandConstant('{app}'), Exe) or not HoldDesktop(Exe) or
        not ReleaseRetainedImage(Exe) then Abort;
      RemoveOwnedProgram(Exe);
    end
    else if (CurUninstallStep = usPostUninstall) and (LockHandle <> 0) and not FileExists(Exe) then
    begin
      if FileExists(Exe + '.ota.json') then DeleteFile(Exe + '.ota.json');
      ReleaseDesktop;
      DeleteFile(Exe + '.ota.lock');
      RemoveDir(ExpandConstant('{app}'));
    end;
    Exit;
  end;
  if CurUninstallStep <> usUninstall then Exit;
  if IsRelay then
  begin
    Exe := ExpandConstant('{app}\{#RelayFile}');
    if not OwnedImage(ExpandConstant('{app}'), Exe) or
      not Exec(Exe, 'service uninstall', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then
    begin
      SuppressibleMsgBox('未能移除中继服务。程序和数据已保留。', mbError, MB_OK, IDOK);
      Abort;
    end;
    RemoveOwnedProgram(Exe);
    Exit;
  end;
  Exe := ExpandConstant('{app}\{#HostFile}');
  if not OwnedImage(ExpandConstant('{app}'), Exe) or
    not Exec(Exe, 'service uninstall -name LazyWolf', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
    (ExitCode <> 0) then
  begin
    SuppressibleMsgBox('未能安全移除家庭主机服务。程序和数据已保留。', mbError, MB_OK, IDOK);
    Abort;
  end;
  RemoveOwnedProgram(Exe);
end;

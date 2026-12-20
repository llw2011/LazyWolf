// These are static packaging contracts. They run on the normal offline test
// path without executing Setup, touching SCM or requiring an administrator.
package installer

import (
	"os"
	"strings"
	"testing"
)

func recipe(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("lazywolf-server.iss")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func TestSetupInstalledRoleManagement(t *testing.T) {
	s := recipe(t)
	requireSequence(t, s, "function CheckedRoleHelper", "GetSHA256OfFile(Helper)", "{#ClientHash}",
		"if not CheckedRoleHelper(Helper) then Exit", "'-setup-roles'", "GetArrayLength(Output.StdOut) <> 5",
		"LWROLES1", "function OpenLocalRole", "if CheckedRoleHelper(Helper)", "'-setup-open ' + Role")
	requireSequence(t, s, "function RoleAction", "Result := 'install'", "State = 'newer'", "else if RepairMode then Exit",
		"State = 'installed'", "Result := 'open'", "Title := '打开懒狼'", "Title := '管理家庭主机'", "Title := '管理独立中继'",
		"if State = 'older' then Title := '更新'", "Action := RoleAction(Role, State)", "if Action = 'install'", "OpenLocalRole(Role)")
	if strings.Contains(s, "or (State = 'older')") || !strings.Contains(s, "IsJoin and not CanLaunchDesktop") {
		t.Fatal("keep upgrades distinct from opening the current client and guide administrator installs")
	}
}

func TestSetupRolePayloads(t *testing.T) {
	s := recipe(t)
	for _, line := range []string{
		"PrivilegesRequired=lowest", "PrivilegesRequiredOverridesAllowed=commandline",
		"UsePreviousPrivileges=no", "UsePreviousAppDir=no", "DisableDirPage=yes",
		"AppId={code:RoleId}", "DefaultDirName={code:RoleDir}",
	} {
		if !strings.Contains(s, "\n"+line+"\n") {
			t.Errorf("missing role setting %q", line)
		}
	}
	counts := map[string]int{}
	section := ""
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if line == "" || strings.HasPrefix(line, ";") || line == "#ifndef HostBootstrap" || line == "#endif" {
			continue
		}
		switch section {
		case "[Files]":
			switch {
			case line == `Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion`:
				counts["license"]++
			case line == `Source: "..\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion`:
				counts["notices"]++
			case strings.Contains(line, "Flags: dontcopy"):
				if !strings.Contains(line, `DestName: "lw-preflight.exe"`) && !strings.Contains(line, `DestName: "lw-relay-check.exe"`) &&
					!strings.HasPrefix(line, `Source: "{#SourceDesktopExe}"; DestName: "lw-role-check.exe"; Flags: dontcopy`) {
					t.Errorf("unexpected preflight image: %s", line)
				}
			case strings.HasPrefix(line, `Source: "{#SourceExe}"`) && strings.HasSuffix(line, "Check: IsHost"):
				counts["host"]++
			case strings.HasPrefix(line, `Source: "{#SourceDesktopExe}"`) && strings.HasSuffix(line, "Check: IsJoin"):
				counts["join"]++
			case strings.HasPrefix(line, `Source: "{#SourceRelayExe}"`) && strings.HasSuffix(line, "Check: IsRelay"):
				counts["relay"]++
			default:
				t.Errorf("unscoped payload: %s", line)
			}
		case "[Icons]", "[Run]":
			if !strings.Contains(line, "Check: ") || strings.Contains(line, "{#HostFile}") {
				t.Errorf("unscoped action or command window: %s", line)
			}
			if section == "[Run]" && !strings.Contains(line, "skipifsilent") {
				t.Errorf("silent install would open a window: %s", line)
			}
		}
	}
	if counts["license"] != 1 || counts["notices"] != 1 || counts["relay"] != 1 || counts["host"] != 1 || counts["join"] != 1 {
		t.Fatalf("unexpected payloads: %v", counts)
	}
}

func TestSetupBootstrapOnlyInstallsFreshHost(t *testing.T) {
	s := recipe(t)
	requireSequence(t, s, "#ifdef HostBootstrap", "#ifndef LazyWolfSignWindows", "#error",
		"OutputBaseFilename=LazyWolf-Setup-Host-{#MyAppVersion}",
		"function InitializeSetup:", "SelectedRole := Lowercase(", "#ifdef HostBootstrap",
		"if (SelectedRole <> 'host') or not WizardSilent or not IsAdminInstallMode then Exit;", "#endif",
		"SelectedRole := ChooseRole;", "function PrepareToInstall(", "Existing := RegisteredHere(Dir);",
		"#ifdef HostBootstrap", "if Existing or RegKeyExists(HKLM, 'Software\\LazyWolf\\HomeData') or",
		"DirExists(AddBackslash(Dir) + 'DATA') then", "Exit;", "#endif")
	_, sections, _ := strings.Cut(s, "[Files]")
	sections, _, _ = strings.Cut(sections, "[Code]")
	fullOnly := false
	for _, line := range strings.Split(sections, "\n") {
		switch strings.TrimSpace(line) {
		case "#ifndef HostBootstrap":
			fullOnly = true
		case "#endif":
			fullOnly = false
		default:
			if !fullOnly && (strings.Contains(line, "Relay") || strings.Contains(line, "ClientFile") ||
				strings.Contains(line, "IsJoin") || strings.Contains(line, "Desktop")) {
				t.Errorf("unrelated payload in host bootstrap: %s", line)
			}
		}
	}
}

func TestSetupDoesNotManageUnrelatedServicesOrRemoveUserData(t *testing.T) {
	s := strings.ToLower(recipe(t))
	for _, forbidden := range []string{"deltree(", "[uninstalldelete]", "{cmd}", "netsh ", "lazywolfclient"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("review unsafe or unscoped setup operation %q", forbidden)
		}
	}
	for _, required := range []string{"service check -name lazywolf -target", "service ready -name lazywolf -console",
		"if not samepath(dir, roledir(''))", "not ownedimage(", "not holddesktop(", "not retaineddata(dir)",
		"if not ishost or not (newhost or retrystart) then exit", "if curuninstallstep <> usuninstall then exit"} {
		if !strings.Contains(s, required) {
			t.Errorf("missing setup guard %q", required)
		}
	}
}

func TestSetupChecksHostImageBeforeStartingOrLeavingStopped(t *testing.T) {
	requireSequence(t, recipe(t), "procedure CurStepChanged(", "if CurStep <> ssPostInstall then Exit;",
		"if IsHost then", "not PlainPath(Helper, False)", "not OwnedImage(",
		"CompareText(GetSHA256OfFile(Helper), '{#HostHash}')",
		"CompareText(GetSHA256OfFile(Exe), '{#HostHash}')",
		"Exec(Helper, 'service setup-image -sha256 {#HostHash}'", "(ExitCode <> 0)",
		"RaiseException(", "if not IsHost or not (NewHost or RetryStart) then Exit;",
		"Started := Exec(Exe, Args")
}

func TestSetupRoleAdviceNeverChoosesForUser(t *testing.T) {
	s := recipe(t)
	for _, line := range []string{
		"ExecAndCaptureOutput(Helper, 'service setup-info'", "GetSHA256OfFile(Helper), '{#HostHash}'",
		"DetectButton.OnClick := @CheckThisComputer", "case Picker.ShowModal of",
		"if not WizardSilent then InspectSetup;",
		"if not IsRelay or RelayRetained then Exit;", "WizardForm.NextButton.Enabled := Problem = ''",
		"RelayPage.Edits[I].OnChange := @RelayChanged", "下一步可用公网地址或域名",
	} {
		if !strings.Contains(s, line) {
			t.Errorf("missing setup hint contract %q", line)
		}
	}
	for _, forbidden := range []string{"RelayButton.Enabled", "JoinButton.Enabled", "HostButton.Enabled", "Log(LocalIP", "Log(NetworkSummary", "Log(PublicLine", "出口待确认", "RelayPage.Values[0] := LocalIP"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("advice improperly enforces a choice or logs an address: %s", forbidden)
		}
	}
}

func requireSequence(t *testing.T, s string, steps ...string) {
	t.Helper()
	for _, step := range steps {
		_, rest, ok := strings.Cut(s, step)
		if !ok {
			t.Fatalf("missing or out of order in setup script: %q", step)
		}
		s = rest
	}
}

func TestSetupNetworkSummaryAndDetails(t *testing.T) {
	s := recipe(t)
	requireSequence(t, s,
		"function ReadLocalAddresses(", "Length(Addresses) > 511", "if N >= 32 then Exit;",
		"if not ValidDisplayIP(Item) then Exit;", "if Items[I] = Item then Exit;", "if not Found then Exit;",
		"LocalAddresses := Items;", "LocalIP := Preferred;",
		"function InspectSetup:", "CurrentRouteIP := '';", "SetArrayLength(LocalAddresses, 0);",
		"GetArrayLength(Output.StdOut) <> 7", "Output.StdOut[0] <> 'LW2'",
		"if not ReadLocalAddresses(Output.StdOut[5], Output.StdOut[6]) then Exit;",
		"function MainAddress:", "Result := CurrentRouteIP;", "if Result = '' then Result := LocalIP;",
		"function NetworkSummary:", "联网地址", "本机地址", "暂未确认联网地址",
		"function OtherAddresses:", "if LocalAddresses[I] = MainAddress then Continue;",
		"procedure ShowNetworkDetails(", "if WizardSilent or (OtherAddresses = '') then Exit;",
		"Primary.Caption := NetworkSummary;", "Addresses.ReadOnly := True;", "Addresses.Text := OtherAddresses;",
		"Rows > 5", "ssVertical", "Dialog.ShowModal;", "finally", "Dialog.Free;",
		"DetailsButton.Caption := '网络详情'", "DetailsButton.OnClick := @ShowNetworkDetails",
		"procedure ShowNetworkAddress(", "CurrentRouteIP := RouteIP", "AddressLine.Caption := NetworkSummary",
		"RelayPage.Description := NetworkSummary", "DetailsButton.Visible := OtherAddresses <> '';",
		"procedure DetectPublicIP(", "DetailsButton.Enabled := False;", "ShowNetworkAddress('');",
		"ReadOK := ReadPublicIP(", "InspectSetup;", "ShowNetworkAddress('');", "if not ReadOK then",
		"Provider = 'conflict'", "Exit;", "ShowNetworkAddress(RouteIP);",
		"finally", "DetailsButton.Enabled := True;",
		"procedure CheckThisComputer(", "InspectSetup;", "ShowNetworkAddress('');",
		"AddNetworkDetails(Picker,", "AddNetworkDetails(RelayPage.Surface,")
	details, _, _ := strings.Cut(s, "procedure AddNetworkDetails(")
	_, details, _ = strings.Cut(details, "procedure ShowNetworkDetails(")
	for _, op := range []string{"Exec", "InspectSetup", "ReadPublicIP", "DetectPublicIP", "Log("} {
		if strings.Contains(details, op) {
			t.Errorf("network details must use only the local snapshot: %s", op)
		}
	}
	for _, field := range []string{"CurrentRouteIP", "LocalAddresses", "RouteIP", "MainAddress", "OtherAddresses"} {
		if strings.Contains(s, "Log("+field) || strings.Contains(s, "RelayPage.Values[0] := "+field) ||
			strings.Contains(s, "DetectedHost := "+field) {
			t.Errorf("display-only address used as relay host or logged: %s", field)
		}
	}
}

func TestSetupPublicIPUsesPackagedOriginOnlyOnClick(t *testing.T) {
	s := recipe(t)
	if strings.Count(s, "ReadPublicIP(") != 2 || strings.Count(s, "DetectPublicIP(") != 1 ||
		strings.Count(s, "service setup-public-ip") != 1 || strings.Count(s, "@DetectPublicIP") != 1 ||
		strings.Count(s, "service setup-reach") != 1 || strings.Count(s, "Command :=") != 2 {
		t.Fatal("network checks require an explicit click and fixed helper commands")
	}
	// The separate UAC launcher still needs the executable path.
	lookup, _, _ := strings.Cut(s, "procedure UpdateDetectedRelayHost")
	if strings.Contains(lookup, "{srcexe}") || strings.Contains(s, "LAZYWOLF_SETUP_SOURCE") {
		t.Fatal("public lookup must not depend on how the installer was downloaded")
	}
	requireSequence(t, s,
		"#ifndef SetupIPOrigin", `#define SetupIPOrigin ""`, "#endif",
		"function CheckDefaultPorts:", `#if SetupIPOrigin != ""`, "Result := True;", "if RelayPage = nil then Exit;",
		"if Advanced = nil then begin Result := False; Exit; end;", "if Advanced.Checked then",
		"Trim(RelayPage.Values[1]) = '39743'", "Trim(RelayPage.Values[2]) = '39744'",
		"#else", "Result := False;", "#endif",
		"function ReadPublicIP(", "if WizardSilent then Exit;", "Command := 'service setup-public-ip';",
		`#if SetupIPOrigin != ""`, "if CheckPorts then Command := 'service setup-reach';", "#else", "if CheckPorts then Exit;", "#endif",
		"GetSHA256OfFile(Helper), '{#HostHash}'", "Previous := GetEnv('LAZYWOLF_SETUP_IP_ORIGIN')",
		"if not SetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', '{#SetupIPOrigin}') then Exit;",
		"try", "if CheckPorts then", "ExecAndLogOutput(Helper, Command, ExpandConstant('{tmp}'),",
		"ewWaitUntilTerminated, RC, @CollectReachLine)", "else",
		"ExecAndCaptureOutput(Helper, Command, ExpandConstant('{tmp}'),", "finally",
		"SetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', Previous)", "UnsetSetupEnv('LAZYWOLF_SETUP_IP_ORIGIN', 0)",
		"procedure DetectPublicIP(", "if WizardSilent or not PublicButton.Enabled then Exit;",
		"CheckPorts := CheckDefaultPorts;", "PublicButton.Enabled := False;", "ReadPublicIP(CheckPorts, Address, Provider, Comparison, Reach, RouteIP)",
		"procedure ResetPublicHint;", "PublicButton.Caption := '检测公网 IP'", `#if SetupIPOrigin != ""`,
		"先查官网", "花生壳、3322 和 IP111", "if CheckDefaultPorts then", "PublicButton.Caption := '检测中继'",
		"官网临时测试 TCP 39743 和 39744", "不改网络设置", "通过后自动填入空白地址", "自定义端口需自行从外网验证", "#else",
		"只查询公网 IPv4，不验证端口", "先查花生壳和 3322，必要时补查 IP111", "#endif",
		"PublicButton.OnClick := @DetectPublicIP;")
}

func TestSetupRelayWaitsForWindowsDecision(t *testing.T) {
	s := recipe(t)
	if strings.Contains(s, "ReachConfirmed") {
		t.Fatal("must not reuse a previous decision while Windows may be asking again")
	}
	callback, _, _ := strings.Cut(s, "function ReadPublicIP(")
	_, callback, _ = strings.Cut(callback, "procedure ConfirmReachReady(")
	for _, unsafe := range []string{"Log(", "Exec(", "Sleep(", "GetEnv(", "SetSetupEnv("} {
		if strings.Contains(callback, unsafe) {
			t.Errorf("unexpected operation in readiness callback: %s", unsafe)
		}
	}
	requireSequence(t, callback,
		`OpenReachEvent($0002, 0, 'Local\LazyWolfReach-Stop-' + EventID)`,
		`OpenReachEvent($0002, 0, 'Local\LazyWolfReach-Go-' + EventID)`,
		"正在等待确认",
		"TaskDialogMsgBox('先处理 Windows 防火墙提示'", "没有提示可直接继续", "90 秒",
		"MB_OKCANCEL, ['继续检测', '取消'], 0) = IDOK", "if ContinueCheck then",
		"ReachContinued := SignalReachEvent(GoEvent) <> 0", "finally", "CloseExclusive(GoEvent)",
		"finally", "if not ReachContinued then SignalReachEvent(StopEvent)", "CloseExclusive(StopEvent)",
		"procedure CollectReachLine(", "if Error or ReachError or WizardSilent or (Length(S) > 40)",
		"if Copy(S, 1, 8) = 'LWREADY:'", "if not FirstLine or (N <> 0) or ReachReadySeen or (Length(S) <> 40) then Exit;",
		"Copy(S, 9, 32)", "for I := 1 to 32", "'0123456789abcdef'", "ReachReadySeen := True;",
		"ConfirmReachReady(EventID)", "if N >= 6 then", "ReachLines[N] := S;")
	requireSequence(t, s,
		"ReachReadySeen := False;", "ReachContinued := False;", "ExecAndLogOutput(Helper, Command,",
		"if ReachError or (GetArrayLength(ReachLines) <> 6) then Exit;", "finally", "SetArrayLength(ReachLines, 0);",
		"ReachReadySeen and not ReachContinued", "Reach = 'ok'", "Reach = 'blocked'", "then Exit;",
		"else if Reach <> 'lookup' then Exit;")
}

func TestSetupRelayResultRejectsAmbiguousEvidence(t *testing.T) {
	s := recipe(t)
	requireSequence(t, s,
		"function ReadPublicIP(", "if (RC <> 0) or Output.Error then Exit;",
		"GetArrayLength(Output.StdOut) <> 6", "Output.StdOut[0] <> 'LWIP4'",
		"Provider := Output.StdOut[1]", "Address := Output.StdOut[2]", "Comparison := Output.StdOut[3]",
		"Reach := Output.StdOut[4]", "RouteIP := ''", "if CheckPorts then",
		"Reach <> 'ok'", "Reach <> 'control'", "Reach <> 'device'",
		"Reach <> 'self'", "Reach <> 'same'", "Reach <> 'cooldown'", "Reach <> 'changed'",
		"Reach <> 'expired'", "Reach <> 'cancelled'", "Reach <> 'firewall'", "Reach <> 'misrouted'",
		"Reach <> 'blocked'", "Reach <> 'busy'", "Reach <> 'proxy'", "Reach <> 'unknown'", "then Exit;",
		"if (Reach <> 'unknown') and (Reach <> 'self') and (Provider <> 'official') then Exit;",
		"else if Reach <> 'lookup' then Exit;", "if Output.StdOut[5] <> '-'", "Reach <> 'blocked'", "Reach <> 'control'", "Reach <> 'device'",
		"Reach <> 'firewall'", "Reach <> 'misrouted'", "Reach <> 'ok'", "then Exit;",
		"(Provider <> 'official') and (Provider <> 'pair') then Exit;", "if not ValidDisplayIP(Output.StdOut[5]) then Exit;",
		"RouteIP := Output.StdOut[5]",
		"(Provider = 'conflict') or (Provider = 'unknown')", "(Address = '-') and (Comparison = 'unknown')",
		"(Provider <> 'oray') and (Provider <> '3322') and (Provider <> 'ip111')",
		"Pos(Address[I], '0123456789.')", "ValidRelayHost(Address, LocalOnly) and not LocalOnly",
		"procedure ShowRelayResult(", "if Reach = 'ok' then", "可以搭建中继", "已保留你填写的地址",
		"Reach = 'self'", "Prefix := ''", "无法自测", "请从其他网络验证", "Reach = 'same'", "可能共用网络出口",
		"Reach = 'cooldown'", "请等 5 秒再试", "Reach = 'changed'", "网络出口已变化",
		"Reach = 'expired'", "等待确认超时", "Reach = 'cancelled'", "已取消检测",
		"Reach = 'firewall'", "有防火墙阻止规则", "lw-preflight.exe", "Reach = 'misrouted'", "端口转发有误",
		"Reach = 'busy'", "打开「懒狼中继」", "Reach = 'proxy'", "无法确认直连", "Reach = 'unknown'", "外网连接未确认",
		"Reach = 'control' then Ports := '39744'", "Reach = 'device' then Ports := '39743'",
		"两个端口均未连通", "RouteIP <> ''", "LocalOnly and (Pos('100.', RouteIP)", "运营商",
		"LocalOnly or ((RouteIP = '') and (Comparison = 'different'))", "核对路由器", "转到本机", "请核对防火墙")
}

func TestSetupPublicIPOnlyReplacesUneditedVerifiedAddress(t *testing.T) {
	s := recipe(t)
	if strings.Count(s, "RelayPage.Values[0] :=") != 2 || strings.Count(s, "DetectedHost :=") != 2 {
		t.Fatal("unexpected relay address assignment")
	}
	requireSequence(t, s,
		"procedure UpdateDetectedRelayHost(", "if RelayPage = nil then Exit;",
		"if ExpandConstant('{param:RELAYHOST|}') <> '' then Exit;", "RelayPage.Values[0] <> AutoRelayHost",
		"then Exit;", "RelayPage.Values[0] := Value;", "AutoRelayHost := Value;",
		"procedure DetectPublicIP(", "DetectedHost := '';", "try", "提供家里的应用",
		"Advanced.Enabled := False;", "RelayPage.Edits[I].Enabled := False;", "WizardForm.NextButton.Enabled := False;",
		"if CheckPorts and (Reach = 'self') then", "ShowRelayResult(Address, Comparison, Reach, RouteIP);", "Exit;",
		"Provider = 'unknown'", "未查到公网 IPv4", "Exit;", "Provider = 'conflict'", "手动核实外网能访问的地址", "Exit;",
		"if CheckPorts then", "ShowRelayResult(Address, Comparison, Reach, RouteIP);", "if (Provider = 'official') and (Reach = 'ok') then",
		"DetectedHost := Address;", "搭建中继服务器", "Exit;", "仅查询出口地址",
		"finally", "UpdateDetectedRelayHost(DetectedHost);", "PublicButton.Enabled := True;",
		"Advanced.Enabled := True;", "RelayPage.Edits[I].Enabled := True;", "RelayChanged(nil);",
		"procedure RelayChanged(Sender: TObject);", "if (Sender <> nil) and PublicButton.Enabled then",
		"ResetPublicHint;", "if Sender = RelayPage.Edits[0] then AutoRelayHost := ''", "else UpdateDetectedRelayHost('');",
		"procedure ShowAdvanced(", "RelayChanged(Sender);", "RelayPage.Values[0] := ExpandConstant('{param:RELAYHOST|}');",
		"Advanced := TNewCheckBox.Create(RelayPage);", "Advanced.Checked := (ControlPort <> '39743') or (PublicPort <> '39744');",
		"AddPublicCheck(RelayPage.Surface,",
		"RelayPage.Edits[I].OnChange := @RelayChanged", "Advanced.OnClick := @ShowAdvanced;")
}

func TestSetupThreeExplicitChoicesAndIsolatedRelay(t *testing.T) {
	s := recipe(t)
	if strings.Count(s, ":= RoleButton(") != 3 || strings.Count(s, "Y := DescribeRole(") != 3 {
		t.Fatal("expected three role choices")
	}
	for _, line := range []string{
		"SelectedRole := ChooseRole", "if (SelectedRole = 'join') and IsAdminInstallMode then Exit",
		"Source := ExpandConstant('{srcexe}');", "Params := '/ALLUSERS /ROLE=' + SelectedRole;",
		"ShellExec('runas', Source, Params", "if WizardSilent or HasSwitch('/CURRENTUSER') then Exit",
		"if LaunchMachine and (CurStep = ssInstall) then OpenMachineSetup;",
		"if LaunchMachine and (CurPageID = wpReady) then", "if RetainedData(Dir) and FileExists(",
		"if not LaunchMachine then AddRelayPage;", "if LaunchMachine then begin Result := ''; Exit; end;",
		"if IsRelay then Result := RelayId", "if IsRelay then Result := 'Relay'",
		"if IsRelay then Result := '{#RelayHash}'", "if IsRelay then Result := '{#RelayFile}'",
		`ExpandConstant('{commonpf}\LazyWolfRelay')`, `Software\LazyWolf\RelayData`, "service check -target",
		"not ValidPort(ControlPort)", "not ValidPort(PublicPort)", "ControlPort = PublicPort",
		"CompareText(GetSHA256OfFile(Helper), RoleHash(''))", "if RelayRetained and",
		"if not HasSwitch('/RESTARTRELAY') then Exit", "if not RestartOnAbort then Exit",
		"not Exec(Exe, 'service uninstall'", "if IsRelay then begin FinishRelay; Exit; end;",
		"if IsRelay then Key :=", "not MoveImage(RelayBackup, Exe, 9)", "else if RestoreRelay then",
		"CheckForMutexes('Global\\LazyWolfRelayPanel')", "if (SelectedRole <> 'relay') and",
		"if Started then Started := RelayReady;", "Result := Started and RelayReady;",
	} {
		if !strings.Contains(s, line) {
			t.Errorf("missing three-role contract %q", line)
		}
	}
	for _, bad := range []string{"PrivilegesRequiredOverridesAllowed=dialog", "GetCmdTail", "/RELAYCODE", "-invite-out", "-interactive"} {
		if strings.Contains(s, bad) {
			t.Errorf("unexpected setup behavior %s", bad)
		}
	}
}

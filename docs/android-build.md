# Android 客户端构建与测试

Android 源码为 **0.1.5 / versionCode 18**；正常应用 ID 为 `local.lazywolf.client`。Windows 桌面与服务端保持 0.1.2，没有统一的 0.1.5 全平台包。此公开快照不包含安装包、签名材料或私有设备验收记录。

使用时长默认关闭。`.usage.AppLimitService` 仅使用应用和窗口标识、类型及活动/焦点状态，不读取节点、文字、密码或截图，不模拟触摸。系统能力声明用于取得窗口列表。无法确认前台或保存失败时不执行限额；不确定片段不计入，可能少计。仅在本机保存每日累计，不修改厂商健康使用设置。升级后需按系统提示重新授权。

已有特定测试手机上的 HOME、静音通知与点击入口、短取消/关闭及服务绑定时卸载清理证据；旧候选的长计时与失败结果不能混算为当前包通过。跨日、撤权、进程重启、其他机型和服务未绑定/强停/撤权时卸载仍待验收。源码检查不能代替系统运行验收。

## 1. 构建环境

| 项目 | 源码要求 / 已验证版本 |
| --- | --- |
| Go | `go.mod` 要求 1.25.0；最近构建为 go1.25.6，`GOTOOLCHAIN=local` |
| gomobile / gobind | `golang.org/x/mobile v0.0.0-20260813181013-1960c775504c`，脚本核对二进制版本 |
| JDK | Android Studio 自带 JBR 21；编译目标 Java/Kotlin JVM 17 |
| Gradle / AGP / Kotlin | Wrapper 8.9 / 8.7.3 / 1.9.24 |
| Android SDK | min 28，compile/target 35，Build Tools 35.0.0 |
| NDK | 28.2.13676358 |
| 正常包 ABI | `arm64-v8a` |
| 模拟器 ABI | 显式 `-Emulator` 构建为原生 `x86_64`，不使用 ARM 转译判断结果 |
| Android 依赖 | 框架 API、Kotlin 标准库、ZXing core 3.5.4；无 AndroidX、Compose、ML Kit 或 Play 服务 |

脚本默认使用本机 Android SDK、Android Studio JBR 和用户 Go tools 目录；可传 `-SdkPath`、`-JavaPath`、`-GoToolsPath`。路径基于仓库位置解析，环境变量仅影响构建进程并在结束后恢复。不要更改系统 Java、PATH 或全局 Go 配置来绕过检查。

依赖安装和网络下载需符合仓库授权规则。默认离线缺缓存时明确停止，不应自动改用在线下载。

## 2. 标准构建入口

在仓库根目录执行：

```powershell

# 正常 ARM64 调试包及仪器测试包；不安装、不启动 VPN。
pwsh -NoProfile -File scripts/build-android.ps1

# 独立原生 x86_64 构建；不启动模拟器。
pwsh -NoProfile -File scripts/build-android.ps1 -Emulator

# 只有已获准准备依赖时使用。
pwsh -NoProfile -File scripts/build-android.ps1 -Online
```

脚本执行 Android Go build/vet、依赖隔离、AAR 重建、Gradle 编译/lint 和 ELF/APK 对齐检查。Android 绑定不得依赖 gVisor、Windows 客户端存储、控制台或 DPAPI。构建不执行 ADB，也不替换 `bin/lazywolf.exe`。

| 输出 | 位置 |
| --- | --- |
| 正常调试包 / 测试包 | `artifacts/android/lazywolf-debug.apk`、`lazywolf-debug-tests.apk` |
| 模拟器调试包 / 测试包 | `artifacts/android-emulator/` |
| 构建元数据 | 对应产物目录中的 `build-info.json` |
| 生成的 native 绑定 | `android/app/libs/lwmobile.aar`、模拟器专用 `lwmobile-emulator.aar` |
| lint 报告 | `android/app/build/reports/`，模拟器为 `build-emulator/reports/` |

AAR、APK 和生成目录不进入源码提交。

## 3. 正式签名构建

在构建进程中安全提供以下环境变量，值不写进命令行、脚本、仓库或日志：

- `LAZYWOLF_SIGNING_KEYSTORE`
- `LAZYWOLF_SIGNING_STORE_PASSWORD`
- `LAZYWOLF_SIGNING_KEY_ALIAS`
- `LAZYWOLF_SIGNING_KEY_PASSWORD`

然后运行：

```powershell
pwsh -NoProfile -File scripts/build-android.ps1 -Release
```

脚本只接受正常 ARM64 构建，不能和 `-Emulator` 合用；显式关闭 UI、隐私与实时 VPN 验收标志。它会检查：

1. 正常包名、预期版本、非调试状态，以及正常 VPN/worker 服务。
2. manifest 不包含验收页面、测试服务、instrumentation 或验收专用权限。
3. APK 签名有效，native ELF 和 APK ZIP 均满足 16 KiB 对齐；逐阶段核对 AAR、合并 native、去符号产物和最终 APK native。
4. 构建前后的源码输入指纹与工作树状态一致，再写入产物及元数据。

构建成功后的版本化产物位于本机 artifacts/android-release/0.1.5/，不随源码提交。不能通过删除旧产物绕过构建脚本的覆盖保护；不同构建的结果必须分别记录。

`build-info.json` 记录源码提交、dirty 状态、源码指纹、ABI、构建时间、APK/AAR/native 哈希，不包含签名密码。2026-11-07 还独立核对了发布证书与既有证书相同，DEX 中没有本项目的验收代码。源码指纹不是外部依赖或设备验收证明。

正式签名包不能直接覆盖不同签名的测试包。实际安装前需核对当前包签名、版本和数据，不能通过自动卸载正式 App 解决签名冲突。

## 4. 离线测试入口

Go 回归仅使用回环监听和已有依赖缓存：

```powershell
$env:GOTMPDIR = Join-Path (Get-Location) '.gotmp'
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
go test -mod=readonly -count=1 -timeout=120s ./...
go vet -mod=readonly ./...
```

这些变量只设置当前终端。仓库红线要求 `GOTMPDIR` 对应私有仓库的 `.gotmp`，不能把测试监听改为 `0.0.0.0` 或通过防火墙规则放行测试。

已具备 native AAR 时，可只验证 Android 编译和 lint：

```powershell
$env:JAVA_HOME = 'C:\Program Files\Android\Android Studio\jbr'
$env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
.\android\gradlew.bat -p android --offline --no-daemon --console=plain `
    -PuiAcceptance=false -PprivacyAcceptance=false -PprivacyDnsLab=false `
    -PemulatorAcceptance=false :app:assembleDebug :app:assembleDebugAndroidTest `
    :app:compileDebugUnitTestKotlin :app:lintDebug
```

此命令使用已有 AAR，不能代替标准脚本的 native 重建。`assembleDebugAndroidTest` 和 `compileDebugUnitTestKotlin` 仅编译测试代码，不表示测试已执行。

不依赖手机的隐私与编辑检查：

```powershell
pwsh -NoProfile -File android/offline-tests/filter-packets/run.ps1
pwsh -NoProfile -File android/offline-tests/privacy-rules/run.ps1
pwsh -NoProfile -File android/offline-tests/filter-editor/run.ps1
pwsh -NoProfile -File android/offline-tests/filter-store/run.ps1
pwsh -NoProfile -File android/offline-tests/service-launch/run.ps1
pwsh -NoProfile -File android/offline-tests/usage-time/run.ps1
```

`filter-store` 检查实际存储代码的首次默认值、旧策略、残留和保存/恢复失败；文件重命名使用明确标注的 Windows 适配，不能当作 Android 文件系统验收。`service-launch` 检查网页打开方式与安全地址构造，不启动浏览器。

`usage-time` 检查使用时长事件、每日限额、规则编码、旧格式兼容、XML 往返及保存失败暂停；当前 84E 签名包对应 306 项通过（155+151），包含通用真正卸载后的规则/累计清理、列表排序和标准静音通知相关检查。413B 包的 282 项保留历史，不混算不同构建。它只运行纯 Java 合成测试，不证明系统授权、真实计时或到时返回桌面已通过，也不替代手机上的保存/重新打开复验。新增检查数不倒填到旧版本。功能按实际按钮的说明见[使用手册](user-guide.md#5-设置每日使用时长)。

其他维护中的 harness 位于 `android/offline-tests/`：`recovery-contract`、`revocation-harness`、`profile-store-file-harness`、`qr-policy`、`qr-camera` 等。部分使用编译产物与 Android 桩对象，需按各目录 README 准备输入；不能将其结果写成真实 Android Keystore、VPN 或进程生命周期通过。`i18n-format/run.ps1` 内还会调用 Gradle且没有显式 `--offline`，执行前应检查其依赖/联网条件，不能把它当成纯 Java 检查。

## 5. 测试变体与设备验收

| 入口 | 用途 | 结果不能替代什么 |
| --- | --- | --- |
| 默认 `LazyWolfTestRunner` | 独立存储 namespace、假平台和常规仪器测试 | 真实 VPN、真实网络与生产连接 |
| `uiAcceptance=true` | 独立 `.uicheck` UI 包；移除网络权限和 VPN 服务 | 正式包网络功能或手机实际配置 |
| `privacyAcceptance=true` | 独立 `.privacycheck` 包；限定隐私流量和后台观察实验 | 普通产品入口或所有后台应用的真实拒绝 |
| `privacyDnsLab=true` | 仅与隐私验收组合的隔离 DNS 实验，使用 x86_64 绑定 | 真实手机全用户系统 DNS 的普遍兼容性 |
| `manualVpnAcceptance=true` | 显式真实 TUN 验收 runner | 默认假后端测试 |
| `realServerAcceptance=true` | 明确授权的真实服务器领取/服务访问 | 合成领取与回环路径 |
| `systemVpnFixture=true` | 原生模拟器系统 VPN 夹具，必须与 emulator 变体配套 | 真实 OEM 手机行为 |

各变体的互斥和发布限制由 `android/app/build.gradle.kts` 检查；测试组件不进入正式包。真实 VPN、系统授权、手机安装及配置改动均需按当轮授权和仓库红线执行，历史文档里的同意不代表可任意重开实验。

设备验收需先核对目标、VPN、签名、规则及网络基线，只操作本次明确授权的隔离资源。完成后按资源清单清理并核对恢复。

## 6. 验证边界

构建、静态检查、离线逻辑与设备运行是不同层级。0.1.5 记录包含 233 项双语资源检查和 306 项使用时长纯逻辑检查，不能视为所有系统行为通过。跨日、撤权、进程重启、其他机型及服务未绑定/强停/撤权时卸载仍待验收；旧包的长计时或 Toast 失败不能改写为新包通过。完整启动、用户停止、lockdown 与真实应用后台拒绝命中等组合需单独验证。
# Android 客户端设计

当前 Android 源码版本为 **0.1.5**（versionCode 18）；Windows 桌面与服务端保持 0.1.2。本文描述源码能力，不代表全部设备组合已验收。架构见 [源码架构](architecture.md)，操作见 [使用手册](user-guide.md)。

## 0. 实现原则

Android UI、VPN 生命周期、密钥存储、过滤器、相机接入和 Go 绑定均为本项目自行实现，不复制其他客户端的代码或资源。依赖按版本引用：wireguard-go、Go 标准库及 `x/*`、Kotlin 标准库、ZXing core 3.5.4；相机使用框架 Camera2。没有引入 wireguard-android、AndroidX、Compose、ML Kit 或 Play 服务。

NOIR 的五个明确包名线索作为本地规则数据引用，保留固定版本与许可声明；不执行上游脚本，也不据此自动判断应用已泄露隐私。[隐私功能说明](privacy-protection.md)记录来源及边界。

## 1. 当前完成度

| 项目 | 实现状态 | 验证状态 |
| --- | --- | --- |
| A1–A4：共享隧道、领取 URI、CLI 支持、gomobile 绑定 | 已完成 | Go 回归、Android 交叉构建和正式 AAR 构建通过 |
| A5–A7：工程、Keystore 存储、领取 | 已完成 | 历史 Android 真机有领取/存储证据；App 内扫码在 测试 Android 手机 验证；当前 `0.1.5` 构建通过 |
| A8–A10：VPN、网络事件、界面和设置 | 已完成 | 历史版本完成真实隧道、服务访问、设置及受限恢复验收；不替代当前 APK 的运行验收 |
| A11：构建文档与共享配置校验 | 文档和 `internal/profilecheck` 已完成 | 平台、设备和 MVP 组合验收仍有待办 |
| 中英双语、App 内扫码 | 已完成 | 有历史真机界面/扫码证据；当前资源与编译检查通过 |
| 应用过滤、隐私限制、域名规则及恢复 | 已完成 | 合成真实流量对照与限定真机测试通过；具体范围见 隐私验收（不随源码快照提供） |
| 隐私编辑界面与正式签名包 | 已完成 | 已有离线状态检查；当前 `0.1.5` 构建、lint、签名通过；新增 View 仪器测试仅编译，待设备执行 |

构建与离线测试入口见 [Android 构建](android-build.md)。跨日、撤权、进程重启、其他机型及服务未绑定/强停/撤权时的卸载清理仍待设备验收，不能以编译通过代替。

## 2. 总体架构

```mermaid
flowchart TD
    UI[MainActivity / 原生 View] --> C[ClaimCoordinator / ServiceCatalogCoordinator]
    UI --> V[VpnController]
    C --> S[ProfileStore / KeyVault]
    V --> S
    V --> J[DesiredConnectionJournal / RevocationFence]
    V --> H[LwVpnService / NetWatcher]
    H --> F[普通 TUN 或 FilterSession]
    V --> R[RemoteVpnBackend / Messenger]
    R --> W[NativeWorkerService :nativeworker]
    F -->|TUN 或保留报文边界的 fd| W
    W --> G[mobile/lwmobile / internal/tunnel / wireguard-go]
```

| 源码位置 | 职责 |
| --- | --- |
| `android/app/src/main/java/local/lazywolf/client/` | 页面、领取协调、服务目录、格式化、设置与编辑状态 |
| `client/storage/` | Keystore 密钥封装、原子配置文件、受控编辑和删除 |
| `client/vpn/` | VPN 平台接口、连接状态机、持久意图、撤权栅栏、网络事件与跨进程后端 |
| `client/filter/` | 包名规则、当前 UID/共享组识别、域名校验、本地恢复记录与候选目录 |
| `client/vpn/filter/` | TUN 分流、公网 TCP/UDP 出口、普通 DNS 规则和家庭连接隐私门禁 |
| `client/scan/` | Camera2 预览、图像处理和 ZXing 解码；领取仍由原协调器执行 |
| `mobile/lwmobile/` | 可绑定的 Go API、Android fd 与 socket 适配、领取及配置校验 |
| `internal/tunnel/` | 跨客户端共享的隧道、端点顺序、握手状态和重解析 |

`LazyWolfApplication` 管理进程内的配置存储与协调器。领取、配置和 VPN 资源操作通过后台串行队列处理；journal 写入有独立串行执行器。UI、网络、Binder 死亡和核心状态均通过事件更新，不以轮询代替生命周期处理。

主进程持有 Android VPN 平台与恢复决策；Go 数据面位于私有 `:nativeworker`。`RemoteVpnBackend` 按请求、绑定代次和 Binder 身份处理结果，过时回调不能接管新会话。普通模式移交系统 TUN；过滤模式由 `FilterSession` 持有真实 TUN，仅将保留报文边界的工作端 fd 交给 Go。fd 和密钥数组各有明确所有权，停止须等待对应资源清理。

Go Android 依赖检查禁止混入 gVisor、Windows 客户端存储或 DPAPI。Android 公网 TCP 出口使用本项目的本地内核 TCP 转接路径，不把 Windows netstack 带入 Android。

## 3. 领取与扫码

采用 `client-key/1` JSON 协议。客户端生成私钥，Go 原地 clamp 后推导公钥，服务端只接收公钥；成功回复不含客户端私钥。私钥和 PSK 在 `Claim` 返回后再封装入 Keystore 保护的存储。

连接码为 `lazywolf://claim?v=1&u=…&spki=…`。解析器限制协议、主机、长度、字段重复和未知字段；URI 含一次性领取凭据，不进入日志或状态保存。HTTP、非法 pin 或不合格输入在本地拒绝，不发网络请求。

App 支持内部 Camera2 扫码、系统深链接与粘贴。识别后展示服务器预览，用户点“添加连接”才领取。扫码不会自动授予 VPN 权限；已有连接不被覆盖。

`ClaimCoordinator` 在请求前执行存储预检，持有唯一进行中的领取。保存失败时，“重新保存”只重试本地存储，不重新消费领取码；待保存材料只在内存中，进程结束后不能据此恢复。领取失败按稳定错误码区分未消耗、结果不确定、过期、限流与本地存储问题。

当前自定义 scheme 仍可能被其他注册同类 scheme 的应用接收。App Links 不在已完成功能内。

## 4. 存储与密钥

- `KeyVault` 生成不可导出的 AES-256-GCM 密钥。支持时尝试 StrongBox，仅在明确不可用时回退；不承诺所有设备都有硬件保护。
- `ProfileStore` 使用 `noBackupFilesDir` 下的 `AtomicFile`，同一 envelope 保存公开配置、IV 和加密密钥。AAD 绑定命名空间、配置名称和配置内容摘要；保存后读回并认证。
- 已有、损坏或密钥失效的记录不会被新领取静默覆盖。修改端点和解析器需持有 `ProfileEditGate`，仅在连接停止并确认清理完成后提交；路由不是普通编辑字段。
- 明文私钥、PSK 不进入 UI、通知、剪贴板或日志；可控数组用后清零。运行时/JNI/Go 内部副本不具备物理全擦除保证。
- 配置位于凭据加密存储，应用未声明 Direct Boot；首次解锁前不读取配置。备份和数据迁移已禁用，换机需重新领取。
- “本机删除”先结束会话，再清除本地密钥和记录；它不等于在服务端撤销设备授权。

过滤规则独立保存在 `AppFilterStore`，绑定包名而不是某台手机的固定 UID。保存与恢复都检查读取版本和撤销令牌；损坏规则按拒绝策略处理，不自动切回无过滤模式。规则只在下次连接建立的会话中生效。

## 5. 连接保持、用户停止与系统启动

端点和网络变化由 `internal/tunnel` 与 `NetWatcher` 处理。握手失败使用事件触发的一次性退避，网络变化会更新地址和网络身份、触发重解析；域名自行恢复但没有后续网络/握手事件时，不保证自动恢复。App 不主动改变 Wi-Fi、移动网络、always-on 或 lockdown 设置。

公开状态包含未连接、正在连接、已连接、等待网络、停止中与错误。Go 核心 `running` 不等于已握手；控制器结合网络、核心和握手信息决定“已连接”。流量状态按事件合并更新，停止后保留可见统计。

`DesiredConnectionJournal` 持久化 `ACTIVE / STOPPED / REVOKED` 及代次；读取损坏、不完整或无法确认的记录时视为 `UNKNOWN`，不将 UNKNOWN 编码为业务状态。UNKNOWN、未确认清理或未完成删除禁止继续启动。用户停止、撤权和删除以持久记录及资源清理栅栏阻止迟到回调重启会话。

系统投递的 `android.net.VpnService`（`SERVICE_INTERFACE`）表示系统 always-on 启动，与空 intent 的 sticky 重启分开处理：前者在门槛满足后写入 ACTIVE；后者仍服从现有意图记录。旧会话正在停止时，符合条件的新系统启动可排队；之后发生停止、撤权、清理失败或 host 销毁则取消。确认 always-on 后，App 引导用户到系统 VPN 设置管理，不提供会与系统意图冲突的通知断开动作。

API 30+ 使用 `PreviousProcessExit` 区分可确认的用户强行停止与其他死亡；打开 App 后的已结束会话对账仅在相应条件下执行，lockdown 与 VPN 授权均确认时才允许自动重新连接。API 28/29 不提供此退出原因判定，保留原 journal，不伪装已解决强行停止对账。

**已验证的范围**：Android 10/14 的合成回环测试有主进程/worker 死亡、停止与撤权记录；Android 14 在历史调试版本中有 ACTIVE + always-on + lockdown 的首次解锁后开机恢复证据。**待完成**：当前正式签名包的设备复验、其他 journal 状态与启动交错、授权缺失及 ROM 差异等。完整状态逐项见 always-on 验收清单（不随源码快照提供） 和 恢复摘要（不随源码快照提供），不能概括为所有系统场景均已通过。

## 6. 路由、过滤与 DNS

| 模式 | Android 路由与出口 | 边界 |
| --- | --- | --- |
| 隐私防护关闭 | 只安装 `TunPlan` 允许的家庭 IPv4 路由；排除懒狼自身，不设 VPN DNS；IPv6 允许走底层网络 | 公网流量不由家庭服务器代理；系统 lockdown 可能阻止隧道外流量 |
| 隐私防护开启（API 29+） | 全 IPv4 路由进入 TUN，虚拟 DNS 为 `192.0.2.53`；普通应用策略控制公网，授权家庭路由仍进 WireGuard；公网出口留在手机物理网络 | 自身 UID 参与本地 TCP 返回路径；外发 socket 通过保护/物理网络绑定避免再次进入 VPN；IPv6 按地址族阻断 |
| 显式隐私限制 | 同一当前 UID/共享包组的公网与家庭 TCP/UDP 均受限制 | 有隐私规则时，不能归属的家庭流量不转发；不能声称只限制共享 UID 中的一个包 |
| 域名规则 | 精确域名和 `*.example.com`；VPN DNS 与公网 TCP/UDP 53 经同一规则检查，已命中问题在上游前返回 NXDOMAIN | 加密 DNS、缓存、直接 IP、非标准端口和部分家庭自定义 DNS 不完整覆盖；系统 DNS 代理无法完整归属到原应用 |

`WorkerSocketGuard` 为过滤模式 Go socket 调用 `VpnService.protect`，端点解析只选物理 IPv4 网络。未知 UID 不得获准向公网转发；专用 DNS 的本地拒绝应答不能被当成系统解析代理已获得通用上游权限。

应用库存合并系统可见来源；OEM 限制导致列表不全时明确提示通过电脑端 USB 检查。内置目录是人工复核线索，默认不会根据手机品牌批量限制或卸载。详细限制和已验证证据见 [隐私防护说明](privacy-protection.md)。

## 7. 界面和服务目录

主页保留连接主操作、按需服务目录、连接管理、隐私防护和关于。复杂范围说明在详情中查看；轻量提示区分已保存、下次连接生效、只读和失败。中英资源按系统语言选择，Android 13+ 声明应用语言；不把规则已保存显示为流量已被保护。

服务目录由设备专用鉴权接口读取，不复用管理员会话；领取保存的目录元数据参与本地认证。读取和刷新由用户触发，已有连接可继续使用旧服务器支持的路径，没有目录支持时不编造服务列表。Android 展示服务地址和入口；手机 VPN 协议通道的 SSH/RDP 测试不等于自带原生 SSH/RDP 客户端。

`ServiceLaunchPolicy` 将 TCP 80/443 分别交给 HTTP/HTTPS 浏览器；其他 TCP（除 22/3389）展示打开方式选择，SSH/RDP 与 UDP 保留复制。仅允许目录中规范的服务虚拟 IPv4 与有效端口组成网页地址，不接受任意 URI 或 Intent。打开前核对目录、生命周期、已保存连接及 VPN 状态；长按网页行复制地址，未连接时提示返回连接操作。新包的真机浏览器与中英布局仍待 R1。

## 8. 工程与生产边界

正常应用 ID 为 `local.lazywolf.client`，minSdk 28，compile/target SDK 35，Java/Kotlin JVM 17，默认 ARM64。应用过滤最低 API 29。构建和依赖版本由 [构建指南](android-build.md) 与源码共同维护。

`src/main` 为正常产品；`androidTest` 为仪器测试；`uiAcceptance`、`privacyAcceptance` 为显式测试变体。`emulatorAcceptance` 使用独立 x86_64 native 库；`privacyDnsLab` 仅附属于隔离隐私验收。发布构建显式关闭验收标志，检查正常 manifest、VPN 服务、签名及 native 对齐。后台流量观测器和探针未作为产品的自动泄漏检测功能发布。

## 9. A11 剩余验收与完成条件

A1–A10 的源码任务已完成；A11 的构建指南和共享配置校验也已完成。剩余工作是按版本、设备和明确场景完成验收，并保存清理结果，不再重复实现已经存在的功能。

- 当前 `0.1.5` 的真机安装、可见界面、仪器测试、现有规则与连接的升级兼容性。
- 按 系统验收清单（不随源码快照提供）补齐尚无证据的启动、撤权、用户停止与授权缺失组合；旧版本通过项只能作为历史证据。
- 更广 ROM、物理网络切换及待机条件下的恢复与过滤行为；Android 原生协议应用的服务访问。
- 真实后台应用的规则拒绝命中与可确认域名仍需单独验证；没有连接尝试的窗口不计作阻断通过。

## 10. 未采用或已替换的方案

- “仅靠系统按应用排除，同时让同一浏览器访问公网和家庭服务”已弃用；当前采用本地过滤与出口。
- “App 暂不内置扫码”“ZXing 尚未采用”已过时，正式源码已使用 Camera2 + ZXing core。
- “Android 始终不设置 VPN DNS”“Go 后端始终位于主进程”已过时，仅前者在未过滤模式成立。
- 全局互联网经家庭服务端出口、逐应用 IPv6 转发、按网络类型/时间段的独立规则、自动卸载厂商包与 iOS 客户端均不属于已完成功能。

## 使用时长（0.1.5）

每日提醒默认关闭且独立于 VPN。仅使用应用与窗口标识、类型和活动/焦点元信息，不读取节点文字、密码或截图。无法确认前台或保存失败时暂停限额执行；通知锁屏公开版本不含应用名。只在本机保存已确认的每日累计，不确定片段可能少计。应用真正卸载时清理相应规则与累计；未绑定、强停、撤权及跨日组合仍待验证。系统能力声明保留 canRetrieveWindowContent=true，以便获取窗口列表；此能力不表示实现会读取内容。

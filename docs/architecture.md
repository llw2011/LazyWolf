# 源码架构

本文描述各模块的职责与调用关系。

## 产品与入口

| 产品 | 源码入口 | 运行方式 |
| --- | --- | --- |
| Windows 安装向导 | `installer/lazywolf-server.iss` | 按用途选择加入、家庭主机或独立中继。三个角色分别登记版本、散列、安装目录和卸载入口。两个服务各自核对程序路径与服务归属。源码和登记规则见[安装说明](../installer/README.md) |
| Windows 服务端与 CLI | `cmd/lazywolf` | 一个 Go 二进制，含服务运行、控制台管理、诊断、配置及命令行客户端入口 |
| 独立中继 | `cmd/lazywolf-relay` | Linux 独立程序或 Windows 的 `LazyWolfRelay` 服务。每个实例绑定一个家庭，设备端口只转发加密字节流 |
| Windows 图形客户端 | `cmd/lazywolf-desktop` | 原生 Windows UI，复用客户端控制器；不以本地 HTTP 页面承载界面 |
| Android 客户端 | `android/app/src/main` | 自研 Kotlin/Java UI 与 VpnService，经 gomobile 调用 Go 隧道核心 |
| [下载首页](../website/index.html) | `website` | 独立静态页面，展示下载和三步使用说明。与需登录的管理控制台分开。 |
| 浏览器控制台 | `internal/console/static` | HTML/CSS/JavaScript 随服务端嵌入，无单独前端服务 |

```mermaid
flowchart LR
    Web[浏览器控制台] --> Console[internal/console]
    Console --> Store[internal/store]
    Store -->|OnChange| Server[internal/engine]
    WinUI[Windows 原生 UI] --> Desktop[internal/desktop]
    Desktop --> Client[internal/client]
    AndroidUI[Android UI 与控制器] --> Worker[私有 nativeworker 进程]
    Worker --> Mobile[mobile/lwmobile]
    AndroidUI -. 领取与目录后台调用 .-> Mobile
    Client --> Tunnel[internal/tunnel]
    Mobile --> Tunnel
    Tunnel == WireGuard ==> Server
    Server --> Authorized[已授权目标服务]
    Desktop -. HTTPS 领取与服务目录 .-> Console
    Mobile -. HTTPS 领取与服务目录 .-> Console
```

服务端在进程内终止 WireGuard，使用 gVisor 网络栈代理服务，不依靠主机的系统 IP 转发。Windows 客户端把授权服务映射到回环端口；Android 使用系统 TUN。家庭服务流量与 Android 本机公网过滤具有不同路径。

## 已加入的电脑如何共享应用

Windows 的 `internal/desktopui/publish_*` 按当前连接列出本机已监听的受支持端口和文件夹选择入口。`internal/devicecatalog/shares.go` 用独立的设备凭据读取、提交、撤回或停止本机共享。设备不能指定另一台提供者，也不能决定谁可以访问。

家庭主机的 `internal/store/share_queue.go` 将待审申请和最近处理结果保存在独立文件中，按主状态的摘要和修改时间核验。旧版修改主状态后，失效的队列会被忽略。普通应用经管理员指定接收设备后才写入应用和授权。文件夹沿用助手权限。未批准的申请不触发隧道重建。控制台和提供方通过现有状态流接收变化。

设备用途决定能否主动分享，设备与应用间的授权决定能否访问。协议值 `office` 对应「访问与共享」，`home` 对应「连回家里」。后者通过家庭主机转发已授权应用，只获取应用虚拟地址，不接收其他设备的公钥、直连路由或入站端口。增强模式关闭时，来自已加入电脑的应用暂停，已有授权可以保留。切换用途时重新核对授权，原会话失效。

安装向导先校验内置的桌面程序，使用 `-setup-roles` 获取本机状态。`internal/desktopsetup` 校验个人安装和签名，`internal/rolemaintenance` 同时供安装向导和桌面首页判断管理入口。打开前再次校验目标，旧部署只有运行证据时不推断可管理或可卸载。个人连接单独保留。

独立建网和组件维护走另一条路径。`internal/rolemaintenance` 校验本机安装归属，二次确认后由管理员进程复核使用情况、备份并调用对应的卸载程序。已加入的连接和远端中继都不属于可卸载组件。

## 家庭主机启动

安装向导首次以当前用户运行，只有机器级角色请求管理员权限。选择进程在安装开始前交接，不转发外部提供的目录或任意参数。加入端、主机和中继分别进行升级检查。

家庭主机安装使用包内的服务器程序执行只读归属检查。安装、启动和卸载逻辑位于 `cmd/lazywolf/service*_windows.go`。服务在引擎、控制台监听、TLS 和处理器准备好以后上报运行状态。安装向导还核对实际服务进程与监听端口的归属，不能仅凭端口可连接报告成功。

新建状态由 `internal/store` 默认选择直连并关闭内置中继。控制台通过 `UpdateConsoleSettings` 将线路变更、监听参数及密钥放进同一笔校验后的写入。显式切换到增强才配置默认内置监听，切换回直连时关闭内置监听。旧状态的中继选择不因升级或保存其他项目而改变。自定义外部中继独立管理。

## 独立中继与家庭主机

Windows 的中继服务在两个监听端口和管理管道都已准备好后才报告运行。服务管理位于 `cmd/lazywolf-relay/service*_windows.go`，本机窗口和管道分别在 `panel_windows.go`、`pipe_windows.go`。只有本机系统或已提升权限的管理员能操作管理管道。窗口核验服务进程，服务独占邀请和配对状态。邀请只返回给发起操作的窗口，状态刷新不带配对码。窗口失去前台焦点或剪贴板已变化时不覆盖剪贴板。

[配对操作](relay-guide.md)可用一份同时包含设备入口与配对凭据的邀请。家庭主机核对中继身份和设备入口后才保存配对。取消邀请不会解除已有主机。家庭主机删除本地配对后，中继仍保留登记，需由中继管理员明确解除或更换主机。

家庭主机的 `internal/homerelay` 由正在运行的服务账号配对。在本机 HTTPS 管理页启用后，`internal/relaypair` 将家庭主机私钥、中继证书指纹与两个地址一起保护，主动建立出站连接。中继保存自己的身份和登记的家庭主机公钥。设备核验家庭主机证书，管理凭据不交给中继。

公网设备连接经中继进入 `internal/homeentry`。应用层协议协商将它交给独立的 `console.DeviceHandler` 或 `internal/relay`，前者只接收指定设备接口，后者只通向本机 WireGuard 引擎。设备注册和应用授权仍由家庭主机核验。出站连接全部丢失后，重建连接会从设备入口完成一次带证书校验的回环验证。切为直连、停止服务或解除配对都会关闭反向通道。操作见[独立中继指南](relay-guide.md)。

设备通过独立中继连接时，家庭主机重启会丢失上一次 WireGuard 会话。`internal/relay` 在重新认证的 TLS 连接第一次成功发出数据时通知 `internal/wgnet`。若这个包沿用旧会话，`internal/tunnel` 会核对连接仍有效，再异步发起一次新握手。首次连接、已在握手的报文和同一连接的后续数据不会重复触发。隧道不重放旧报文，TCP 可自行重传，单个 UDP 数据报仍可能丢失。

## 客户端更新

`internal/ota` 由移动端、桌面端和服务端共用。发布工具在 `tools/otapack`，管理员上传和发布逻辑在 `internal/console/updates.go` 和 `update_upload.go`。Windows 使用 `internal/otawindows` 切换本机程序，Android 使用 `mobile/lwmobile/update.go` 和应用内的 `update` 模块。版本、签名边界及更新失败处理见[客户端更新](client-updates.md)。

Windows 由 `internal/desktopui/update_source_windows.go` 按连接和本机角色选择一个来源。原连接使用设备凭据。本机家庭主机由 `internal/localhostrole` 核实 Windows 服务和数据目录，`internal/localupdate` 只读取当前发布指向的签名包。若需要管理员确认，专用进程通过本机管道返回签名数据，普通进程独立核验。官网版未加入且无本机主机时，`internal/hostsetup/desktop.go` 从构建时固定的官网下载地址推导同源更新路径，不发送设备凭据。通用版不带官网地址。

从服务端 0.1.38 起，`internal/console/official.go` 管理管理员选择、单次定时器和进度事件。`official_transport.go` 限制 HTTPS 访问目标，先核验签名清单，再按字节下载。`official_candidate.go` 在同一目录写临时文件并复验，完成后原子替换自动获取的候选包。手动上传优先。发布前重新核对管理员确认的包标识。客户端只读取已发布的快照，独立中继不参与审批。

## 应用授权与线路（服务端 0.1.29）

- [添加应用](../internal/store/service_share.go)在一次保存里写入应用和初始接收设备。服务端根据设备标识确定提供方，已加入的电脑仅在增强模式并维持新版策略连接时可以发布受支持的 TCP 服务。文件夹沿用独立协议。
- [目录](../internal/store/catalog.go)先验证设备身份并返回获准的虚拟应用地址。支持新协议的客户端从实时连接获得所需的对端和具体应用。重连始终全量同步。直连权限在控制连接断开时失效，端点变化本身不影响授权。授权连续性只在内存中维护。
- [Windows 桌面和托盘](../internal/client/launch.go)共用应用列表。连接服务的本地端口只在当前电脑使用。[访问控制](../internal/client/app_access.go)将应用地址映射到获准的对端。提供端在访问本机服务前检查来源和端口，[中转](../internal/engine/hub.go)也检查方向和端口。仅服务端可以代理兼容网页或明确要求登录保护的应用。
- [Android](../mobile/lwmobile/viewer.go)使用保存的 API 路径获取授权目录，仅在列表可见时订阅应用变化。手机启动 VPN 不再等待应用目录。客户端保留应用地址和必要的 DNS 路由，作为访问方经服务端使用应用。本批未开放手机作为提供方，手机与共享电脑之间的逐应用直连仍待实现。
- 旧客户端之间已建立的直连无法仅靠服务器升级保证撤回。迁移前应核对双方版本，结束旧会话，按需重新建立明确共享。

## Windows 主窗口和文件夹共享

同一 Windows 会话内，桌面与托盘通过 [主窗口入口](../internal/desktopui/instance_windows.go) 共用窗口。启动时按用户和连接数据目录加锁，找到已有窗口就转交显示、隐藏或选中 SSH 服务的请求。托盘进程与开机连接服务独立运行。

[隧道](../internal/client/folder.go)负责启动和关闭文件共享。独立运行和开机连接都在隧道内监听，不在本机网卡开放文件端口。[管理端](../internal/console/folders.go)复核访问范围，[提供端](../internal/folderhelper/folderhelper.go)校验请求来源与凭证，[目录操作](../internal/folderfs/folderfs.go)限制访问路径。检查可浏览状态只返回结果，不传文件名。

## 助手只读看板（家庭主机 0.1.65 起）

控制台按当前权限发布[接口清单](../internal/console/agent_interfaces.go)。助手通过 HTTPS 调用 `GET /api/agent/dashboards` 获取已批准的看板标识和名称，再对单个标识调用 `POST /api/agent/dashboards/{id}/snapshot`。请求不接受网址、查询参数、正文或输入动作。全选普通应用、管理应用授权或给设备共享看板都不会授予截图权限。

[看板授权](../internal/store/agent_dashboards.go)将 `dashboard_snapshot` 与管理员逐项确认的看板标识、地址及证书策略绑定。撤权或变更目标会终止正在进行的读取。更换地址后再改回也须重新授权。[快照处理器](../internal/console/agent_dashboard.go)与设备共用窗口总额度，所有助手同时只占一个窗口，忙时立即返回。每次在独立会话中加载已登记看板，限时 15 秒，交付一张 1280 × 720、最多 4 MiB 的 PNG。图片禁止缓存，审计不保存内容。已传给对方的内容无法收回。

## 助手查询电脑服务

Windows 客户端在隧道内开始监听后，才在[已认证的目录连接](../internal/console/catalog.go)上声明查询能力。控制台按设备统计活跃连接，连接重叠时仅在首条接入和最后一条退出时刷新状态。此声明只决定能否新增选项。已保存的权限由[授权记录](../internal/store/agent_tokens.go)中的 `service_status` 和明确的设备、服务组合决定，同时受设备范围约束。已有查看、文件和应用管理权限都不隐含此权限。

[状态接口](../internal/console/service_checks.go)只接收 HTTPS 管理接口上的助手请求。相对管理 API 根路径，`GET /service-checks` 列出已授权组合，`GET /service-checks/{device}/{service}` 查询一个状态。管理端在请求前和返回前复核授权。电脑端与文件共享共用隧道内的传输通道，两种操作独立派生凭据。只接受[列明的服务](../internal/servicecheck/check.go)，[Windows 实现](../internal/servicecheck/query_windows.go)只申请状态查询权限。设备名、服务路径、命令与参数不能用作转发目标。

首个指定任务 `GET /api/agent/tasks/{device}/service-status` 在 5 秒总预算内汇总一台电脑已授权的服务。设备标识来自 `GET /api/service-checks`，任务不接受服务名、命令或正文。调用前、各项查询前和回传前复核权限。返回 `states` 和 `checked_at`，单项失败标记 `unknown`，全部无法确认返回 502。运行状态不能证明外网可达。

## Go 代码职责

| 目录 | 职责与主要边界 |
| --- | --- |
| `cmd/lazywolf` | 解析命令、装配 store/engine/console、连接审计事件；通过 runtime 适配器向控制台提供引擎状态 |
| `internal/console` | 管理会话、CSRF/Host 检查、管理 API、一次性领取、设备专用服务目录、Web 静态页面 |
| `internal/store` | 服务端持久状态、设备/服务/授权校验与变更事件；引擎读取不可变视图 |
| `internal/engine` | WireGuard 服务端、逐设备逐服务授权、TCP/UDP 代理、DNS 转发、限流和撤权切断 |
| `internal/wgnet`、`internal/wglog` | 共享 netstack/TUN、UDP Bind、WireGuard 日志适配与敏感信息过滤 |
| `internal/tunnel` | 客户端共享隧道生命周期、端点选择、重解析及连接事件；不负责界面或密钥落盘 |
| `internal/client` | Windows 配置与运行会话、回环 TCP/UDP 转发、HTTP 适配、网络变化通知 |
| `internal/clientconf`、`internal/profilecheck` | 配置文本处理与跨客户端配置校验 |
| `internal/desktop` | 图形客户端状态机、领取/导入/连接/停止、自动服务映射；向 UI 推送不含密钥的快照 |
| `internal/desktopui` | 原生控件、窗口布局、按钮与状态反馈、SSH/RDP/浏览器启动、USB 手机隐私入口 |
| `internal/claimuri`、`internal/claimclient` | 连接码解析、带证书 pin 的领取协议；正常 client-key 领取由客户端生成私钥，只发送公钥 |
| [单窗口会话](../internal/homebrowser/window.go) | [OpenBrowserSiteGrant](../internal/store/browser.go) 在同一把锁下鉴别设备、应用和当前授权，取得地址、证书约束和撤权通知。支持单窗口的 Android 和 Windows 客户端通过 [TLS WebSocket](../internal/console/home_window.go) 传递图片和操作。 |
| [内网页面检查](../internal/homebrowser/browserhost/source.go) | 首页与实际渲染共享同一套跳转策略。只允许同源或同一内网 IP 升级到 HTTPS。固定证书时，首页、后续跳转和动态资源均核对叶证书 SHA-256。例外按应用保存，过期单独确认，换证后重新审核。 |
| [主机浏览器](../internal/homebrowser/browserhost/) | Windows 服务通过私有命名管道委托已登录用户的受限进程渲染。校验安装目录、进程与管道身份。动态页按授权地址拉取同站资源，隔离日常浏览器资料。退出、超时和撤权关闭窗口。 |
| [安卓窗口](../android/app/src/main/java/local/lazywolf/client/HomeWindowDialog.kt) | 从可用应用进入，显示画面并提交手势和文本。[移动端桥接](../mobile/lwmobile/window.go)负责单窗口凭据、证书指纹与传输。异步重绘与操作响应分开。旋转沿用原视口，拖动时合并尚未发送的位移。 |
| [窗口恢复](../internal/devicecatalog/window.go) | 新建通道前仅对短暂故障补试，已建立的窗口与输入不会重放。新请求可以等待同设备旧窗口清理。断线后[重新核对目录](../android/app/src/main/java/local/lazywolf/client/ServiceCatalogCoordinator.kt)，作废旧网络上的目录结果。 |
| [移动网络恢复](../internal/tunnel/mobile_transport.go) | Android 断网后重新接入或物理地址变化时，直连重新绑定 UDP，TLS 中继更换连接并重新认证。两条路径均保留原 VPN 接口，收到新握手响应才恢复在线。Windows 不进入此分支。 |
| `internal/devicecatalog` | 读取应用目录，使用单独的设备用途凭据申请或撤回。两种凭据都不能批准申请 |
| [用途审批](../internal/store/purpose.go) | 邀请绑定设备用途。保存申请，检查应用范围和审批时的应用快照，在同一次写入中更换用途与授权。 |
| `internal/endpoint`、`internal/tlspin` | 地址解析与 TLS SPKI pin 校验 |
| `internal/auth`、`internal/keys`、`internal/secret`、`internal/tlscert` | 密码验证、密钥处理、Windows DPAPI 和控制台 TLS 身份 |
| `internal/audit` | 有界事件落盘、审计记录与失败统计；日志不承载领取 token 或私钥 |
| `internal/phoneprivacy` | USB 设备识别、包清单与 APK 身份检查、静态线索、一次性处置计划及恢复记录 |
| `internal/privacycatalog` | 带来源和版本的包名复核线索；同一数据以 Android assets 使用，不是自动卸载名单 |
| `internal/paths`、`internal/lock`、`internal/firewall`、`internal/version` | 数据路径、互斥、显式防火墙命令和构建版本 |
| `mobile/lwmobile` | Android 的 Go 绑定：领取、配置校验、服务目录、隧道及事件；不依赖 Windows 客户端或 DPAPI，不负责存储 |

## Android 模块

下表 Kotlin/Java 路径相对 `android/app/src/main/java/local/lazywolf/client`，资源位于 `android/app/src/main/res`。

| 代码 | 职责 |
| --- | --- |
| `MainActivity`、各 `*View`、`res/values*` | 连接、扫码、设置、目录和隐私界面；中文/英文资源与格式化 |
| `LazyWolfApplication`、`ClaimCoordinator`、`ServiceCatalogCoordinator` | 进程级协调与后台串行任务，Activity 重建不重新发起领取 |
| `storage/ProfileStore`、`storage/KeyVault` | 配置事务、Android Keystore 封装密钥、配置编辑与删除门槛 |
| `vpn/VpnController`、`vpn/LwVpnService` | 控制会话、持久连接意图、前台通知、系统 TUN、网络回调和撤权 |
| `vpn/RemoteVpnBackend`、`vpn/NativeWorkerService` | 通过 Binder/Messenger 将 native 核心放入私有 `:nativeworker`；按绑定身份和代际处理进程死亡及迟到消息 |
| `vpn/DesiredConnectionJournal`、`vpn/RevocationFence` | 区分连接意图、用户停止、撤权与不确定状态，阻止过期恢复覆盖新操作 |
| `filter/AppFilterStore`、`filter/NetworkAppInventory` | 当前用户可见应用清单、共享 UID 分组、规则与上次设置恢复；执行时重新解析实际 UID |
| `filter/PrivacyCatalog`、`filter/PrivacyDomains`、`filter/PrivacySafety` | 包名线索、域名格式与系统/共享组保护 |
| `vpn/filter` | Android 本机数据面：UID 归属、家庭路径门禁、公网 TCP/UDP、普通 DNS 规则；不把生产流量上传到云端评分 |

### 两种数据路径

过滤关闭时，`TunPlan` 只把配置路由与项目支持的家庭虚拟地址范围取交集。`LwVpnService` 将系统 TUN 交给 native worker；手机普通公网访问继续走系统原路径。

过滤开启时，`LwVpnService` 接管 IPv4 默认路由并提供专用虚拟 DNS，`FilterSession` 持有真实 TUN；只有家庭隧道的数据端通过保留报文边界的通道交给 native worker。

```mermaid
flowchart TD
    Apps[手机应用] --> TUN[系统 TUN]
    TUN --> Filter[FilterEngine：解析报文与 UID 归属]
    Filter -->|家庭虚拟服务，隐私规则允许| Bridge[native worker → Go 隧道]
    Bridge --> Home[家庭服务端授权检查]
    Filter -->|公网 TCP/UDP，应用规则允许| Physical[绑定底层网络的本机连接]
    Physical --> Internet[公网目标]
    Filter -->|普通 DNS| DNS[域名规则与本地拒绝应答]
    DNS -->|允许的查询| Resolver[底层网络解析器]
    Filter -->|规则拒绝或无法安全归属| Deny[拒绝转发]
```

- 普通应用过滤控制公网；显式隐私限制还覆盖家庭 TCP/UDP。共享 UID 不能被伪装成相互独立的应用身份。
- 家庭 ICMP 与无法归属报文的严格拒绝门槛，仅在存在显式隐私限制或规则损坏时启用；普通公网过滤与这一门槛分开判断。
- 域名规则检查 VPN DNS 和公网普通 TCP/UDP 53；明确被拒绝的查询在上游请求前返回本地 NXDOMAIN。加密 DNS、缓存和直接 IP 连接不在其完整覆盖范围内。
- 过滤启用时 IPv6 按地址族阻断；没有实现逐应用 IPv6 放行。公网流量不由家庭服务端代为转发。
- 系统解析代理的查询不一定能追溯到原始应用。详细限制见 [隐私防护](privacy-protection.md)，不能用一次路由核对替代端到端验收。

### 生命周期与恢复

主进程保存连接意图并管理 UI、系统 VPN 和过滤会话；native worker 执行 Go 隧道数据面。领取与服务目录的 Go 调用仍由主进程后台任务执行。控制器使用串行队列、Binder 死亡通知、网络回调和带代际的请求来协调恢复，不通过定时查询界面状态维持连接。

用户停止、撤权、删除、清理失败和状态不确定均有独立门槛。系统 `SERVICE_INTERFACE` 启动与普通 sticky 重启分开处理；旧会话清理结束前不并行启动新的会话。已完成的恢复实现与受限真机结果见 [Android 设计](android-design.md)。

## USB 应用管理

USB 管理是 Windows 桌面客户端中的独立能力，不需要先建立家庭 VPN。流程为：显式选设备 → 读取当前用户和应用 → 查看线索 → `Plan` 重新核对身份 → 用户确认 → `Apply` 执行并读回 → 记录结果或核对恢复。

执行前检查包名、完整 UID、共享组、系统保护角色、版本、APK 字节与签名证书标识。恢复依赖本地操作记录和设备上可核对的包状态；恢复应用安装或启用状态不等于恢复已经清除的应用数据。技术边界见 [模块说明](../internal/phoneprivacy/README.md)。

## 生产、测试与交付边界

| 路径 | 用途 | 是否进入正式客户端 |
| --- | --- | --- |
| `android/app/src/main` | Android 产品源码和资源 | 是 |
| `android/app/src/androidTest`、`src/test` | 仪器测试与 JVM 测试源码 | 否，独立测试产物 |
| `android/app/src/uiAcceptance` | 无联网/VPN 服务的独立 UI 验收 overlay | 否 |
| `android/app/src/privacyAcceptance`、`src/privacyAcceptanceAndroidTest` | 独立隐私流量、元数据观测和验收入口 | 否 |
| `android/offline-tests` | 使用真实产品类及必要替身的本机协议/状态测试 | 否，不能替代 Android 系统运行验收 |
| `tools/android-*` | 恢复、TUN 与协议专项夹具 | 否 |
| `tools/mesh-lab`、`internal/homebrowser/browserlab` | USB 用途审批和远端浏览器。验收程序仅提供隔离控制台和测试书架，手机与主机走产品接口。 | 否，正式版不包含书架或 USB 测试入口 |
| `tools/desktop-acceptance`、`tools/phone-privacy-*` | 受控桌面、USB 只读或显式验收驱动 | 否，不能随正式启动自动执行 |
| `scripts/build-android.ps1`、`scripts/build-windows.ps1` | 生成产物、校验版本/哈希；Android 另校验签名和 native 对齐 | 构建工具，不执行部署或设备安装 |
| `artifacts`、`backup`、`.gotmp` | 本机构建结果、验收证据、备份和临时文件 | 不入产品源码发布 |

`FlowObservation` 在生产过滤引擎中是可选回调，正常调用没有提供后台观测器。SNI/HTTP Host 提取与背景连接实验保留在验收源集中，不能把实验功能描述成正式客户端已具备的自动泄漏检测。

## 维护入口

- 改协议、服务授权或代理行为：先看 `internal/engine`、`internal/tunnel`、`internal/client` 及相应测试。
- 改客户端领取或身份：先看 `claimuri`、`claimclient`、`devicecatalog` 和各平台存储层，不在 UI 中重新实现协议。
- 改 Android 恢复：同时检查控制器、意图日志、native worker 代际、撤权与清理失败路径。
- 改隐私规则：同时检查 UI 提示、UID/共享组语义、DNS/家庭路径及恢复机制，不只修改显示标签。
- 使用说明见[用户手册](user-guide.md)，发布前请核验来源、签名和升级兼容性。

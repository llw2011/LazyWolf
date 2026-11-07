# 源码架构

本文描述当前源码职责与调用关系：Android 0.1.5，Windows 桌面及服务端 0.1.2。模块存在不代表全部平台场景已验收。操作入口见 [使用手册](user-guide.md)。

## 产品与入口

| 产品 | 源码入口 | 运行方式 |
| --- | --- | --- |
| Windows 服务端与 CLI | `cmd/lazywolf` | 一个 Go 二进制，含服务运行、控制台管理、诊断、配置及命令行客户端入口 |
| Windows 图形客户端 | `cmd/lazywolf-desktop` | 原生 Windows UI，复用客户端控制器；不以本地 HTTP 页面承载界面 |
| Android 客户端 | `android/app/src/main` | 自研 Kotlin/Java UI 与 VpnService，经 gomobile 调用 Go 隧道核心 |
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
| `internal/devicecatalog` | 使用设备凭据获取其授权服务目录，不复用管理员会话 |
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

用户停止、撤权、删除、清理失败和状态不确定均有独立门槛。系统 `SERVICE_INTERFACE` 启动与普通 sticky 重启分开处理；旧会话清理结束前不并行启动新的会话。已完成的恢复实现与受限真机结果见 [Android 设计](android-design.md)；开机、始终开启、锁定模式和系统强停的组合验收仍按 专项清单（不随源码快照提供）推进。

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
| `tools/android-*` | 恢复与协议专项夹具 | 否 |
| `tools/desktop-acceptance`、`tools/phone-privacy-*` | 受控桌面、USB 只读或显式验收驱动 | 否，不能随正式启动自动执行 |
| `scripts/build-android.ps1`、`scripts/build-windows.ps1` | 生成产物、校验版本/哈希；Android 另校验签名和 native 对齐 | 构建工具，不执行部署或设备安装 |
| `artifacts`、`backup`、`.gotmp` | 本机构建结果、验收证据、备份和临时文件 | 不入产品源码发布 |

`FlowObservation` 在生产过滤引擎中是可选回调，正常调用没有提供后台观测器。SNI/HTTP Host 提取与背景连接实验保留在验收源集中，不能把实验功能描述成正式客户端已具备的自动泄漏检测。

## 维护入口

- 改协议、服务授权或代理行为：先看 `internal/engine`、`internal/tunnel`、`internal/client` 及相应测试。
- 改客户端领取或身份：先看 `claimuri`、`claimclient`、`devicecatalog` 和各平台存储层，不在 UI 中重新实现协议。
- 改 Android 恢复：同时检查控制器、意图日志、native worker 代际、撤权与清理失败路径。
- 改隐私规则：同时检查 UI 提示、UID/共享组语义、DNS/家庭路径及恢复机制，不只修改显示标签。
- 发布或接手：先看 [使用手册](user-guide.md)、[Android 构建](android-build.md)及 [Windows 构建](windows-desktop.md#构建正式版程序)；未测场景保留待完成状态。

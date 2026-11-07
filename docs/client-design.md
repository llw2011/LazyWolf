# Windows 客户端实现说明

状态截至 2026-11-07，依据当前源码与已保存验收记录。Windows 用户态隧道、命令行客户端和原生桌面界面均已实现；当前桌面正式版为 `0.1.2`。操作方式见 [桌面客户端](windows-desktop.md)，整个项目的已完成与待完成项见 计划书（不随源码快照提供）。

原始方案论证、逐提交演进与旧限制保留在 历史设计（不随源码快照提供）。该文档中“驱动官方 WireGuard 客户端”“桌面待实现”等表述不再是当前方案。

## 已实现的结构

| 层次 | 源码 | 职责 |
| --- | --- | --- |
| 命令行入口 | `cmd/lazywolf/client.go` | 导入、领取、端点和转发管理、前台运行、状态、删除本机连接 |
| 桌面入口 | `cmd/lazywolf-desktop`、`internal/desktopui` | 原生窗口、服务打开、SSH 密钥路径选择、反馈及 USB 手机隐私界面 |
| 桌面控制器 | `internal/desktop` | 异步工作、事件快照、连接与刷新互斥、服务目录和动态回环端口 |
| Windows 适配 | `internal/client` | DPAPI 存储、配置锁、gVisor 网络栈、TCP/UDP/HTTP 转发、网络通知、状态文件 |
| 共享协议 | `internal/claimclient`、`claimuri`、`devicecatalog`、`profilecheck`、`tlspin` | 领取契约、URI、授权目录、配置校验和 HTTPS SPKI 钉扎 |
| 共享隧道核心 | `internal/tunnel`、`wglog`、`wgnet` | wireguard-go 生命周期、握手事件、端点切换与 UDP/TUN 适配 |

`internal/tunnel` 同时由 Android 的 `mobile/lwmobile` 使用，不依赖 Windows 配置路径、DPAPI 或 gVisor。桌面界面不直接修改服务端授权，也不读写 Android 客户端的本地规则。

## 流量路径与权限

```mermaid
flowchart LR
    A["浏览器 / OpenSSH / 远程桌面"] --> L["127.0.0.1 临时端口"]
    L --> F["TCP / UDP / HTTP 转发"]
    F --> N["gVisor 用户态网络栈"]
    N --> T["共享 WireGuard 隧道核心"]
    T --> S["服务端：设备与服务授权检查"]
    S --> D["已登记的目标服务"]
```

- 不安装虚拟网卡或驱动，桌面连接不要求管理员权限，也不改系统路由、DNS、代理或路由器。普通程序继续使用原网络。
- 桌面自动端口只监听 `127.0.0.1`，连接成功不等于 Windows 获得虚拟网段的系统路由；Windows `ping VIP` 或直接打开 VIP 不属于该入口。
- 命令行 `run -allow-lan` 是单独的显式选项：仅允许本机具体 IPv4 地址的临时 `-L` 监听，不接受 `0.0.0.0`，仍检查目标 AllowedIPs。桌面没有该共享入口。
- TCP 保留双向复制与半关闭；UDP 按本地来源维护会话并使用空闲截止时间回收。网络事件和一次性定时器负责状态变化，没有产品轮询。
- HTTP 类型服务可适配 Host、Origin、Referer、同源跳转与 Cookie；WebSocket 和流式响应保留。HTTPS、SSH/RDP 和普通 TCP/UDP 保持原始转发。HTTP 兼容的边界见 [桌面说明](windows-desktop.md#网络边界)。

## 领取、密钥与本地存储

默认领取在客户端生成私钥，只上传公钥；服务端返回隧道配置和 PSK。`-server-key` 是旧控制台兼容选项，不会自动降级到它。`.conf` 导入仍支持，但仅接受单 Interface/Peer、IPv4 和已支持字段，不执行 wg-quick 脚本；错误不回显密钥值。

领取要求 HTTPS 和非零有效 SPKI pin，支持控制台生成的 `lazywolf://claim` 连接码。URI 与另传 pin 不一致时拒绝。钉扎在每次 TLS 握手及恢复握手中检查，不经过 HTTP 代理、不跟随重定向。一次性 token 不写错误日志，输入其他字段的疑似连接码也会拒绝回显。

默认连接数据在 `%LOCALAPPDATA%\LazyWolf\client\<name>\`：

| 文件 | 当前用途 |
| --- | --- |
| `profile.json` | 非机密配置：端点顺序、虚拟地址、AllowedIPs、MTU、转发、SPKI pin，以及新领取连接的设备/目录元数据 |
| `secrets.dpapi` | 当前 Windows 账户保护的私钥和 PSK |
| `client.lock` | 同一连接只允许运行一个实例；桌面和 CLI 共用 |
| `status.json` | 运行时非机密快照；状态变更触发合并写入，CLI 只读，不开启控制 IPC |

配置写入和删除受运行锁保护。删除只影响本机；撤权必须在服务端执行。成功导入后应妥善处理原本含明文私钥的 `.conf`，客户端不会替用户删除任意原文件。DPAPI 数据不可视为可直接跨账户复制的备份。

## 连接状态与服务目录

端点为有序列表。首次连接从首项开始，握手失败按退避切换并重新解析；网络地址变化重置优先级。网络事件报告可用 IPv4 集合变空时暂停退避，地址恢复或有效握手再推进；单纯启动时读到空集合不直接进入该状态。端点更新使用不含私钥的 `IpcSet`；解析或更新失败不把未生效端点报告成当前端点。

Windows 网络通知目前按可用 IPv4 地址集合变化判断。只有网关变化、地址保持相同的网络切换可能不能即时重置端点；握手失败仍会驱动后续恢复。这是保留的实现限制，未列为已解决。

新领取连接按需读取设备授权目录，为服务分配回环端口。服务刷新会停止当前会话、重新取目录并重建监听；用户断开优先于迟到刷新结果。旧配置没有目录时保留手工转发；有目录时历史手工转发只有仍被授权才启用。端口随会话可能变化，不写成永久服务地址。

连接、刷新与保存由控制器事件更新 UI。保存/打开/复制提供轻量反馈，错误持续显示；SSH 退出或认证失败保留终端。SSH 私钥选择只传文件路径给系统 OpenSSH，不读取、复制或保存私钥内容。

## 命令行入口

```text
lazywolf client import <file.conf> [-name home]
lazywolf client claim "<lazywolf://claim 连接码>" [-name home]
lazywolf client claim "<HTTPS 领取链接>" -tls-spki-sha256 <pin> [-name home]
lazywolf client endpoint add|rm|list [-name home] [-first] <host:port>
lazywolf client forward add|rm|list [-name home] [udp:]13389=10.66.67.2:3389
lazywolf client run [-name home] [-L spec ...] [-dns <IPv4[:port]>] [-allow-lan]
lazywolf client status [-name home]
lazywolf client remove [-name home]
```

示例只说明语法，不表示目标已登记或授权。`run` 前台运行，Ctrl+C 关闭；`status` 不持有运行锁时显示未运行，只展示配置。配置名、端点、转发和数据目录都有输入校验；准确参数以当前 `cmd/lazywolf/client.go` 为准。

## 验证状态与待完成

| 项目 | 状态与证据 |
| --- | --- |
| CLI/桌面共享隧道、目录、锁、取消和刷新竞态 | 已实现，Go 回归及隔离真实 WireGuard 往返通过 |
| GUI 真实领取、网页及 RDP | Windows 10 虚拟机已验收；网页为 演示应用 登录页，RDP 由用户确认打开；记录（不随源码快照提供） |
| SSH 完整密钥认证 | 已经 GUI 建立的隧道与隔离通道完成远端命令；密钥留在本机，范围说明（不随源码快照提供） |
| 指定私钥文件 UI | 原生控件和命令构造通过；未将真实密钥放进虚拟机并从该选择器做完整交互登录 |
| 正式版 0.1.2 | 正式构建、全量 Go/vet、隐藏原生控件及无窗口版本检查通过，未新增部署或真实服务复验；记录（不随源码快照提供） |
| 真实链路性能、同地址换网恢复、更多 Windows 环境 | 待专项验收；回环吞吐样本不能代替实际链路指标 |
| Windows 代码签名、安装器、自动更新、wintun 透明模式 | 未实现，属于后续范围，不作为现有用户态路径已交付能力 |

最新构建不自动改变部署状态；当前运行版本需另行核查，不从本文中的构建版本推断。

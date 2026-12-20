# 本机临时扫码窗口（私有验收工具）

此 Windows 辅助程序只把当前 `desktop-acceptance` 隔离夹具的一次性连接码显示为二维码，供正式手机 App 扫描。它不属于产品，不修改 App，也不会领取连接、启用 VPN 或连接任何网络。

运行可见窗口前必须取得用户同意。唯一参数是 `--root <当前夹具绝对目录>`；参数不含连接码。工具只读该目录的 `fixture-marker.json` 和 `claim-uri-private.txt`：

- 目录命名与 `tools/desktop-acceptance` 一致；marker 的格式、目录、32 字节 run ID、关闭标记及 30 分钟新鲜度必须通过。
- 拒绝网络/设备/流路径、符号链接、junction/reparse、文件硬链接和宽权限；逐级锁定目录，文件读取时禁止其他句柄写入或替换，输入最多 512 字节。读取前后核对 marker。
- 只接受正式解析器认可、目标精确为 `https://127.0.0.1:17861/claim/<token>` 的连接码。工具不读取控制口令、VPN/SSH 密钥或生产目录。
- 复用仓库二维码编码器，仅在内存生成 PNG 和像素。不写图片、不使用剪贴板、不打印输入或路径；输出仅为 `viewer_closed` 或 `viewer_refused`。

窗口先以隐藏状态创建。只有 DWM 正常、`SetWindowDisplayAffinity` 成功且回读确认为 `WDA_EXCLUDEFROMCAPTURE` 或 `WDA_MONITOR` 后才显示和绘制。任何检查失败均不显示二维码；每次绘制重新检查，DWM 变化立即关闭。窗口不能调整大小，120 秒自动关闭，也可按 Esc 或点自身关闭按钮。它不操作其他窗口、权限提示或手机。

这是系统提供的捕获限制，**不是保证内容无法被任何方式捕获的安全边界**；不可主动截图、上传或录屏此窗口。用户扫码后应立即关闭窗口，再在手机内确认添加。关闭时尽力清除可访问的输入/图片缓冲区，不承诺运行时、图形栈或第三方库内部副本完全擦除。源连接码文件仍由夹具撤销与清理流程管理。

仅使用现有依赖缓存构建，设置 `GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、`GOTMPDIR=D:\Apps\LazyWolf\.gotmp`，执行 `go test -mod=readonly ./tools/claim-qr-viewer` 及 `go build -mod=readonly -trimpath -ldflags=-H=windowsgui -o <私有产物路径> ./tools/claim-qr-viewer`。

单元测试只生成合成连接码，检查 marker/路径/文件拒绝、锁定及二维码像素，不创建窗口或访问设备。编译与这些测试不证明系统捕获限制或手机实际扫码已通过；可见运行需要另行授权与验收。

Win32 依据：[SetWindowDisplayAffinity](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity)、[GetWindowDisplayAffinity](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getwindowdisplayaffinity)、[SetDIBitsToDevice](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-setdibitstodevice)。

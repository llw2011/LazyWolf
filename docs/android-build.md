# Android 客户端构建与测试

应用包名为 `local.lazywolf.client`。具体版本和版本编号见 [版本清单](../internal/version/release.properties) 中的 `android` 和 `androidCode`。签名材料、安装包和个人设备验收记录不包含在源码中。

## 构建环境

使用 PowerShell 7，按 [Go 模块](../go.mod) 与 [构建脚本](../scripts/build-android.ps1) 要求准备 Go、gomobile、gobind、Android SDK 和 NDK。项目使用 Android Studio 的 JBR。脚本默认离线构建，运行前请准备好依赖缓存。

## 构建 APK

从仓库根目录按目标选择一条命令。

```powershell
./build.ps1 -Target android
./build.ps1 -Target android -Emulator
./build.ps1 -Target android -Release
```

正常手机包使用 ARM64，模拟器包使用 x86_64。构建会检查 Go 代码、Android 依赖、资源、打包和对齐。正式构建还会检查应用签名、包名、版本、调试状态和测试入口。

正式签名由构建进程的环境变量 `LAZYWOLF_SIGNING_KEYSTORE`、`LAZYWOLF_SIGNING_STORE_PASSWORD`、`LAZYWOLF_SIGNING_KEY_ALIAS` 和 `LAZYWOLF_SIGNING_KEY_PASSWORD` 提供。不要把密码写入脚本、参数或版本库。自行签名的 APK 无法直接覆盖其他签名安装的应用。

正式包、调试包和模拟器包分别位于 `artifacts/releases/` 下的 `android`、`android-debug` 和 `android-emulator`，同类只保留最新版本。正式包随附 `build-info.json`。安装文件签名与[客户端更新包签名](client-updates.md)分别校验。

## 验证

先用隔离测试网络核对邀请、申请与审批、服务访问和断线恢复，再测覆盖升级。确认原有 VPN、连接及规则已妥善保存。Android 的 VPN、相机和安装应用权限须经使用者确认。测试结束后撤回临时授权并清理测试连接。

[Android 设计](android-design.md) · [使用手册](user-guide.md) · [源码架构](architecture.md)

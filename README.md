# LazyWolf

[![License: AGPL-3.0-only](docs/license-badge.svg)](LICENSE)

**English** · [简体中文](README.zh-CN.md)

**Leave the computer at home. Take your apps with you.**

Open your home photo library from your phone, reach your desktop while travelling, or share just one report with a teammate. LazyWolf runs on a computer you choose. You decide which devices can open each app.

[Set up a home host](#set-up-a-home-host) · [Use an invitation](#use-an-invitation) · [Connect Muse](#ask-muse) · [Build from source](#build-from-source)

## Download and install

Use a trusted installer from your administrator or [build from source](#build-from-source). Installing LazyWolf does not join a network. An invitation points to your own host.

| Where do you want to start? | What to install |
| --- | --- |
| At home, with no invitation | Windows x64 installer → **提供家里的应用** (Host apps at home) |
| On another computer | Same Windows installer → **安装桌面客户端** (Desktop client) |
| On a phone | Android APK for ARM64, Android 9 or later |
| On a server with a public address | Windows installer → **搭建中继服务器** (Relay), or the Linux x64 relay |

### Set up a home host

1. On a Windows computer that can stay awake, install the home host and open **懒狼管理** (LazyWolf Management).
2. Add one app. Try a web page you can already open on that computer.
3. In **我的设备** (My devices), invite your phone and grant it access to the app. Use a separate invitation for each device.

**No public IP at home?** Pair the host with a [relay you control](docs/relay-guide.md). The host connects out to the relay, so you can leave the home router’s inbound ports closed.

### Use an invitation

1. Scan the QR code on Android or paste the invitation on Windows. Check the host before accepting.
2. Connect and open **可用应用** (Available apps). If the list is empty, ask the administrator to select this device under the app’s permissions.
3. Open a web page in your browser. For remote desktop, use the target computer’s usual sign-in. On Android, copy the address into your remote desktop app.

Only a device that **offers** an app needs **访问与共享** (Access and share). A device set to **连回家里** (Connect home) can use the apps granted to it.

## Ask Muse

> “Find the latest quote in the project folder.”
>
> “Is Remote Desktop running on the office PC?”

In the [web console](docs/web-console.md#接入-ai-助手), go to **设置 → AI 助手 → 添加助手**. For the first question, grant read-only access to one folder. For the second, allow a status check for that service. You can also share a read-only dashboard with an assistant that can interpret images.

Import the connection file into your assistant’s private settings. Keep it out of chats. Change or revoke access from the console.

## Keep an eye on Android apps

On Android 10 or later, limit an app’s internet access while leaving other apps online. Already using another VPN? Save the invitation without connecting, or [review preinstalled apps over USB](docs/privacy-protection.md) from Windows. A flagged app deserves a closer look. A match alone does not prove it sent private data.

## Build from source

See the [component versions](internal/version/release.properties) and follow the [Windows](docs/windows-desktop.md#构建正式版程序) or [Android](docs/android-build.md) setup instructions. From the repository root in PowerShell 7, run `./build.ps1` to check and test the Go code.

[User guide](docs/user-guide.md) · [Updates](docs/client-updates.md) · [Architecture](docs/architecture.md) · [Privacy research](docs/privacy-evidence.md)

## License

Copyright © 2026 龙 and LazyWolf contributors.

LazyWolf’s original code and documentation are licensed under the [GNU Affero General Public License, version 3 only](LICENSE) (AGPL-3.0-only). Earlier releases retain their original terms. Third-party materials retain their own licenses. See [Third-party notices](THIRD-PARTY-NOTICES.txt) for the original credits and terms, including [NOIR](internal/privacycatalog/assets/NOIR-NOTICE.txt), WireGuard, gVisor and ZXing.

Open **开源许可** on the Windows desktop or **About LazyWolf → Open source license** on Android to read them offline. The home host and relay also support `--licenses`.

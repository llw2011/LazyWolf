# Windows 发布者签名

面向发布维护者。普通用户安装时无需配置证书。Windows 通过 Authenticode 显示程序发布者，懒狼另用 OTA 签名核验更新包。公开分发前两项都要核对。

## 本机签名

本机版本选用专用自签证书。它能让构建者确认文件由同一把密钥签署、内容完整。其他电脑仍可能显示“未知发布者”。安装时不要导入信任根或关闭系统保护。

安装工具要求见[安装说明](../installer/README.md)。两种方式都使用 Windows SDK 的 x64 [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)。以下命令均从干净的源码提交上依次执行，每步成功后再继续。

### 更新家庭主机与中继

0.1.49 沿用已发布的桌面客户端 0.1.34。打包和分发检查会核对该桌面版本的提交与 SHA-256，并要求家庭主机、中继和安装包来自同一提交。既有 Windows 与 Android 客户端更新包保持原样。

```powershell
./build.ps1 -Target server -SignWindows -LocalPublisher
./build.ps1 -Target relay -SignWindows -LocalPublisher
./build.ps1 -Target installer -SignWindows -LocalPublisher
./build.ps1 -Target publisher -LocalPublisher
```

### 仅更新 Windows 桌面客户端

安装包 0.1.41 纳入桌面客户端 0.1.31。沿用同一发布者已签名的家庭主机和中继 0.1.40，以及原 Android 正式包和更新包。保留这些文件，使用原签名身份执行以下四步。

```powershell
./build.ps1 -Target desktop -SignWindows -LocalPublisher
./build.ps1 -Target installer -SignWindows -LocalPublisher
./build.ps1 -Target ota -Component desktop
./build.ps1 -Target publisher -LocalPublisher
```

打包时直接读取三个 Windows 成品，家庭主机与中继须来自同一次源码提交。最后一步核验两个平台并生成[官方更新目录](official-feed.md)。上述命令不会上传文件或更新正在运行的服务。

### 首次构建或所有 Windows 程序同时发新版

只有在家庭主机和中继也需要重新构建时才使用下面的完整流程。已发布的版本请保留原文件，避免同一版本出现不同摘要。

```powershell
./build.ps1 -Target publisher-init -LocalPublisher
./build.ps1 -Target windows -SignWindows -LocalPublisher
./build.ps1 -Target relay -SignWindows -LocalPublisher
./build.ps1 -Target installer -SignWindows -LocalPublisher
./build.ps1 -Target ota -Component desktop
./build.ps1 -Target publisher -LocalPublisher
```

首次初始化通过 Windows 的 [New-SelfSignedCertificate](https://learn.microsoft.com/en-us/powershell/module/pki/new-selfsignedcertificate) 在当前用户的个人证书区创建一张 `LazyWolf Local Code Signing` 专用证书。它使用 RSA 3072 位密钥，有效期三年，私钥不可导出。重复初始化只复用已有身份。重名、证书失效或密钥不可用时停止，不会自动轮换。请把首次显示的公开 SHA-256 指纹保存在可信位置，后续可与各组件 `build-info.json` 中的 `windows_publisher.certificate_sha256` 对照。

本机签名不请求外部时间戳，不修改系统信任库。检查时逐个核对实际程序的内嵌签名、内容摘要和证书指纹。本机通过后仍需把对外的 Windows 受信任发布者检查单独列为待验。

## 受信任发布者签名

在专用 Windows 构建环境使用已获授权的代码签名证书，确保当前用户的个人证书存储区能使用它。仓库不导出密钥，不读取 PFX 密码。

只在构建进程中设置以下环境变量。

| 变量 | 填写内容 |
| --- | --- |
| `LAZYWOLF_SIGNING_WINDOWS_THUMBPRINT` | 发布者证书的 40 位十六进制指纹，去掉空格。验签时也要指定，按事先核对过的指纹判断发布者。 |
| `LAZYWOLF_SIGNING_WINDOWS_TIMESTAMP` | 证书服务商提供的 HTTPS RFC 3161 时间戳地址，不含登录信息、查询参数或片段。只在签名时使用。 |

这种方式会访问时间戳服务，证书设备也可能要求操作者确认。仅更新桌面客户端时，按上面的四步执行，去掉 `-LocalPublisher`，并确认现有家庭主机和中继均由同一受信任证书签名。以下为完整构建流程。

```powershell
./build.ps1 -Target windows -SignWindows
./build.ps1 -Target relay -SignWindows
./build.ps1 -Target installer -SignWindows
./build.ps1 -Target ota -Component desktop
./build.ps1 -Target publisher
```

## 复核

签名发生在计算发布摘要和制作更新包之前。安装器复用验签后的服务端、桌面端和中继文件。[Inno Setup](https://jrsoftware.org/ishelp/topic_setup_signtool.htm) 在编译时同时签署安装器与卸载程序。若签名或时间戳失败，修复后重新构建。不要对现有成品直接补签，这会改变文件摘要。

`publisher` 先执行完整分发核对，需要本地也有匹配的 Android 正式构建。随后检查 Windows 更新包存在、四个 Windows 可执行文件的校验清单、内嵌签名和发布者指纹。省略 `-LocalPublisher` 时还会核对系统信任和时间戳，并拒绝本机自签版本。已签名的安装包仍需在干净的虚拟机核对安装、卸载及实际发布者。

没有证书时可运行 `./build.ps1 -Target publisher-test`，只覆盖规则和参数，不访问证书、签名或发布文件。

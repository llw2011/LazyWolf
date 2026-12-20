# 发布方如何提供懒狼更新

自建家庭主机的管理员只需要[填写更新目录，确认发布](client-updates.md#管理员发布)。以下步骤供维护更新站点的人使用。

## 在构建机准备

1. 按[签名包说明](client-updates.md#生成签名包)生成两个平台的正式签名包。
2. 在仓库根目录执行 `./build.ps1 -Target official-feed`。检查通过后，打开 `artifacts/releases/official-feed/<桌面版号>-<Android版号>/`。交付文件是 `lazywolf-official-feed.zip`。同目录的 `build-info.json` 记录各包版本、来源和摘要，`SHA256SUMS.txt` 用于核对整个 ZIP。
3. 本地签名版执行 `./build.ps1 -Target publisher -LocalPublisher`。使用公共信任证书的发行版执行 `./build.ps1 -Target publisher`。参见 [Windows 发布者签名](windows-signing.md)。上述步骤不会上传文件或开启分发。

`official-feed` 要求两个平台各有一个文件名严格匹配的更新包。构建程序校验签名和内容，在本地隔离的 HTTPS 站点分别模拟域名根目录和子目录，用家庭主机的下载代码读取 ZIP 内的文件。检查不会访问公网。若任一平台版本倒退、同版本内容不同，或 Android 新版的版本编号未增加，已有交付目录会保留，生成停止。修复包需提高相应客户端版本后重新构建和签名。

## 提供静态下载

核对 ZIP 摘要后，在服务器的临时目录解压。公开目录只提供这两个文件，保留小写名称。

| 文件 | 用途 |
| --- | --- |
| `windows-amd64.lwupdate` | Windows 桌面客户端 |
| `android-arm64.lwupdate` | Android 手机客户端 |

- 使用受信任的公网 HTTPS 域名。例如给管理员 `https://updates.example.com/mirror/v1/`，下载地址就在此目录下。管理员只填写目录，省略 ZIP 和文件名。
- 让站点直接返回完整文件、HTTP 200 和准确的 `Content-Length`。关闭动态压缩、登录跳转和首页回退。缺少文件时返回 404。
- 在临时位置上传并校验完再原子替换。已有站点如启用了缓存，切换时更新这两个文件的缓存。不要公开整个构建目录、管理服务的数据或签名资料。

## 验证上线

构建机保留两个签名包时，可以在当前进程临时设置 `LAZYWOLF_CHECK_OFFICIAL_FEED=1` 和 `LAZYWOLF_OFFICIAL_FEED_URL`（公网 HTTPS 更新目录），执行 `./build.ps1 -Target test -TestVerbose -TestPattern '^TestLiveOfficialFeed`。完成后清除变量。测试使用临时家庭主机，从公网同步两个签名包并比对完整文件。审批、客户端下载与停止分发都在隔离环境中进行，不改正式渠道。

从外网取回两个文件，逐一对照构建清单中 `packages[].sha256`。这是签名包本身的摘要。`payload_sha256` 对应包内的桌面程序或 APK。用独立测试主机打开 **自动获取官方更新**，确认最新版本先显示为 **待发布**。只批准其中一个平台，再由两种设备分别检查，验证只有获准平台收到更新。

如需暂停，先停止提供有问题的下载，再让已批准该版本的管理员点 **停止分发**。撤下上游文件不会自动撤销已发布的副本，也不会让设备降级。

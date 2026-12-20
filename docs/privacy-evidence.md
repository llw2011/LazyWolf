# 懒狼公开隐私证据库

版本日期为 2026 年 11 月 30 日。手机和电脑在本地检查应用，操作时提示限制可能影响哪些功能。想了解这些建议的依据，可以在下表按证据类型查阅研究样本和原始来源。每条记录的包名、版本范围和中英文说明也收录在[完整规则数据](../internal/privacycatalog/assets/privacy-rules.v2.json)中。

## 公开样本已有回传记录

这些报告把传输行为与具体样本关联起来。相同包名也可能出现在其他地区、固件和后续版本上。判断当前手机是否发生了相同传输，还需要这台手机上的独立证据。

| 类别 | 研究样本及版本 | 研究者观察到了什么 |
| --- | --- | --- |
| 运营商自注册 | 小米 HyperOS 3.0、Android 16 的联通 SystemHelper 3.0.1-20260313 | 作者比对本地记录和网络报文，确认发往联通服务的内容含位置、设备和 SIM 标识及应用清单。取证仅限一台手机，原始抓包为保护隐私未公开。[样本报告](https://github.com/acxun/hyperos-dm-report/blob/d9c14777a9a35ebd821774d8f688857ab9a28451/docs/report_public.md) |
| 运营商自注册 | 国行 Redmi Note 11 的 MIUI 12.5.4.0，一加 9R 的 LE2100_11_A.05，realme Q3 Pro 的 RMX2205_11_A.13，均为 Android 11 | 作者在移动组件的请求里读到已安装应用清单。小米使用一个包名，一加与 realme 使用另一个。[WiSec 2023 论文，第 4、6.2 节](https://www.scss.tcd.ie/Doug.Leith/pubs/wisecfp034-liu.pdf) |
| 系统更新 | BLU ADVANCE 5.0 HD、Android 6.0，ADUPS 更新器 4.1.0.0 | 2017 年报告展示了更新检查报文中的 IMEI 与固件构建信息。限制整个更新器可能延误安全补丁。[CERT.LV 研究，第 9–16 页](https://www.cert.lv/uploads/janisdzerinshandoutne.pdf) |
| 诊断 | 华为 MAR-LX1B、Android 9、系统构建 9.1.0.372，预装 SwiftKey | 研究者看到输入法发送崩溃堆栈。在另外的使用统计请求中，还看到了前台应用名与输入字符数。[Liu 等，2021 年，第 Ⅴ 节](https://www.scss.tcd.ie/Doug.Leith/Android_privacy_report.pdf) |
| 预装 SDK | 同一华为固件的手机管家 | 研究者核实手机管家内嵌 Avast 和奇虎 360 的 SDK，分别观察到安装应用时发送应用信息，以及周期性发送设备信息。限制宿主会同时影响在线扫描等功能。[原报告，第 Ⅳ、Ⅴ 节](https://www.scss.tcd.ie/Doug.Leith/Android_privacy_report.pdf) |

历史记录也要按样本阅读。FTC 对 BLU 的投诉还涉及早期 ADUPS 服务收集短信正文等指控。懒狼在上述 4.1.0.0 的规则里仅列出 CERT.LV 在该版本展示的字段。[FTC 原始投诉，第 12 段](https://www.ftc.gov/system/files/documents/cases/172_3025_c4657_blu_complaint_9-10-18.pdf)

## 待核实的行为

| 线索 | 已知范围及缺口 |
| --- | --- |
| Redmi K60 Ultra 的联通 SystemHelper | 2026 年 11 月公布的逆向分析发现周期采样、上报安排，以及两个发送端口。报告未给出 APK 版本及这次样本传输的实际载荷。上表中的流量实测来自另一版本。[吾爱破解原始分析](https://www.52pojie.cn/thread-2137275-1-1.html) |
| 小米电信终端自注册 | HyperOS 3.0 上的 15.1.22 有注册字段和成功记录，作者没有捕获那次请求。具体发出了哪些字段仍待实测。[样本报告](https://github.com/acxun/hyperos-dm-report/blob/d9c14777a9a35ebd821774d8f688857ab9a28451/docs/report_public.md) |
| 数据基础服务（`com.oplus.statistics.rom`） | ColorOS 组件 5.8.62.00（版本码 530806200）的静态分析识别出应用清单、日活和启动事件的上报代码。报告未确认最终接收域名，也没有提供这些事件的实际传输记录。[原始分析，第 2.3–2.4 节](https://github.com/tomac4t/coloros-privacy-audit/blob/0e1fddfed820e990bbf9b7707b03623334535915/report-phase5-purpose-and-destination.md) |
| 华为、测试手机的电信短信注册组件 | TelemetryCleaner 的目录分别列出 `com.huawei.android.AutoRegSms` 和 `com.hihonor.android.AutoRegSms`。清单未给出对应 APK 版本、短信内容或发送记录。懒狼桌面端结合手机上该包声明的发送短信权限检查这类预装组件。手机 VPN 无法限制短信发送。[上游目录](https://github.com/Eynnzerr/TelemetryCleaner/blob/94aadefd6b1bec80552be86634acb1bc779375af/app/src/main/java/com/eynnzerr/telemetrycleaner/data/PackageDirectory.kt#L29-L37) |
| 内嵌 Facebook Graph SDK | 研究在 806 个预装应用样本中识别出该 SDK。汇总发现不能据此点名某个用户的应用，也不能证明它实际上传了哪些数据。因此这项仅供查阅。[Gamba 等，IEEE S&P 2020，第 Ⅲ.B 节](https://zenodo.org/records/3457900) |
| NOIR 的五条小米系线索 | 包括使用统计、MiSight 诊断、OneTrack、功耗分析和系统广告。上游分类表只提供包名和类别，未注明受测固件、应用版本或对应流量。[固定版本的上游分类表](https://github.com/Verlintas/NOIR/blob/7b14d6c6ac751b291df3936844aa6291d3790fb5/core/src/commonMain/kotlin/app/noir/core/Classifier.kt) |

限制数据基础服务联网或停用它，可能影响系统使用统计。手机端可以解除联网限制。若在电脑端选择卸载预装应用，移除只作用于当前手机用户，恢复依赖系统仍保留该安装包。原有应用数据和权限设置可能丢失。[电脑端的操作和恢复](../internal/phoneprivacy/README.md#操作和恢复)

## 怎样补充或纠正记录

1. 附上原始研究、论文或可公开核验的观测，说明机型、地区、固件、组件版本和触发条件。缺少版本时直接标明未知。SDK 记录尽量找到包含它的实际应用包名。
2. 分开写看到的事实和仍待确认的部分。例如，“申请定位权限”“在本地记录位置”“向某个服务器连接”“报文中有位置”是四种不同的发现。只有能把样本、传输和所述数据对应起来，才归入第一组。
3. 写下限制可能影响的功能。规则只提示检查，用户自行决定是否限制。更新后修复、地区版本差异或相反的观测，也欢迎按具体版本补充。公开材料需先隐去设备标识、账号和用户内容。

新线索不需要匹配维护者手边的手机。资料中没有可靠宿主包名时就留作研究记录；SDK 的代码名称、厂商名称、UID 或常见端口都不能用来猜测某台手机上安装了哪个应用。

如 GitHub 网页暂时打不开，可直接阅读同一修订的原文。[HyperOS 取证报告纯文本](https://raw.githubusercontent.com/acxun/hyperos-dm-report/d9c14777a9a35ebd821774d8f688857ab9a28451/docs/report_public.md) · [NOIR 分类表源码](https://raw.githubusercontent.com/Verlintas/NOIR/7b14d6c6ac751b291df3936844aa6291d3790fb5/core/src/commonMain/kotlin/app/noir/core/Classifier.kt)

# Prism 移动端方案

本文定义移动端的交付边界。稳定安装包支持 Windows 和 macOS；Android 已提供 Beta 测试包，其他移动平台尚未发布。

开发状态：Android `0.2.0-beta.10` 已在[手机独立仓库发布](https://github.com/yuuolo/prism-phone/releases/tag/android-v0.2.0-beta.10)，工程位于 `android/`，JNI 桥位于 `crates/prism-android/`。[发布 CI](https://github.com/yuuolo/prism-phone/actions/runs/46298542757)通过 ARM64/x86_64、Debug/Release、双 Lint、Rust/JVM、API 26 与 Android 17 / 16 KiB 两端各 38 项主回归和两项传输专项，以及共八份独立 180 秒 Doze 报告。实际原签名发布包从 Beta.2 直接覆盖和 code 14 覆盖均通过，旧配置及 Keystore 保留。构建和模拟器不能替代真机稳定性验证；范围见[发布说明](releases/android-0.2.0-beta.10.md)及[完整配置记录](android-full-config.md)。

Android 当前交付至 Beta.10，增加完整配置运行、覆写脚本、providers、应用规则、热重载及多组/DNS 扩展；Beta.9 修复切网恢复，Beta.8 新增高级 DNS，Beta.4 完善首次分类数据和默认策略。更新通道为独立的 `android-updates/android-update.json`，旧仓库镜像与通道继续维护，不改变桌面 latest；Alpha 用户需手动覆盖安装 Beta 一次。iOS/iPadOS 和 HarmonyOS NEXT 继续暂停，目前没有相应安装包。

## 产品边界

Android 完整版功能以[完整范围与验收](android-full.md)为准。`0.2.0-beta.10` 增加完整配置阶段交付，但不宣称全部 Clash/sing-box 或高级目标兼容；仍需真机长时后台、耗电、无线切换、局域网第二设备及实际节点账号验收，未达到稳定版标准。

手机端与电脑端分别设计界面、运行机制、设置和发布流程。移动端不追求桌面功能齐全；无法实现、实现成本过高或在目标系统上不稳定的功能不纳入该平台版本，不保留不可用的按钮、占位页或需要反复重启的兼容模式。

Android、iOS/iPadOS、原生鸿蒙各自适配系统 VPN 接口和应用生命周期，不要求三平台功能完全一致或同时发布。兼容安卓应用的旧版鸿蒙仅在完成对应设备验证后列为 Android 包的兼容设备，不能据此宣称支持原生鸿蒙。

## 首版保留范围

- 连接/断开、明确的运行状态与错误提示。
- 订阅导入、手动更新、单节点添加、节点选择和按需延迟测试。
- 基础规则分流；仅开放在对应平台实测通过的协议和配置。
- 系统 VPN 接管及配套 DNS 解析；DNS、IPv6 行为必须经过该平台验证，不能只靠界面开关宣称防泄漏。
- 简单的速度/流量显示、容量受限的本地诊断日志；日志隐藏订阅凭据和节点密钥。
- 使用系统支持的方式处理后台运行、网络切换和重连；重试有上限，用户手动断开后不自动连接。

首版界面以连接、节点/订阅、设置为主，不复制桌面完整导航。低频功能不维持后台轮询；不以持续探测和测速维持所谓在线状态。

## 不纳入移动端的桌面功能

用户最新扩展目标已将 JavaScript 配置覆写、更多规则与代理组、Android 按应用分流/统计和连接地图纳入开发，见[高级能力扩展](android-advanced.md)。下列边界相应调整；已有 Beta.4 不因此自动具备尚未验收的功能。

- 独立 Tailscale 客户端管理、代理 VPN 与 Tailscale VPN 双开，以及桌面的守护进程/接口防火墙例外。移动端不为功能对齐引入嵌入式组网。
- Windows WFP、管理员/root 服务、桌面式内核进程管理、动态下载安装并切换多个内核。
- PC 进程路径与桌面进程识别方式、大量实时连接轮询及桌面连接导出工具。新增按应用能力采用 Android 包/UID 模型，不能照搬 PC 路径。
- WebDAV 后台同步和桌面自动化。JavaScript 仅先承载配置覆写，不提供任意桌面系统自动化。已交付的局域网共享与固定链式代理继续保留。
- 基于“连接列表或流量不变”重启内核的桌面看门狗。移动端正常锁屏、系统挂起和省电限制不能作为故障依据。

这些功能不属于手机端默认路线；后续如需调整范围，须重新评估实际需求和目标系统的稳定实现条件。

## 按平台处理

| 平台 | 实现边界 |
| --- | --- |
| Android | 使用系统 VpnService 和生命周期机制；系统常开 VPN/阻止无 VPN 连接仅在实际支持并验证后提供指引，不用后台保活技巧替代系统能力。 |
| iOS/iPadOS | 使用 Network Extension；连接恢复、后台运行和分发遵循系统能力，不承诺任意后台进程、定时任务或永久断网保护。 |
| 原生鸿蒙 | 使用原生 VPN 扩展及应用生命周期；先验证 SDK、设备权限和分发条件，再决定是否进入实现，不用 APK 兼容容器充当原生支持。 |

共享 Rust 协议和配置代码以可移植性为前提，系统网络接入层分别实现；不通过 root、越狱、私有 API 或双 VPN 绕过平台限制。

## 配置和发布隔离

移动端使用独立设置模型和安装/更新渠道，不复用桌面 TUN 服务、系统路径或桌面安装包更新清单。共享订阅时仅提取受支持的节点，手机规则独立设置；不支持的配置明确提示，无法保持关键路由或 DNS 语义时拒绝启用，不静默改成直连。

桌面现有功能不因移动端精简而移除。移动端文档和界面仅展示该平台已交付能力，不能将桌面验证结果当作移动端验证结果。

## 交付门槛

每个平台在稳定发行前分别完成真机上的连接、DNS/IPv6 路由、Wi-Fi/蜂窝切换、锁屏、后台挂起、权限撤销和手动断开测试，并检查耗电与内存增长。用于真机验证的 Alpha 包可在构建与模拟器验收通过后先分发，发布说明必须区分已经验证的范围和待验证项目。

对于不支持或无法稳定通过验证的可选功能，直接从该平台移除。若基础联网、解析或生命周期本身不稳定，则暂不发布该平台版本，不将自动重启当作稳定性的替代品。

## 官方分发与网络接口参考

- [Apple TestFlight](https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/)
- [Apple VPN 应用规则](https://developer.apple.com/app-store/review/guidelines/#vpn-apps)
- [HarmonyOS VPN 扩展](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/net-vpnextension/)

Beta.5 已发布高级扩展第一批：候选组 url-test、fallback、按目标粘性负载均衡及自定义 HTTPS 检测地址。新增七项高级目标尚未全部完成，见[高级能力路线](android-advanced.md)。原签名和旧版升级通道继续兼容。

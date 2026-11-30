# Prism Android 0.2.0-beta.10

本版本增加完整配置运行、JavaScript 覆写、providers 快照、应用规则和热重载；沿用原包名、原签名和新旧两个更新通道。仍为 Beta，尚无真机长时、耗电及厂商网络切换验收。

- 完整 Clash 配置保留源文档，通过独立 QuickJS 执行 `main(config, profileName)`，校验后启用。脚本不具备文件、网络或 Android 系统访问能力；源文档与缓存加密保存，旧节点和设置保留。
- 首批 sing-box 严格转换后再执行 Clash 覆写，保留受支持规则的逻辑组合、默认选择和 DNS detour。无法保持语义的字段明确拒绝；不宣称完整 sing-box 兼容，暂不支持 SRS、复杂路由动作、拨号扩展或任意脚本自动化。
- HTTPS providers 在启用前解析成固定快照；文件 provider 必须显式导入，不读取配置内路径。更新或配置校验失败保留原快照。下载暂仅支持 DIRECT，不支持自定义请求头和命名代理下载。
- 支持 Android 包名/UID 分流及逻辑规则；归属未知时按受控规则拒绝，不把 PC 进程名或路径当作 Android 应用规则。
- 连接中切换模式、选择代理组、修改配置并热重载。新连接使用新策略，已有连接保留原路径；无效重载保留原内核，网络重建读取最新快照。
- 代理组增加运行状态、手动检测、真实质量曲线，以及 round-robin 负载均衡；保留 url-test、fallback 和按目标粘性策略。
- 完整配置支持 DNS 上游、策略、fallback、hosts 和显式 IPv6；默认代理加密 DNS，明文 UDP/TCP 须明确启用。修正 IPv6-only hosts 的出口地址和 sing-box 前导点子域后缀转换。
- 纳入此前独立验收的 VMess AEAD TCP/WS/gRPC；Reality/Vision、Hysteria2、TUIC、WireGuard 等新增高级协议继续暂停。iOS 与 HarmonyOS NEXT 继续暂停。

升级保持 `dev.prism.android` 和原证书；发布包同步镜像到 `yuuolo/prism`，既有 Beta.2、Beta.3 等旧客户端的下载地址继续维护，不影响桌面更新入口。

[发布 CI 46298542757](https://github.com/yuuolo/prism-phone/actions/runs/46298542757) 全部通过：双架构 JNI、Debug/Release、Rust/JVM、双 Lint、Android 8 与 Android 17 / 16 KiB 各 38 项主回归和两项传输专项，共 80 项设备测试。八份独立 180 秒 Doze 原始报告及官方归档摘要已核对，包含冷 DNS、严格 TLS/HTTP 200、PID/VPN 不变和断开负对照。

最终原签名包通过实际 Beta.2（code 3）直接覆盖至 code 18，以及延续原 Beta.2 数据的 code 14 覆盖至 code 18；均经过应用按钮与系统安装器，UID、Keystore、节点凭据、来源、收藏、选择和规则保留。安装使用已校验缓存，不作为本次线上下载验收。

Android 17 上的很旧客户端（如 Beta.2）可能在选择“每次询问”后仍返回来源设置；可以临时允许 Prism 安装来源完成覆盖，再恢复“每次询问”，或从发布页下载 APK 覆盖安装。此次 Beta.2 测试完成后已恢复来源设置；code 14 样本使用系统“仅此次允许”。详情见 [完整配置验收记录](https://github.com/yuuolo/prism-phone/blob/main/docs/android-full-config.md)。

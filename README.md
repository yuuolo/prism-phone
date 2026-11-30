# Prism Phone

Prism 手机端独立仓库。当前交付 Android Beta，原生 Kotlin 界面、Android VpnService 和 Rust 内核。桌面端在 [yuuolo/prism](https://github.com/yuuolo/prism)。iOS/iPadOS 与 HarmonyOS NEXT 暂停开发。

当前版本：[Android 0.2.0-beta.10](https://github.com/yuuolo/prism-phone/releases/tag/android-v0.2.0-beta.10)，增加完整配置运行、JavaScript 覆写、providers 快照、包名/UID 分流、热重载、多代理组和 DNS 扩展，并纳入已验收的 VMess TCP/WS/gRPC；[发布说明](docs/releases/android-0.2.0-beta.10.md)。双系统共 80 项设备测试和八份独立后台报告通过，原签名 Beta.2 直接覆盖升级验证通过。新增高级目标尚未全部完成，见[高级路线](docs/android-advanced.md)。真机验收尚未完成，仍非稳定版。

- [Android 功能、构建和验证](android/README.md)
- [完整版功能范围与验收标准](docs/android-full.md)：区分 Beta 已交付功能、软件验收与剩余真机条件。
- [按应用分流与节点质量](docs/android-app-routing.md)
- [高级 DNS 配置与验收](docs/android-dns.md)
- [移动端平台边界](docs/mobile.md)
- [迁移来源与升级兼容](docs/repository-migration.md)

开发分支 Beta.11 候选已通过完整软件 CI，增加内联 sing-box 规则集、Providers 请求头/命名代理下载、应用流量排行和连接路径图；[范围与验收](docs/android-config-extensions.md)。公开下载仍为上述 Beta.10。

## 构建

需要 JDK 17、Android SDK 37.0 / Build Tools 37.0.0、NDK 28.2.13676358、Rust Android targets 和 cargo-ndk 4.0.0。完整构建及模拟器验证见 [Android CI](.github/workflows/android.yml)。

```sh
cargo test -p prism-android --lib --locked
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
bash scripts/android/build-native.sh
bash android/gradlew -p android assembleDebug
```

仓库包含固定来源的 `prism-core` 源码快照，可独立构建，无需相邻的桌面仓库。版本与桌面端独立发布。应用包名和发布证书保持一致，以支持覆盖升级；签名密钥不进入仓库或 CI。

Beta.5 已发布高级扩展第一批：候选组 url-test、fallback、按目标粘性负载均衡及自定义 HTTPS 检测地址。新增七项高级目标尚未全部完成，见[高级能力路线](docs/android-advanced.md)。原签名和旧版升级通道继续兼容。

Beta.9 优先修复切网后的候选健康重测与恢复状态；不包含仍在隔离验收的 VMess。

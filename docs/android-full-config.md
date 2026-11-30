# Android 完整配置工作进度

当前新增工作为 Beta.11 候选 code 19：内联 sing-box 规则集、provider 请求头/指定代理下载、应用流量与连接路径图。范围和当前验收状态见[配置与可视化扩展](android-config-extensions.md)。公开版本仍为 Beta.10；下文保留历史阶段记录，不能将早期“未完成/未发布”当作最新状态。

2026-11-26 按用户要求暂停新增高级协议接入，先处理完整配置与 JavaScript 覆写、高级分流、运行中修改、代理组扩展、DNS。iOS 和 HarmonyOS NEXT 继续暂停。

当前工作分支 `codex/android-full-config` 从已验收的 gRPC code 14 源码 `d5388b3` 建立。Reality/Vision 的未验收代码独立保留在 `codex/android-vmess-candidate` 的 `5884d56`，不随此分支开放。当前私有开发版本使用 versionCode 16；包名、原签名密钥、加密配置及原更新通道保留，未发布新版本。

已实现第一阶段基础：

- 独立、版本化的 Clash 文档，保留源配置和脚本；脚本修改副本，输出保留未知扩展字段。
- QuickJS 执行 `function main(config, profileName) { return config; }`，通过参数传递配置与名称。每次创建独立运行环境，无文件、网络、模块加载或 Android 桥接能力。
- 输入/输出 4 MiB、脚本 128 KiB、引擎堆 64 MiB、栈 256 KiB、500 ms 中断预算；拒绝异步返回、数组、空值与不可序列化结果。错误不回显脚本异常或凭据。中断是引擎执行预算，不是操作系统进程隔离。
- 不调用会静默修正配置的 `sanitize`；拒绝解析警告、重复/保留名称、空组、缺失成员/provider/规则集引用与组循环。组图校验使用迭代算法。
- YAML 在进入脚本前按展开后的字符串字节数、131072 个节点和 64 层深度限制解析，保留普通别名引用，拒绝重复键、多文档和非有限数值；源文件字节限制不能代替展开后的限制。
- Android JNI 提供预览和统计，始终返回 `activated: false`，不会修改偏好设置或当前 VPN。

本地主机 `config_script` 6 项、`config_document` 4 项通过，见 `artifacts/full-config-document-tests.log`。Android 8 专用调试实例通过 4 项 JNI/存储用例（1.149 秒）及后补的页面操作用例（21.403 秒）；Android 17 / 实际 16 KiB 实例最终完整 5 项通过（19.057 秒），分别见 `artifacts/full-config-instrumentation-api26.log`、`artifacts/full-config-ui-api26.log`、`artifacts/full-config-instrumentation-api37-final.log`。加密保存用例验证原节点/设置保留、冲突及脚本失败不落盘，并在 finally 恢复原配置密文。双架构 JNI、Debug/Release APK、8 项 JVM 与双 Lint 通过，Release APK 的 16 KiB zipalign 检查通过。

Android 17 首轮 5 项中页面标题断言失败，其余 4 项通过；完整原始失败为 `artifacts/full-config-instrumentation-api37.log`，logcat 为 `artifacts/full-config-api37-first-logcat.txt`。当时系统记录页面首次显示耗时 13.478 秒；随后同一生产代码的页面复验通过（30.747 秒），再由最终完整 5 项通过。仅增加测试失败取证，未放宽断言或增加生产超时；首轮失败不算通过，也不宣称冷启动延迟根因已解决。

已补充手机草稿编辑入口和现有加密存储，保存前重新校验并检查草稿是否已被其它操作修改，不改变正在使用的会话。尚未完成：sing-box 完整导入、providers 有界获取/缓存/快照、完整规则语义校验与 Android UID 路由、多代理组实际流量、原子热重载及切网后保留新配置、DNS 策略与 IPv6 双栈验收。预览通过不代表可直接启动或已完成全部兼容。

Android 依赖启用 QuickJS `bindgen`，因为上游没有预生成 Android 绑定。Linux CI 安装 `libclang-dev`。仓库构建脚本已自动处理 Windows LLVM 标准头目录和 NDK sysroot，默认 LLVM 安装目录可由 `LIBCLANG_PATH` 覆盖；`cargo-ndk` 会覆盖下划线形式的 bindgen 参数，使用连字符 target 形式传入。不能直接使用旧分支遗留的 JNI 文件打包。


## 首批最终软件验收回执（未发布）

最终代码为 `89863174fc736e7c8ade565f2045203c5e496d3d`，包含 `d8dc54a` 的草稿与脚本基础，以及后续 YAML 展开限制。[CI 45771936781](https://github.com/yuuolo/prism-phone/actions/runs/45771936781) 的构建和两套 Android 任务全部成功。

- 42 项手机 Rust 单元测试（含 YAML 资源限制）、4 项文档和 6 项脚本专项，以及 4 项配置防降级回归通过；现有 Linux 内核、独立服务端互通、JVM、双架构 JNI、Debug/Release 和双 Lint 回归通过。
- Android 8 与 Android 17 各通过 32 项主回归和两项既有传输专项，共 68 项，包含实际 JNI 脚本、资源拒绝后恢复、加密草稿保存/冲突、页面预览及过量 YAML 展开拒绝。现有协议仅回归，不开放新的协议。
- 已下载并校验两份设备归档的官方 SHA-256，逐项核对共 8 份独立 180 秒后台报告：强制 IDLE、原 PID/VPN、三个阶段的冷 fake-IP DNS、严格 TLS/HTTP 200，以及断开保持停止/负对照拒绝均通过。Android 17 实测页大小 16384。
- 未签名 Release APK 为 26,797,340 字节，SHA-256 `7870ae04a2ea4528d8487e9663cc805540d8e657aa73055323a9fb303c1c2fe4`；归档官方 SHA-256 `cae67a9f6368eddd4d402b3cdf5b6334a8939a51a9de44d68169ebd0dc32af80` 已回读匹配，16 KiB zipalign 检查通过。
- 原始报告与汇总保留在本地 `artifacts/full-config-ci-45771936781/`。当前工作区忽略的双架构 JNI 已从该已校验 APK 回填，避免后续误打包旧分支原生库；后续修改 Rust 后仍须重新构建。

较早的 CI 45769632276 对应 `d8dc54a`，构建成功，设备任务在 YAML 补强后被主动取消，不能算作整轮通过。其 Android 17 已完成的 31 项前台测试仅为旧提交的部分证据，不替代最终 CI。先前本地 Android 17 页面首次显示慢导致的失败仍按上文保留，不宣称其根因已解决。

本轮没有创建 Release、更新清单或修改公开通道，仍公开 Beta.9。code 16 尚未进行原签名包的真实覆盖升级，本轮不沿用 code 14 的升级结果；发布前须重新验收。无真机长时、厂商切网或耗电新证据。当前仍是完整配置第一阶段，providers 获取与缓存、sing-box、真正运行应用/热重载及其余高级目标继续开发。

## 2026-11-27 运行配置开发记录（未完成整轮验收）

当前私有候选递增至 code 17，版本名称仍为 Beta.10，尚未发布。以下代码不属于上面 code 16 的已验收 CI：

- 外部 providers 在启用前解析为不可变 inline 快照。支持 HTTPS 获取和显式导入文件，文件声明中的路径不交给内核读取；单项 4 MiB、总内容 16 MiB，失败保留原配置。下载代理暂仅支持 DIRECT，不支持自定义请求头。
- 活跃配置、源文档、脚本和缓存保存到独立的 AES-GCM 文件，继续使用原 Android Keystore 别名；旧节点及偏好数据保留。草稿与活跃快照分开，磁盘与运行中修改使用版本冲突检查。
- checked Hub 重载在候选构造失败时保留原内核；成功后新连接使用新规则，已有连接保留原路径。网络重建读取最新配置。支持运行中模式与选择修改、代理组检测、consistent-hashing 和 round-robin。
- Android PACKAGE-NAME / UID 规则使用系统连接归属或 API 26 的受限 socket 表查询；无法确认归属时拒绝对应接管流量，不把 PC 进程路径作为 Android 应用规则。
- 完整配置 DNS 支持 DoH/DoT、上游策略、fallback、hosts 和显式 IPv6。UDP/TCP 上游必须设置 `prism-allow-plain-dns: true`；普通查询固定经过有效代理目标，引导上游必须为 IP 字面地址。DIRECT 查询 detour 和其他未支持语义明确拒绝。
- MRS 限制解压后内容、条目与 zstd 预声明窗口。节点 `udp: false` 和组 `disable-udp` 在出口强制执行；旧节点生成完整配置时不把缺省 UDP 开关转成禁止。

当前本地主机回归：手机 Rust 42 项单元、4 项文档、6 项脚本、6 项完整配置集成均通过；共享内核 91 项单元和 2 项 MRS 集成通过。真实 TCP 夹具验证两个不同代理出口、轮询位置跨重载保留、原流不被中断、无效重载保持旧内核。Kotlin JVM 测试及 Android 测试代码编译通过。新增 Android 端文件存储/导入测试的执行结果另行记录，不能把编译成功算作设备验收。

本地最终增补至 8 项完整配置 Rust 集成，增加 UDP 强制拒绝和 classical AND/no-resolve/反向端口范围校验。双架构原生库重建、Debug/Release 和双 Lint 通过（Debug Lint 0 errors、33 warnings）。API 26 与 API 37 分别完整通过 `FullConfigStoreTest` 3 项及 `FullRuntimeTest` 1 项，原始记录为 `artifacts/full-runtime-api26-final.log`（1.585 秒）和 `artifacts/full-runtime-api37-final.log`（2.987 秒）；后者实测 PAGE_SIZE 16384。

设备专项验证实际 Keystore 加密与篡改拒绝、文件 provider 显式导入/启用且不自动连接，及真实 TUN 的独立 SOCKS 出口选择。UID 白名单必须先使实际 socket 成功，再验证 UID 拒绝，避免把“归属未知而拒绝”误当 UID 匹配成功；移除规则后恢复可用。无效配置保持运行版本，手动网络变更信号后的重建继续拒绝新配置指定的目标，原进程/会话不变。这次不是系统 Wi-Fi/蜂窝真实切换或长时后台验收，也没有验证公网 TLS/DNS 链路。

API 26 首轮连接计数断言把额外连接误判为出口错误，保留于 `artifacts/full-runtime-api26-first-failure.log`；改为检查确实使用首出口以及第二出口尚未使用后，完整专项通过。API 37 重启后首次 instrumentation 找不到目标包，重新安装同一 Debug APK 后通过，保留启动错误和 logcat，不宣称产品根因修复。

仍待完成：sing-box 严格转换；完整运行模式的系统真实切网及包名/共享 UID 扩展专项；DNS/IPv6 实际链路；providers 网络更新及停止后取消；整轮 CI、原签名覆盖升级。高级协议与其他移动平台继续暂停。以上尚不能作为发布或稳定版完成的依据。

## 2026-11-29 sing-box 与 DNS 后续开发（未发布）

私有候选递增到 code 18，未改变公开 Beta.9、原包名、签名密钥或更新地址。新增严格的 sing-box → Clash 转换：源文档保持不变，JavaScript 接收转换后的 Clash 对象，然后经过既有完整配置准备和启用检查。此转换不解除协议验收白名单。

支持基础 SOCKS5/HTTP/SS/Trojan/VLESS/AnyTLS 参数、selector 默认选择、urltest，以及 domain/suffix/keyword/regex、IP CIDR、源 CIDR、端口/范围、网络、包名和嵌套 AND/OR/invert。按 [sing-box 官方规则语义](https://sing-box.sagernet.org/configuration/route/rule/) 保留目标地址字段间的 OR，再与端口、源地址等组进行 AND；不能直接逐字段拆成独立路由。未知字段、进程规则、复杂动作、规则集、拨号参数及当前未开放协议明确拒绝；条件值不能无损转换时也拒绝。不是完整 sing-box 兼容声明。

sing-box DNS 首批支持显式 final、IP 字面地址的 HTTPS/TLS/UDP/TCP 上游、命名代理 detour、ipv4_only/prefer_ipv4 及 domain/suffix 策略；DIRECT detour、隐式域名引导和未实现策略拒绝。可能改变优先级的重叠 DNS 策略拒绝。Clash 完整配置原有 fallback/hosts 仍可通过覆写配置。Android 接管入站和日志，不启动导入文件指定的服务或写入路径。

新增 6 项转换专项通过，包括真实 Router 的地址 OR/端口 AND、嵌套反转、默认组选择、生成配置上的脚本、TLS 拒绝和 DNS 路径。Android 17 首轮 DNS 专项成功完成真实代理 DoH 与 hosts 路由，但首页 HTTP 301 导致预期 200 断言失败；保留 `artifacts/full-dns-api37-http301.log`，改用 `/cdn-cgi/trace` 并保留严格证书/主机名校验后，DNS 专项通过，见 `artifacts/full-network-api37.log` 中该类结果。API 26 的同类 DNS 专项也通过，见 `artifacts/full-network-api26.log`。这两份合并记录中的 providers 测试仍失败，不能称为全部通过。

providers 固定 HTTPS 来源为已经提交并固定 SHA 的公开规则样例；启动 VPN 前在模拟器两条物理网络上均返回 UnknownHostException，API 26 显式指定 DNS 后仍失败。保留 `artifacts/full-provider-api37.log` 和 `artifacts/full-network-api26.log`，尚未获得 providers 在线更新成功验收，不把网络失败改成跳过或合成成功。

另外修正共享快照 DNS 的 IPv6-only hosts 覆盖：原实现 fake-IP 路由后只选 IPv4，现在仅在启用 IPv6 且无 IPv4 条目时使用 IPv6；双栈仍优先 IPv4。新增 `dns_hosts_ipv6` 验证开关、双栈优先级和真实 AAAA 消息。手机修改未同步桌面，仍待 Android 实际链路及最终整轮验收。

冻结的 `a98eef0` 本地补验通过：双架构 JNI、Debug/Release、JVM、双 Lint（0 errors，33 warnings）、Release 16 KiB zipalign；共享内核 91 项单元、4 项 fallback、3 项 DNS 隐私与 1 项 IPv6 hosts 专项均通过。API 26 与 API 37 分别完整通过 5 项完整配置/实际 DNS 专项，见 `artifacts/full-dns-api26-frozen.log`（8.538 秒）、`artifacts/full-dns-api37-frozen.log`（9.932 秒）。包括真实公共代理 DoH/fallback/严格 TLS HTTP 200、AAAA、fake-IP 后 IPv6-only hosts 地址确实发送给 SOCKS、UID 分流、热重载、版本冲突与存储。这些 IPv6 用例验证 TUN 到代理的 IPv6 地址语义，不代表公网 IPv6 或真实双网切换完成。

该冻结源码的本地未签名 Release 为 28,391,501 字节，SHA-256 `f39ba12708c584a2d95a6e8d459dde1a8805fbc65fd7c22b55a0b16b37ea1ad8`，不是 CI 发布产物。专用调试实例因本机调试证书变化重新安装；没有清除或卸载原签名升级实例，因此不把这些调试安装当作升级兼容证据。

后续复核 [上游 matcher](https://github.com/SagerNet/sing/blob/dev/common/domain/matcher.go) 补正前导点后缀：`.example.test` 仅匹配子域，不匹配根域。路由转换为 suffix AND NOT apex；DNS 转成 sub-only 模式。增加第 7 项转换回归，根域/多层子域/DNS 策略验证通过。旧提交的 CI `46277349421` 在构建期间主动取消，不计为整轮通过，须由修正提交重新验收。providers 网络成功、全套后台、原签名覆盖升级仍未完成；本轮没有发布。

最终页面补正：新增控制项后，校验结果位于当前视口之外；开始处理和完成时主动滚动到结果。保留 `artifacts/full-singbox-api37-final.log` 中页面反馈断言失败及 XML，不放宽结果断言。完成构建后重新安装，API 37 全部 6 项编辑测试通过（`artifacts/full-config-result-api37-final.log`，8.424 秒）；API 26 最终组合的 11 项完整配置/DNS/编辑测试全部通过（`artifacts/full-config-api26-final.log`，11.445 秒）。最终双架构 JNI、Debug/Release、JVM 和双 Lint 均通过。页面补正后的本地未签名 APK 为 28,414,845 字节，SHA-256 `6c0b149ef8c9b88c52548357f196d4bf7bba382439230c931339c9f43fde3676`，16 KiB zipalign 通过；仅为本地开发产物，未发布。

本机曾尝试为专用模拟器提供循环转发到正常校验公共 DoH 的 loopback DNS 环境夹具；未收到模拟器查询，providers 仍报 UnknownHostException，未改变产品下载器或合成 DNS 成功。夹具已停止。providers 在线成功、全套 CI/后台、原签名覆盖及真机条件依然待验收。

## 2026-11-30 Beta.10 发布回执

已发布 Android 0.2.0-beta.10（code 18），来源 `989df52d6f49cca8c11014a11216480f8c997d0c`。[开发验收 46295831860](https://github.com/yuuolo/prism-phone/actions/runs/46295831860)及[正式主分支 CI 46298542757](https://github.com/yuuolo/prism-phone/actions/runs/46298542757)全部成功。双系统各 38 项主回归、WS/gRPC 各一项，共 80 项设备测试；双架构 JNI、Debug/Release、Rust/JVM 与双 Lint 通过。Android 17 页大小 16384。已下载并核对官方摘要的两份设备归档，逐字段验证八份 180 秒报告的强制 IDLE、原 PID/VPN、三阶段冷 fake-IP DNS、严格 TLS/HTTP 200、断开不复活和负对照拒绝。

发布签名包 27,698,795 字节，SHA-256 `51d263ff4546b7a7c67cd9d01e5267652e6f3efcb7207e163433fb9502ab5055`，原证书 SHA-256 `618f92202c7e120f365eebc928044ec68422bd12a26ba7337e43075336f6f1c0`，16 KiB zipalign 通过。主分支与开发验收的未签名 APK 逐字节相同；实际安装文件也回读匹配最终签名包。

新建独立原签名样本 `PrismBeta2DirectCI`（5566），先安装实际发布 Beta.2（code 3，原 APK SHA-256 `6b27d0821a50d92b078b8bda258028b452d4c377f94f8f08a7877b3a2d77466f`），再通过应用按钮和系统 Update 直接覆盖至 code 18。另在原 `PrismInstallerCI`（5562）延续原 Beta.2 样本，从 code 14 经应用按钮、Only this time 和 Update 覆盖至 code 18。两者 UID/Keystore、旧节点凭据、标识、来源、收藏、选择和迁移规则均通过显式签名辅助验证，原应用数据从未清除。新旧两台原签名样本现在均为 code 18，后续不得卸载或清除；原 `PrismPhoneCI` 的 code 5 样本保持未动。

Beta.2 的旧安装权限检查在 Android 17 的 Ask every time 下反复回到设置；本次临时选择 Always allow 完成安装，之后通过系统页面恢复 Ask every time 并核验。code 14 使用系统 Only this time，事后仍为 Ask every time。两次安装均从已经校验的本地缓存启动，不计为线上客户端检查/下载验收。code 14 覆盖后立即启动辅助 instrumentation 首次返回 Process crashed，保留 `artifacts/beta10-original-upgrade-early-instrumentation.log`；安装完成后复验通过，未据此宣称修复产品崩溃。

发布前旧 CI 46278491769 的 provider 样例包含不支持的中间通配符，严格拒绝正确；改用固定 SHA 的有效 CIDR 样例，并把旧分流测试更新为实际热切换断言。随后 CI 46293393396 的 Android 17 全通过，Android 8 在开启 VPN 后误选评分相同的蜂窝网络而导致刷新失败。增加平分时优先以太网/Wi-Fi 的传输排序，保留已验证网络与 VPN 底层传输优先级；新增两项排序回归后，两端最终 CI 的真实 HTTPS provider 首次下载、VPN 中自身 UID 被拒绝时刷新、失败保持原快照与取消检查均通过。所有历史失败记录保留，不改为跳过。

两个仓库的公开 APK、校验和及各自下载地址的 `android-update.json` 均以无认证正常 HTTPS 回读校验，版本/code/大小/摘要一致。桌面 latest 保持 v0.2.14，latest.json 摘要仍为 `159033e4f2fc69c2f7f663c5dff71a89069b72429f555d43e81867aa0aadaf14`。发布端 gh 的 HTTP/2 握手超时，通过仅对该进程设置 `GODEBUG=http2client=0` 完成；公开回读使用 Windows curl 的正常证书验证，未关闭 TLS。完整本地回执保存在 `artifacts/android-release-46298542757/`。

仍为 Beta：真实设备、厂商长时后台/耗电、公网 IPv6 与局域网第二设备验收待补；不宣称全部 Clash/sing-box 兼容。Reality/Vision、Hysteria2、TUIC、WireGuard 等新增协议和 iOS/HarmonyOS NEXT 继续暂停。

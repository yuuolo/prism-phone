# Android 配置、Providers 与应用可视化扩展

当前工作区继续开发 Beta.11 远程 JSON source 规则集候选 code 20，见[远程规则集](android-remote-rules.md)；下文完整软件 CI 回执对应此前 code 19。公开版本仍为 Beta.10，尚未执行候选的原签名实际覆盖升级。新增协议、iOS 与 HarmonyOS NEXT 继续暂停。

## 配置兼容

sing-box 增加 `route.rule_set` 的内联规则集及 `rule_set` 引用，支持已有域名、地址、端口、网络、包名和逻辑条件。单条且未反转的默认规则仅合并地址和端口条件组，内外层网络/包名等其他条件仍为 AND；多条或逻辑规则集内部为 OR，与外层其他条件组合，外层 invert 最后应用。不同规则集保持 OR，不允许跨集合拼接各自未完整满足的条件组。转换后的规则仍由实际 Router 校验。

规则集不接受路由动作、空集合、重复 tag、缺失引用或未支持条件；最多 32 个集合、每集合 4096 条，逻辑深度和展开后的路由总字节数受限。远程/local source 与 SRS、复杂路由动作、拨号扩展仍未接入，不宣称完整 sing-box 兼容；现有 Clash YAML/text/MRS providers 继续可用。

参考：[sing-box 规则集](https://sing-box.sagernet.org/configuration/rule-set/)、[路由条件组合语义](https://sing-box.sagernet.org/configuration/route/rule/)。

## Providers 下载

按 [Mihomo provider 声明](https://wiki.metacubex.one/en/config/proxy-providers/) 接收 `header`（字符串数组映射）与 `proxy`。请求头、代理和来源都参与缓存指纹，修改后不能复用旧声明的缓存。请求头最多 32 项、单值 4096 字节、总计 16 KiB；拒绝 CR/LF、重复名称、传输/连接控制及代理认证头。Authorization 等值只随加密源文档保存，不加入运行快照或错误消息。

- 缺省或显式 DIRECT 保持现有系统物理网络下载。
- 命名代理使用**当前已连接配置**中的节点/组，目标 HTTPS 始终校验证书和主机名。每跳固定会话与配置修订，停止或修订变化后不采用结果；失败不回退直连。
- 组当前选中 DIRECT/REJECT/PASS 或链不是固定协议节点时明确失败。首次启用依赖该 provider 的配置时，可先连接已有节点，或显式导入 provider 文件并使用缓存；不能借助尚未取得的 provider 自举下载。
- 最多五跳 HTTPS，带自定义请求头不允许跨来源跳转，避免凭据流向其他站点；不允许降级为 HTTP。单项 4 MiB、合计 16 MiB、整轮 90 秒及既有失败保留旧快照继续有效。
- 命名代理 HTTP 接收路径在分配前校验长度，限制 chunk/header/trailer 行，拒绝不明确的消息边界和无效 chunk 分隔。压缩传输暂不支持。

## 应用统计与可视化

每个实际 TUN 流在恢复 fake-IP 域名之前查询系统 UID/包名，归属查询最多 16 个并发、单次 1 秒；无法确认时单独列为未知。按 UID 和排序后的包名集合累计实际 TCP/UDP 转发载荷，连接结束和内核热重载不丢失。共享 UID 不拆分计数，同 UID 更换包名集合不重命名既有历史。本机代理入站不能推断远端应用，计入未知项。

历史数据库从 v1 无损迁移到 v2，在同一事务中写入出口/规则与应用增量。沿用日/月、400 天保留、15 秒保存和清零基线；旧记录无法补算应用归属。应用排行提供前十项条形图及应用/UID 明细。统计仅覆盖进入 Prism 的载荷，不是 Android 系统所有应用总用量，也不包含绕过 VPN 的流量。

连接页提供 UID/包名搜索、应用标识及当前页前六条连接的路径图，显示应用 → 实际出站链 → 目的地。图和列表使用同一活跃连接快照，仅页面可见时刷新，不保存目的地历史。这是路由拓扑图，不是地理地图；地理定位地图仍未实现。

## 验收状态

本地候选 `b3c22ef` 已通过 44 项手机 Rust、4 项文档、6 项脚本、9 项完整运行与 8 项 sing-box 专项，Windows 共享内核 92 项单元及真实 TCP/UDP 统计专项通过。额外的连接包名/UID 搜索断言也通过。双架构 JNI、Debug/Release、JVM、双 Lint（0 errors，35 warnings）及 Release 16 KiB zipalign 通过。

API 26 和 API 37 / 16 KiB 各四项本地专项通过：历史 v1→v2 迁移、共享身份/清零与既有统计、真实 TUN 应用归属/页面/热重载、命名代理的真实公共 HTTPS provider 与 DIRECT 误选拒绝。两套页面截图已核对，记录为本地 `artifacts/extensions-targeted-api26.log`、`extensions-targeted-api37.log`。原签名升级样本未安装或清除，尚未把本轮调试安装当作升级兼容验收。

保留首轮失败：两系统的应用排行界面用例误把统计周期 Spinner 作为滚动目标，保存的 XML/截图显示下拉菜单已打开；改为明确选择内容 ScrollView 后通过，没有删掉页面断言。本机物理网络的旧 provider 公开地址仍报 UnknownHostException，未将其改为跳过或合成成功；命名代理的公开 HTTPS 路径已经实际通过。另一次从 adb 启动第二个 uiautomator 与正在运行的 instrumentation 冲突，产生的是工具进程的 UiAutomationService 重复注册异常，未作为产品崩溃修复。后续页面取证由当前 instrumentation 自己完成。

[首轮 CI 46407803957](https://github.com/yuuolo/prism-phone/actions/runs/46407803957)在构建期间主动取消，不能算作整轮通过。复核[上游规则集专项](https://github.com/SagerNet/sing-box/blob/testing/route/rule/rule_set_semantics_test.go)后增加了实际 Router 回归，原候选会将外层 UDP 与内层 TCP 错误合并为 OR，已保存失败结果 `artifacts/extensions-singbox-nongroup-before.log`；现仅合并四类地址/端口组，非分组条件独立 AND，并增加不同规则集不能跨集合拼接的测试。修正后的 sing-box 十项通过。随后由下述最终候选重新完成全套设备回归、公开物理网络 provider 和独立后台原始报告核验。真机切网、长时后台/耗电、公网 IPv6 和另一设备局域网共享条件仍待补齐。

修正源码 `d9f1f751897197dd789db3df627eaaf758c29622` 已重新构建双架构 JNI、Debug/Release、双 Lint 和 15 项 JVM 测试，16 KiB 对齐及无测试网络/全包枚举权限检查通过。API 26 与 API 37 各 14 项完整配置、页面、存储、真实应用流量、热重载、命名代理与实际加密 DNS 专项全部通过，见本地 `artifacts/extensions-full-config-fixed-api26.log`、`extensions-full-config-fixed-api37.log`。两台可丢弃调试模拟器和本轮测试中继已关闭，三个原签名升级样本未改动。

[最终开发 CI 46408723056](https://github.com/yuuolo/prism-phone/actions/runs/46408723056)的构建和两套设备任务全部通过，包括 44 项手机 Rust、10 项 sing-box 转换、88 项 Linux 共享内核及既有互通/构建回归。双系统各 40 项主回归、WS/gRPC 各一项，共 84 项设备测试通过；两端各两项 provider 网络测试实际通过，补齐本机物理网络解析失败所缺的干净环境证据。

两份设备 ZIP 的官方摘要已下载核对，八份独立 180 秒后台报告均逐字段通过：强制 IDLE、原 PID/VPN、前/空闲/恢复三个阶段的冷 fake-IP DNS、严格 TLS 与 HTTP 200、用户断开保持停止和断开负对照拒绝。Android 17 实测页大小 16384。Android 8 归档 SHA-256 为 `deebbc67d1c8667e59597e589fe46782f76ce13a8cae63abd4c7f5b467d300ae`，Android 17 为 `51d339d5058c441be5f6f11619778efaf53fdd1be8ae01a298de97b5c2d5c9e9`。

未签名 APK 为 27,833,884 字节，官方 ZIP SHA-256 `631fcec547d5e7268d0a5fd9cc2656cbbb8e797ca254a5eb59d37d1edbc94d14` 已下载匹配，APK SHA-256 为 `1192c5bc1bf4e0d835a7b786f6f58456098c332c5fe5bbbc5f8de45b03061530`。本地 Windows APK 的摘要不同，另存 `artifacts/extensions-local-proof.json`，不混用为 CI 产物。最终原始证据位于 `artifacts/beta11-dev-ci/`；本轮未发布 Beta.11，也未改动公开更新通道。原签名实际覆盖、真机长时及完整兼容目标的剩余范围继续保留，不将短时软件验收当作稳定版。

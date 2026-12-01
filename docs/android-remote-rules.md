# Android 远程 sing-box 规则集

2026-12-01，Beta.11 开发候选 code 20。当前接入远程 **JSON source**，SRS binary 继续独立待开发；不改变已发布 Beta.10 的下载通道。新增协议、iOS 与 HarmonyOS NEXT 继续暂停。

## 配置与下载路径

将下面片段合并到现有 sing-box 配置，`PROXY` 须对应自己的节点/代理组。命名代理下载沿用 Providers 的当前已连接配置；首次可以先连接不依赖该规则集的已有配置，也可在编辑器显式导入 JSON 文件后使用缓存。

```json
{
  "route": {
    "final": "PROXY",
    "rule_set": [
      {
        "type": "remote",
        "tag": "remote-ads",
        "format": "source",
        "url": "https://example.org/ads.json",
        "download_detour": "PROXY",
        "update_interval": "1d"
      }
    ],
    "rules": [{"rule_set": "remote-ads", "action": "reject"}]
  }
}
```

远程文件示例：

```json
{"version":1,"rules":[{"domain_suffix":["ads.example.org"]}]}
```

支持 `format: source`；省略时仅从 `.json` URL 推断。支持 source 版本 1–5 中现有的域名、地址、端口、网络、包名及逻辑条件子集，未实现条件明确拒绝。URL 须为 HTTPS，保留正常证书/主机名校验。`download_detour` 映射到当前已连接配置中的同名节点/组；源文件中的无附加拨号字段 direct 节点映射到系统物理网络。未指定下载 detour 时使用显式 `route.final`，无法确定或引用缺失时失败，不猜测为直连。

也支持 sing-box 1.14 的内嵌 `http_client` 对象：`detour`、`headers`、`version: 1` 和布尔 `disable_version_fallback`。字符串请求头值转成单值数组，再走既有请求头限制；禁止版本回退时须显式写 `version: 1`。不支持命名共享 HTTP client、TLS 定制、Host 覆写或其它 HTTP2/QUIC 字段；这些声明不会被静默丢弃。不能同时声明 `http_client` 和 `download_detour`。

`update_interval` 默认一天，支持整数 `s/m/h/d` 组合（如 `1h30m`），范围 60 秒至 30 天。仅在 VPN 活跃时沿用现有刷新调度，没有新增唤醒锁、闹钟或后台服务。

## 转换、脚本与失败处理

1. 检查源文档与下载声明，生成带指纹的远程资源清单；此时不执行脚本，也不生成可运行的占位规则。
2. 下载或读取精确匹配的加密缓存。严格检查 UTF-8 JSON、重复键、版本、条件、层级和资源大小，将实际内容替换为内联规则集。
3. 按已有 sing-box 语义转换成 Clash 配置，再执行一次 `main(config, profileName)`。脚本可以看到已经展开的真实规则。
4. 获取脚本生成的 Clash providers（若有），完成全量校验，再由现有原子启用/热重载入口应用。两类资源缓存一起加密保存。

单条默认规则集仅合并地址/端口条件组，网络和包名等条件保持 AND；多条规则集整体匹配，外层 invert 最后应用。该语义沿用 Beta.11 的实际 Router 回归，不把下载的每条规则简单拆开插入外层列表。

编辑器在远程资源未取得时显示“声明检查通过、待下载”，保存草稿也不代表脚本或最终运行校验通过。导入选择器先列出远程 JSON；已有有效源缓存时，还会列出脚本生成的文件 providers。

来源、原始声明、下载路径、请求头及更新周期参与缓存指纹；修改声明不会误用旧缓存。两阶段合计最多 32 个外部资源、16 MiB，单项 4 MiB；规则集/条件沿用现有 4096 条目和深度限制，脚本输入及展开路由仍受 4 MiB 上限约束。下载轮次共用 90 秒预算。失败不替换原运行配置；自动刷新取消后不再进入后续阶段，已开始的直连读取仍受读取超时限制。

## 验收

本轮正在进行软件验收，结果追加于此；未发布新包。范围依据 [sing-box 规则集](https://sing-box.sagernet.org/configuration/rule-set/)、[source 格式](https://sing-box.sagernet.org/configuration/rule-set/source-format/)与 [HTTP client](https://sing-box.sagernet.org/configuration/shared/http-client/) 官方文档，尚不宣称全部配置兼容。

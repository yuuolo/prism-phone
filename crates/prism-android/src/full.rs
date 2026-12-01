//! Immutable, fully resolved configuration snapshots. No downloader or user
//! supplied filesystem path is ever passed to the live core.
use anyhow::{ensure, Result};
use prism_core::config::{self, GroupKind, Profile};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::Arc,
};

pub const MAX_SNAPSHOT: usize = 16 * 1024 * 1024;
pub const MAX_PROVIDER: usize = 4 * 1024 * 1024;
#[derive(Serialize, Deserialize, Clone)]
pub struct Request {
    pub key: String,
    pub url: Option<String>,
    pub name: String,
    pub kind: String,
    pub interval: u64,
    pub proxy: String,
    pub headers: BTreeMap<String, Vec<String>>,
}
#[derive(Serialize, Deserialize)]
pub struct Plan {
    pub document: Value,
    pub requests: Vec<Request>,
    pub phase: String,
}
pub(crate) fn fingerprint(kind: &str, name: &str, spec: &Value) -> String {
    format!("{:x}", Sha256::digest(format!("{kind}\n{name}\n{spec}")))
}
pub fn plan(document: &crate::document::Document) -> Result<Plan> {
    let raw=document.root()?;
    let sources=crate::remote_rules::requests(&raw)?;
    if !sources.is_empty(){return Ok(Plan{document:serde_json::json!({"prism-pending-singbox":document}),requests:sources,phase:"singbox-source".into()});}
    plan_root(document,raw)
}
pub(crate) fn plan_root(document:&crate::document::Document,raw:Value)->Result<Plan>{
    let preview = document.preview_root(raw)?;
    let root: Value = serde_json::from_str(&preview.json)?;
    let requests = requests(&root)?;
    Ok(Plan {
        document: root,
        requests,
        phase:"clash".into(),
    })
}
pub(crate) fn requests(root: &Value) -> Result<Vec<Request>> {
    let mut out = Vec::new();
    for kind in ["proxy-providers", "rule-providers"] {
        for (name, spec) in root
            .get(kind)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let ty = spec.get("type").and_then(Value::as_str).unwrap_or("http");
            ensure!(
                matches!(ty, "inline" | "http" | "file"),
                "provider 类型不受支持"
            );
            let proxy=spec.get("proxy").map(|v|v.as_str().filter(|s|!s.is_empty()&&s.len()<=255)
                .ok_or_else(||anyhow::anyhow!("provider proxy 无效"))).transpose()?.unwrap_or("DIRECT").to_owned();
            ensure!(spec.get("headers").is_none(),"请使用 Clash provider 的 header 字段");
            let headers=provider_headers(spec.get("header"))?;
            ensure!(ty=="http"||(headers.is_empty()&&proxy=="DIRECT"),"仅 HTTP provider 可指定下载代理和请求头");
            if ty == "inline" {
                continue;
            }
            if let Some(interval)=spec.get("interval") {ensure!(interval.as_u64().is_some_and(|n|n<=30*86400),"provider 更新间隔须为 0–2592000 秒整数");}
            let url = if ty == "http" {
                let address = spec
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("provider 缺少地址"))?;
                let u =
                    url::Url::parse(address).map_err(|_| anyhow::anyhow!("provider 地址无效"))?;
                ensure!(
                    u.scheme() == "https"
                        && u.host().is_some()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && u.fragment().is_none()
                        && address.len() <= 4096,
                    "provider 下载必须使用无用户信息的 HTTPS 地址"
                );
                Some(address.into())
            } else {
                None
            };
            out.push(Request {
                key: fingerprint(kind, name, spec),
                url,
                name: name.clone(),
                kind: ty.into(),
                interval: spec.get("interval").and_then(Value::as_u64).unwrap_or(0),
                proxy,
                headers,
            });
        }
    }
    ensure!(out.len() <= 32, "每个配置最多 32 个外部 provider");
    Ok(out)
}

/// `contents` contains base64 bytes keyed by the exact provider declaration's
/// fingerprint. A changed source can't accidentally reuse another cache.
pub fn resolve(mut root: Value, contents: &BTreeMap<String, String>) -> Result<Value> {
    crate::document::shape(&root)?;
    let manifest = requests(&root)?;
    let mut total = 0;
    for kind in ["proxy-providers", "rule-providers"] {
        for (name, spec) in root
            .get_mut(kind)
            .and_then(Value::as_object_mut)
            .into_iter()
            .flatten()
        {
            let ty = spec.get("type").and_then(Value::as_str).unwrap_or("http");
            if ty == "inline" {
                continue;
            }
            let key = fingerprint(kind, name, spec);
            let encoded = contents
                .get(&key)
                .ok_or_else(|| anyhow::anyhow!("provider 快照缺失，请先更新或导入文件"))?;
            ensure!(
                encoded.len() <= MAX_PROVIDER * 4 / 3 + 8,
                "provider 内容过大"
            );
            let data = config::uri::b64_decode(encoded)
                .ok_or_else(|| anyhow::anyhow!("provider 快照编码无效"))?;
            total += data.len();
            ensure!(
                !data.is_empty() && data.len() <= MAX_PROVIDER && total <= MAX_SNAPSHOT,
                "provider 内容为空或总大小超限"
            );
            let payload = if kind == "proxy-providers" {
                let text = std::str::from_utf8(&data)
                    .map_err(|_| anyhow::anyhow!("节点 provider 必须使用 UTF-8"))?;
                let parsed = crate::yaml_document::parse(text)?;
                let nodes = parsed
                    .get("proxies")
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow::anyhow!("节点 provider 缺少 proxies 数组"))?;
                ensure!(
                    !nodes.is_empty() && nodes.len() <= 4096 && nodes.iter().all(Value::is_object),
                    "节点 provider 为空或格式无效"
                );
                Value::Array(nodes.clone())
            } else {
                let format = spec.get("format").and_then(Value::as_str).unwrap_or("yaml");
                let behavior = spec
                    .get("behavior")
                    .and_then(Value::as_str)
                    .unwrap_or("classical");
                ensure!(
                    matches!(behavior, "domain" | "ipcidr" | "classical"),
                    "规则集 behavior 无效"
                );
                let entries = match format {
                    "mrs" => {
                        let (b, e) = prism_core::mrs::decode_limited(&data, MAX_PROVIDER, 65536)
                            .map_err(|_| anyhow::anyhow!("MRS 规则集无效或展开超限"))?;
                        ensure!(b == behavior, "MRS behavior 与声明不符");
                        e
                    }
                    "yaml" => {
                        let v = crate::yaml_document::parse(
                            std::str::from_utf8(&data)
                                .map_err(|_| anyhow::anyhow!("规则集须为 UTF-8"))?,
                        )?;
                        let a = v
                            .get("payload")
                            .and_then(Value::as_array)
                            .ok_or_else(|| anyhow::anyhow!("规则集缺少 payload"))?;
                        ensure!(a.iter().all(Value::is_string), "规则集条目须为字符串");
                        a.iter().map(|x| x.as_str().unwrap().to_owned()).collect()
                    }
                    "text" => std::str::from_utf8(&data)
                        .map_err(|_| anyhow::anyhow!("规则集须为 UTF-8"))?
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with("//"))
                        .map(str::to_owned)
                        .collect(),
                    _ => anyhow::bail!("规则集格式不受支持"),
                };
                ensure!(
                    !entries.is_empty() && entries.len() <= 65536,
                    "规则集为空或条目过多"
                );
                serde_json::to_value(entries)?
            };
            let obj = spec.as_object_mut().unwrap();
            obj.insert("type".into(), "inline".into());
            obj.insert("payload".into(), payload);
            for key in ["url", "path", "interval", "proxy", "header"] {
                obj.remove(key);
            }
        }
    }
    ensure!(
        contents
            .keys()
            .all(|key| manifest.iter().any(|r| &r.key == key)),
        "包含与本配置无关的 provider 快照"
    );
    ensure!(
        serde_json::to_vec(&root)?.len() <= MAX_SNAPSHOT,
        "展开后的配置快照超过 16 MiB"
    );
    validate_structure(&root)?;
    Ok(root)
}

/// Validate once before any network activity; never echo credential values.
pub fn provider_headers(value:Option<&Value>)->Result<BTreeMap<String,Vec<String>>> {
    let Some(value)=value else{return Ok(BTreeMap::new())};
    let obj=value.as_object().ok_or_else(||anyhow::anyhow!("provider header 须为对象"))?;
    ensure!(obj.len()<=32,"provider 请求头过多");
    let mut out=BTreeMap::new();let mut total=0;
    for (key,value) in obj {
        ensure!(!key.is_empty()&&key.len()<=128&&key.bytes().all(|c|c.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&c)),"provider 请求头名称无效");
        let lower=key.to_ascii_lowercase();
        ensure!(!matches!(lower.as_str(),"host"|"connection"|"content-length"|"transfer-encoding"|"accept-encoding"|"proxy-authorization"|"proxy-connection"|"te"|"trailer"|"upgrade"),"此 provider 请求头由下载器管理");
        let values=value.as_array().ok_or_else(||anyhow::anyhow!("provider header 值须为字符串数组"))?;
        ensure!(!values.is_empty()&&values.len()<=8,"provider 请求头值数量无效");
        let mut list=Vec::new();
        for v in values {
            let v=v.as_str().ok_or_else(||anyhow::anyhow!("provider 请求头值须为字符串"))?;
            ensure!(v.len()<=4096&&v.bytes().all(|b|b==b'\t'||(32..=126).contains(&b)),"provider 请求头值包含无效字符");
            total+=key.len()+v.len();ensure!(total<=16384,"provider 请求头总长度过大");list.push(v.to_owned());
        }
        ensure!(out.insert(lower,list).is_none(),"provider 请求头重复");
    }
    Ok(out)
}

fn filters(
    keep: &Option<String>,
    drop: &Option<String>,
) -> Result<(Option<regex::Regex>, Option<regex::Regex>)> {
    let compile = |s: &str| {
        ensure!(s.len() <= 1024, "节点过滤表达式过长");
        RegexBuilder::new(s)
            .size_limit(1024 * 1024)
            .build()
            .map_err(|_| anyhow::anyhow!("节点过滤表达式无效"))
    };
    Ok((
        keep.as_deref().map(compile).transpose()?,
        drop.as_deref().map(compile).transpose()?,
    ))
}
fn matches(name: &str, pair: &(Option<regex::Regex>, Option<regex::Regex>)) -> bool {
    pair.0.as_ref().is_none_or(|r| r.is_match(name))
        && pair.1.as_ref().is_none_or(|r| !r.is_match(name))
}
pub fn parse(root: &Value) -> Result<Profile> {
    let p = config::clash::parse(&serde_yaml::to_value(root)?)
        .map_err(|_| anyhow::anyhow!("配置字段无效"))?;
    ensure!(p.warnings.is_empty(), "配置存在无法解析的节点、组或规则");
    Ok(p)
}
pub fn validate_structure(root: &Value) -> Result<Profile> {
    crate::document::shape(root)?;
    if let Some(mode) = root.get("mode") {
        ensure!(mode.as_str().is_some_and(|m| matches!(m, "rule" | "global" | "direct")), "mode 须为 rule、global 或 direct");
    }
    let mut p = parse(root)?;
    let mut all = p.proxies.clone();
    let mut members = HashMap::new();
    for provider in &p.proxy_providers {
        ensure!(
            provider.kind == "inline",
            "运行配置不能包含未解析的外部 provider"
        );
        ensure!(!provider.inline.is_empty(), "节点 provider 不能为空");
        let pair = filters(&provider.filter, &provider.exclude_filter)?;
        let mut selected = Vec::new();
        for n in &provider.inline {
            if matches(&n.name, &pair) {
                all.push(n.clone());
                selected.push(n.name.clone());
            }
        }
        members.insert(provider.name.as_str(), selected);
    }
    ensure!(all.len() <= 4096, "节点总数超过 4096");
    for node in &all {
        ensure!(
            crate::profile::supported(node),
            "配置包含尚未开放或无效的协议、传输、证书设置"
        );
        prism_core::outbound::build_proxy(node, prism_core::outbound::Dialer::Direct)
            .map_err(|_| anyhow::anyhow!("节点认证参数无效"))?;
    }
    let mut checked = p.clone();
    checked.proxies = all;
    let mut edges = 0;
    for g in &mut checked.groups {
        ensure!(!g.proxies.iter().any(|n|n=="GLOBAL"),"代理组不能反向引用 GLOBAL");
        let pair = filters(&g.filter, &g.exclude_filter)?;
        for name in &g.use_providers {
            let nodes = members
                .get(name.as_str())
                .ok_or_else(|| anyhow::anyhow!("代理组引用不存在的 provider"))?;
            for n in nodes {
                if matches(n, &pair) {
                    g.proxies.push(n.clone());
                }
            }
        }
        edges += g.proxies.len();
        ensure!(edges <= 65536, "代理组成员总数过多");
        g.use_providers.clear();
        if g.kind == GroupKind::Relay {
            ensure!(
                g.proxies.len() >= 2
                    && g.proxies.len() <= 4
                    && g.proxies
                        .iter()
                        .all(|n| checked.proxies.iter().any(|p| &p.name == n)),
                "手机 relay 须为 2–4 个固定节点"
            );
        }
        let u = url::Url::parse(&g.url).map_err(|_| anyhow::anyhow!("检测地址无效"))?;
        ensure!(
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none(),
            "组检测地址须为 HTTPS"
        );
    }
    crate::document::references(&checked)?;
    for provider in &p.rule_providers {
        ensure!(
            provider.kind == "inline"
                && matches!(
                    provider.behavior.as_str(),
                    "domain" | "ipcidr" | "classical"
                ),
            "规则 provider 无效或尚未解析"
        );
        let mut warnings = Vec::new();
        let set = prism_core::rules::RuleSet::new(
            &provider.name,
            &provider.behavior,
            &provider.inline,
            &mut warnings,
        );
        ensure!(
            warnings.is_empty() && set.len > 0,
            "规则集为空或含不受支持的条目"
        );
    }
    // The core's implicit fallback is DIRECT; require an explicit decision.
    ensure!(
        p.rules.last().is_some_and(|r| r.kind == "MATCH"),
        "完整配置须以 MATCH 规则明确最终出口"
    );
    // Relay UDP cannot silently skip an unsupported hop on mobile.
    for g in &mut p.groups {
        if g.kind == GroupKind::Relay {
            g.block_udp = true;
        }
    }
    Ok(p)
}

/// Validate actual compiled rules against the selected immutable geodata.
pub fn validate_rules(
    p: &Profile,
    home: &Path,
    geo: Option<&crate::geodata::Snapshot>,
) -> Result<PathBuf> {
    fn leaves(
        kind: &str,
        payload: &str,
        depth: usize,
        out: &mut Vec<(String, String)>,
    ) -> Result<()> {
        ensure!(depth <= 16, "逻辑规则嵌套过深");
        ensure!(
            !kind.starts_with("PROCESS-"),
            "按应用规则须使用 Android 应用映射，不能使用 PC 进程名/路径"
        );
        if matches!(kind, "AND" | "OR" | "NOT" | "PRISM-ADS") {
            let parts = config::logical_parts(payload)
                .ok_or_else(|| anyhow::anyhow!("逻辑规则格式无效"))?;
            ensure!(!parts.is_empty(), "逻辑规则不能为空");
            for (k, v) in parts {
                leaves(&k, &v, depth + 1, out)?;
            }
        } else {
            out.push((kind.into(), payload.into()));
        }
        Ok(())
    }
    let mut parts = Vec::new();
    for r in &p.rules {
        leaves(&r.kind, &r.payload, 0, &mut parts)?;
    }
    for provider in &p.rule_providers {
        if provider.behavior == "classical" {
            for line in &provider.inline {
                let a = config::split_rule(line);
                leaves(a[0], a.get(1).copied().unwrap_or(""), 0, &mut parts)?;
            }
        }
    }
    let mut ip: Vec<_> = parts
        .iter()
        .filter(|(k, v)| {
            matches!(k.as_str(), "GEOIP" | "SRC-GEOIP")
                && !matches!(v.to_lowercase().as_str(), "private" | "lan")
        })
        .map(|(_, v)| v.to_lowercase())
        .collect();
    if !p.dns.fallback.is_empty() && p.dns.fallback_filter.geoip {
        ip.push(p.dns.fallback_filter.geoip_code.to_lowercase());
    }
    let mut site: Vec<_> = parts
        .iter()
        .filter(|(k, _)| k == "GEOSITE")
        .map(|(_, v)| v.clone())
        .collect();
    for (key, _) in &p.dns.nameserver_policy {
        if let Some(c) = key.strip_prefix("geosite:") {
            site.push(c.into());
        }
    }
    let dir = if !ip.is_empty() || !site.is_empty() {
        geo.ok_or_else(|| anyhow::anyhow!("完整配置需要已验证的地区数据"))?
            .validate_codes(home, ip, site)?
    } else {
        home.to_owned()
    };
    let mut sets = HashMap::new();
    let mut warnings = Vec::new();
    for r in &p.rule_providers {
        sets.insert(
            r.name.clone(),
            Arc::new(prism_core::rules::RuleSet::new(
                &r.name,
                &r.behavior,
                &r.inline,
                &mut warnings,
            )),
        );
    }
    let (router, w) = prism_core::rules::Router::build(&p.rules, &dir, &sets);
    warnings.extend(w);
    ensure!(
        warnings.is_empty() && router.rules.len() == p.rules.len(),
        "规则未能完整编译，原配置保留"
    );
    Ok(dir)
}

pub fn digest(root: &Value) -> String {
    format!("{:x}", Sha256::digest(root.to_string()))
}

pub fn compile(
    mut root: Value,
    home: &Path,
    geo: Option<&crate::geodata::Snapshot>,
    ads: Option<&crate::adblock::Config>,
) -> Result<(Profile, String, PathBuf, bool)> {
    ensure!(
        serde_json::to_vec(&root)?.len() <= MAX_SNAPSHOT,
        "运行配置过大"
    );
    ensure!(
        root.get("script").is_none(),
        "请将 JavaScript 放入覆写脚本字段，配置内 script 规则不受支持"
    );
    let p = validate_structure(&root)?;
    for n in root.get_mut("proxies").and_then(Value::as_array_mut).into_iter().flatten(){if n.get("udp")==Some(&Value::Bool(false)){n["prism-block-udp"]=true.into();}}
    for provider in root.get_mut("proxy-providers").and_then(Value::as_object_mut).into_iter().flatten().map(|(_,v)|v){for n in provider.get_mut("payload").and_then(Value::as_array_mut).into_iter().flatten(){if n.get("udp")==Some(&Value::Bool(false)){n["prism-block-udp"]=true.into();}}}
    crate::full_dns::apply(&mut root, &p)?;
    root["mixed-port"] = 0.into();
    root["allow-lan"] = false.into();
    root["find-process-mode"] = "off".into();
    for key in [
        "external-controller",
        "external-controller-tls",
        "secret",
        "tun",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "listeners",
        "script",
    ] {
        root.as_object_mut().unwrap().remove(key);
    }
    if let Some(groups) = root.get_mut("proxy-groups").and_then(Value::as_array_mut) {
        for g in groups {
            if g["type"] == "relay" {
                g["prism-block-udp"] = true.into();
            }
            if g.get("disable-udp")==Some(&Value::Bool(true)){g["prism-block-udp"]=true.into();}
            if matches!(
                g["type"].as_str(),
                Some("url-test" | "fallback" | "load-balance")
            ) {
                g["prism-health-initial-delay"] = 2.into();
            }
            if g["type"] == "load-balance" {
                ensure!(
                    g.get("strategy")
                        .and_then(Value::as_str)
                        .is_none_or(|s| matches!(s,"consistent-hashing"|"round-robin")),
                    "当前负载均衡支持 consistent-hashing 和 round-robin 策略"
                );
            }
        }
    }
    if let Some(ads) = ads {
        if let Some(rule) = ads.rule()? {
            root["rules"].as_array_mut().unwrap().insert(0, rule.into());
        }
    }
    let applications = app_rules(&p);
    if !applications.is_empty() {
        let kind = if applications.iter().any(|(k, _)| k == "PACKAGE-NAME") {
            "package"
        } else {
            "uid"
        };
        root["rules"]
            .as_array_mut()
            .unwrap()
            .insert(0, format!("APP-UNKNOWN,{kind},REJECT").into());
    }
    let p = validate_structure(&root)?;
    let mut dir = validate_rules(&p, home, geo)?;
    if let Some(snapshot) = geo {
        dir = snapshot.verify(home)?;
    }
    let uses_geo = geo.is_some()
        || dir != home
        || p.rules
            .iter()
            .any(|r| r.to_line().contains("GEOIP,") || r.to_line().contains("GEOSITE,"));
    Ok((p, serde_json::to_string(&root)?, dir, uses_geo))
}

pub fn nodes(p: &Profile) -> impl Iterator<Item = &config::ProxyConfig> {
    p.proxies
        .iter()
        .chain(p.proxy_providers.iter().flat_map(|x| &x.inline))
}
pub fn packages(p: &Profile) -> Vec<String> {
    let mut out: Vec<_> = app_rules(p)
        .into_iter()
        .filter(|(k, _)| k == "PACKAGE-NAME")
        .map(|(_, v)| v)
        .collect();
    out.sort();
    out.dedup();
    out
}
pub fn app_rules(p: &Profile) -> Vec<(String, String)> {
    fn collect(kind: &str, payload: &str, depth: usize, out: &mut Vec<(String, String)>) {
        if depth > 16 {
            return;
        }
        if matches!(kind, "PACKAGE-NAME" | "UID") {
            out.push((kind.into(), payload.into()));
        } else if matches!(kind, "AND" | "OR" | "NOT" | "PRISM-ADS") {
            for (k, v) in config::logical_parts(payload).unwrap_or_default() {
                collect(&k, &v, depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    for r in &p.rules {
        collect(&r.kind, &r.payload, 0, &mut out);
    }
    for r in &p.rule_providers {
        if r.behavior == "classical" {
            for line in &r.inline {
                let a = config::split_rule(line);
                collect(a[0], a.get(1).copied().unwrap_or(""), 0, &mut out);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}
pub fn loopback_ports(p: &Profile) -> Vec<u16> {
    nodes(p)
        .filter(|n| {
            let loopback = |s: &str| {
                s.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
            };
            loopback(&n.server)
                || n.server.eq_ignore_ascii_case("localhost")
                || p.hosts
                    .iter()
                    .any(|(h, ip)| h.eq_ignore_ascii_case(&n.server) && loopback(ip))
        })
        .map(|n| n.port)
        .collect()
}

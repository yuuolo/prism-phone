//! Strict mobile import. Unsupported semantics fail before JavaScript or activation.
use anyhow::{ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

fn fields(v: &Value, allowed: &[&str]) -> Result<()> {
    let m = v
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("sing-box 字段须为对象"))?;
    ensure!(
        m.keys().all(|k| allowed.contains(&k.as_str())),
        "sing-box 包含尚不能保持语义的字段"
    );
    Ok(())
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("sing-box 缺少有效字符串字段"))
}
pub(crate) fn check_headless(rule:&Value)->Result<()> {
    ensure!(rule.get("action").is_none()&&rule.get("outbound").is_none(),"规则集不能包含路由动作");
    condition(rule,0,&HashMap::new())?;Ok(())
}
fn strings(v: &Value) -> Result<Vec<String>> {
    let items = match v {
        Value::Array(a) => a.clone(),
        _ => vec![v.clone()],
    };
    ensure!(items.len() <= 4096, "sing-box 条目过多");
    items
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("sing-box 条件须为字符串"))
        })
        .collect()
}
fn atom(kind: &str, payload: &str) -> Result<String> {
    ensure!(
        !payload.is_empty()
            && !payload
                .chars()
                .any(|c| matches!(c, ',' | '(' | ')' | '\r' | '\n')),
        "sing-box 条件暂不能无损表示为手机规则"
    );
    Ok(format!("{kind},{payload}"))
}
fn combine(op: &str, terms: Vec<String>) -> Result<String> {
    ensure!(!terms.is_empty(), "sing-box 空条件不能静默变成全匹配");
    ensure!(
        terms.iter().map(|t| t.len() + 3).sum::<usize>() <= crate::script::MAX_CONFIG - 16,
        "展开后的规则过大"
    );
    if terms.len() == 1 && op != "NOT" {
        return Ok(terms.into_iter().next().unwrap());
    }
    Ok(format!(
        "{op},({})",
        terms
            .iter()
            .map(|t| format!("({t})"))
            .collect::<Vec<_>>()
            .join(",")
    ))
}
fn condition(v: &Value, depth: usize, sets: &HashMap<String, Vec<Value>>) -> Result<String> {
    ensure!(depth <= 12, "sing-box 逻辑规则嵌套过深");
    if let Some(refs) = v.get("rule_set") {
        ensure!(
            v.get("type").is_none() || v["type"] == "default",
            "逻辑规则不能直接带 rule_set"
        );
        let refs = strings(refs)?;
        ensure!(
            !refs.is_empty() && refs.len() <= 32,
            "rule_set 引用数量无效"
        );
        let mut outer = v.clone();
        let obj = outer
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("规则格式无效"))?;
        obj.remove("rule_set");
        let invert = obj.remove("invert").unwrap_or(Value::Bool(false));
        ensure!(invert.is_boolean(), "invert 须为布尔值");
        let mut alternatives = Vec::new();
        for name in refs {
            let rules = sets
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("rule_set 引用不存在"))?;
            let single = rules.len() == 1
                && rules[0].get("type").is_none_or(|v| v == "default")
                && rules[0].get("invert").is_none_or(|v| v == false);
            if single {
                let mut merged = outer.clone();
                let mut inner_other = Map::new();
                for (key, value) in rules[0].as_object().unwrap() {
                    if key == "type" || key == "invert" {
                        continue;
                    }
                    if !matches!(
                        key.as_str(),
                        "domain"
                            | "domain_suffix"
                            | "domain_keyword"
                            | "domain_regex"
                            | "ip_cidr"
                            | "source_ip_cidr"
                            | "port"
                            | "port_range"
                            | "source_port"
                            | "source_port_range"
                    ) {
                        inner_other.insert(key.clone(), value.clone());
                        continue;
                    }
                    if let Some(old) = merged.get(key).cloned() {
                        let mut a = old.as_array().cloned().unwrap_or_else(|| vec![old]);
                        a.extend(
                            value
                                .as_array()
                                .cloned()
                                .unwrap_or_else(|| vec![value.clone()]),
                        );
                        merged[key] = Value::Array(a);
                    } else {
                        merged[key] = value.clone();
                    }
                }
                let mut terms = Vec::new();
                if merged
                    .as_object()
                    .unwrap()
                    .keys()
                    .any(|k| !matches!(k.as_str(), "type" | "action" | "outbound"))
                {
                    terms.push(condition(&merged, depth + 1, sets)?);
                }
                if !inner_other.is_empty() {
                    terms.push(condition(&Value::Object(inner_other), depth + 1, sets)?);
                }
                alternatives.push(combine("AND", terms)?);
            } else {
                let mut terms = vec![combine(
                    "OR",
                    rules
                        .iter()
                        .map(|r| condition(r, depth + 1, sets))
                        .collect::<Result<Vec<_>>>()?,
                )?];
                if outer
                    .as_object()
                    .unwrap()
                    .keys()
                    .any(|k| !matches!(k.as_str(), "type" | "action" | "outbound"))
                {
                    terms.push(condition(&outer, depth + 1, sets)?);
                }
                alternatives.push(combine("AND", terms)?);
            }
        }
        let expression = combine("OR", alternatives)?;
        return if invert == true {
            combine("NOT", vec![expression])
        } else {
            Ok(expression)
        };
    }
    let logical = v.get("type").and_then(Value::as_str) == Some("logical");
    let mut terms = Vec::new();
    if logical {
        fields(
            v,
            &["type", "mode", "rules", "invert", "action", "outbound"],
        )?;
        let op = match text(v, "mode")? {
            "and" => "AND",
            "or" => "OR",
            _ => anyhow::bail!("sing-box 逻辑模式无效"),
        };
        let children = v
            .get("rules")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("sing-box 逻辑规则须为数组"))?;
        ensure!(children.len() <= 4096, "sing-box 逻辑条目过多");
        for child in children {
            ensure!(
                child.get("action").is_none() && child.get("outbound").is_none(),
                "逻辑子条件不能带路由动作"
            );
            terms.push(condition(child, depth + 1, sets)?);
        }
        terms = vec![combine(op, terms)?];
    } else {
        fields(
            v,
            &[
                "type",
                "domain",
                "domain_suffix",
                "domain_keyword",
                "domain_regex",
                "ip_cidr",
                "source_ip_cidr",
                "port",
                "port_range",
                "source_port",
                "source_port_range",
                "network",
                "package_name",
                "invert",
                "action",
                "outbound",
            ],
        )?;
        ensure!(
            v.get("type").is_none() || v["type"] == "default",
            "sing-box 规则类型不受支持"
        );
        // sing-box groups destination addresses, destination ports, source addresses,
        // and source ports separately with OR; the groups and other fields use AND.
        for group in [
            vec![
                ("domain", "DOMAIN"),
                ("domain_suffix", "DOMAIN-SUFFIX"),
                ("domain_keyword", "DOMAIN-KEYWORD"),
                ("domain_regex", "DOMAIN-REGEX"),
                ("ip_cidr", "IP-CIDR"),
            ],
            vec![("source_ip_cidr", "SRC-IP-CIDR")],
            vec![("port", "DST-PORT"), ("port_range", "DST-PORT")],
            vec![
                ("source_port", "SRC-PORT"),
                ("source_port_range", "SRC-PORT"),
            ],
            vec![("network", "NETWORK")],
            vec![("package_name", "PACKAGE-NAME")],
        ] {
            let mut alternatives = Vec::new();
            for (field, kind) in group {
                if let Some(values) = v.get(field) {
                    let items = if let Some(a) = values.as_array() {
                        a.clone()
                    } else {
                        vec![values.clone()]
                    };
                    ensure!(
                        !items.is_empty() && items.len() <= 4096,
                        "sing-box 条件数组为空或过大"
                    );
                    for item in items {
                        let mut p = if field == "port" || field == "source_port" {
                            item.as_u64()
                                .filter(|n| *n > 0 && *n <= 65535)
                                .ok_or_else(|| anyhow::anyhow!("sing-box 端口无效"))?
                                .to_string()
                        } else {
                            item.as_str()
                                .ok_or_else(|| anyhow::anyhow!("sing-box 条件类型无效"))?
                                .to_owned()
                        };
                        if field.ends_with("port_range") {
                            let (a, b) = p
                                .split_once(':')
                                .ok_or_else(|| anyhow::anyhow!("sing-box 端口范围无效"))?;
                            let a = if a.is_empty() { 1 } else { a.parse::<u16>()? };
                            let b = if b.is_empty() {
                                65535
                            } else {
                                b.parse::<u16>()?
                            };
                            ensure!(a > 0 && a <= b, "sing-box 端口范围无效");
                            p = format!("{a}-{b}");
                        }
                        if field == "domain_suffix" && p.starts_with('.') {
                            let suffix = p.strip_prefix('.').unwrap();
                            ensure!(!suffix.starts_with('.'), "域名后缀无效");
                            alternatives.push(combine(
                                "AND",
                                vec![
                                    atom(kind, suffix)?,
                                    combine("NOT", vec![atom("DOMAIN", suffix)?])?,
                                ],
                            )?);
                            continue;
                        }
                        if field == "network" {
                            ensure!(
                                matches!(p.as_str(), "tcp" | "udp"),
                                "sing-box 网络类型尚未支持"
                            );
                        }
                        alternatives.push(atom(kind, &p)?);
                    }
                }
            }
            if !alternatives.is_empty() {
                terms.push(combine("OR", alternatives)?);
            }
        }
    }
    let c = combine("AND", terms)?;
    match v.get("invert") {
        None | Some(Value::Bool(false)) => Ok(c),
        Some(Value::Bool(true)) => combine("NOT", vec![c]),
        _ => anyhow::bail!("sing-box invert 须为布尔值"),
    }
}

pub fn convert(root: Value) -> Result<Value> {
    fields(
        &root,
        &[
            "outbounds",
            "inbounds",
            "route",
            "dns",
            "log",
            "experimental",
            "prism-allow-plain-dns",
        ],
    )?;
    let nodes = root
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("sing-box 缺少 outbounds"))?;
    ensure!(
        !nodes.is_empty() && nodes.len() <= 4096,
        "sing-box 出口为空或过多"
    );
    let mut names = HashSet::new();
    let mut rename = HashMap::new();
    let mut proxies = Vec::new();
    let mut groups = Vec::new();
    for n in nodes {
        let tag = text(n, "tag")?;
        atom("TAG", tag)?;
        ensure!(names.insert(tag.to_owned()), "sing-box 出口名称重复");
        match text(n, "type")? {
            "direct" | "block" => {
                fields(n, &["type", "tag"])?;
                rename.insert(
                    tag.to_owned(),
                    if n["type"] == "direct" {
                        "DIRECT"
                    } else {
                        "REJECT"
                    }
                    .to_owned(),
                );
            }
            "selector" | "urltest" => {
                fields(
                    n,
                    &[
                        "type",
                        "tag",
                        "outbounds",
                        "default",
                        "url",
                        "interval",
                        "tolerance",
                        "interrupt_exist_connections",
                    ],
                )?;
                ensure!(
                    n.get("interrupt_exist_connections").is_none()
                        || n["interrupt_exist_connections"] == false,
                    "手机热切换保留已有连接，不支持中断已有连接"
                );
                let mut members = strings(
                    n.get("outbounds")
                        .ok_or_else(|| anyhow::anyhow!("sing-box 组缺少成员"))?,
                )?;
                if let Some(default) = n.get("default") {
                    ensure!(n["type"] == "selector", "urltest 不支持 selector default");
                    let d = default
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("default 无效"))?;
                    let i = members
                        .iter()
                        .position(|m| m == d)
                        .ok_or_else(|| anyhow::anyhow!("default 不是组成员"))?;
                    members.swap(0, i);
                }
                let mut g = json!({"name":tag,"type":if n["type"]=="selector"{"select"}else{"url-test"},"proxies":members});
                for k in ["url", "tolerance"] {
                    if let Some(v) = n.get(k) {
                        ensure!(n["type"] == "urltest", "selector 不能指定探测参数");
                        ensure!(
                            if k == "url" {
                                v.is_string()
                            } else {
                                v.as_u64().is_some()
                            },
                            "sing-box 探测参数类型无效"
                        );
                        g[k] = v.clone();
                    }
                }
                if let Some(v) = n.get("interval") {
                    ensure!(n["type"] == "urltest", "selector 不能指定探测周期");
                    let s = v
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("interval 须为秒或分钟时长"))?;
                    let (number, mult) = if let Some(x) = s.strip_suffix('s') {
                        (x, 1)
                    } else if let Some(x) = s.strip_suffix('m') {
                        (x, 60)
                    } else {
                        anyhow::bail!("interval 仅支持秒或分钟")
                    };
                    let seconds = number
                        .parse::<u64>()?
                        .checked_mul(mult)
                        .filter(|n| *n >= 1 && *n <= 2592000)
                        .ok_or_else(|| anyhow::anyhow!("interval 超出范围"))?;
                    g["interval"] = seconds.into();
                }
                groups.push(g);
            }
            ty => {
                ensure!(
                    matches!(
                        ty,
                        "socks" | "http" | "shadowsocks" | "trojan" | "vless" | "anytls"
                    ),
                    "此 sing-box 协议尚未在手机开放"
                );
                let mut allowed = vec!["type", "tag", "server", "server_port"];
                match ty {
                    "socks" => allowed.extend(["username", "password", "version", "tls"]),
                    "http" => allowed.extend(["username", "password", "tls"]),
                    "shadowsocks" => allowed.extend(["method", "password"]),
                    "trojan" | "anytls" => allowed.extend(["password", "tls"]),
                    "vless" => allowed.extend(["uuid", "tls", "transport"]),
                    _ => unreachable!(),
                }
                fields(n, &allowed)?;
                if matches!(ty, "trojan" | "anytls") {
                    ensure!(
                        n.get("tls").and_then(|t| t.get("enabled")) == Some(&Value::Bool(true)),
                        "此协议须显式启用 TLS，不能静默改变连接方式"
                    );
                }
                let port = n
                    .get("server_port")
                    .and_then(Value::as_u64)
                    .filter(|p| *p > 0 && *p <= 65535)
                    .ok_or_else(|| anyhow::anyhow!("sing-box 出口端口无效"))?;
                if let Some(version) = n.get("version") {
                    ensure!(ty == "socks" && version == "5", "仅支持 SOCKS 5");
                }
                let mut p = json!({"name":tag,"type":match ty{"socks"=>"socks5","shadowsocks"=>"ss",_=>ty},"server":text(n,"server")?,"port":port,"udp":true});
                for (a, b) in [
                    ("username", "username"),
                    ("password", "password"),
                    ("method", "cipher"),
                    ("uuid", "uuid"),
                ] {
                    if let Some(v) = n.get(a) {
                        ensure!(v.is_string(), "sing-box 节点凭据类型无效");
                        p[b] = v.clone();
                    }
                }
                if let Some(tls) = n.get("tls") {
                    fields(tls, &["enabled", "server_name", "insecure", "alpn"])?;
                    ensure!(
                        tls.get("enabled").is_none_or(Value::is_boolean)
                            && tls.get("insecure").is_none_or(Value::is_boolean),
                        "TLS 开关须为布尔值"
                    );
                    if let Some(sni) = tls.get("server_name") {
                        ensure!(sni.is_string(), "TLS server_name 无效");
                    }
                    if let Some(alpn) = tls.get("alpn") {
                        ensure!(
                            alpn.as_array()
                                .is_some_and(|a| a.len() <= 16 && a.iter().all(Value::is_string)),
                            "TLS alpn 须为字符串数组"
                        );
                    }
                    if tls.get("enabled") == Some(&Value::Bool(true)) {
                        p["tls"] = true.into();
                        for (a, b) in [
                            ("server_name", "servername"),
                            ("insecure", "skip-cert-verify"),
                            ("alpn", "alpn"),
                        ] {
                            if let Some(v) = tls.get(a) {
                                p[b] = v.clone();
                            }
                        }
                    } else {
                        ensure!(
                            tls.as_object().unwrap().keys().all(|k| k == "enabled"),
                            "禁用 TLS 时不能保留会被忽略的 TLS 参数"
                        );
                    }
                }
                if let Some(t) = n.get("transport") {
                    match text(t, "type")? {
                        "ws" => {
                            fields(t, &["type", "path", "headers"])?;
                            p["network"] = "ws".into();
                            let mut opts = json!({});
                            if let Some(v) = t.get("path") {
                                ensure!(v.is_string(), "WS path 无效");
                                opts["path"] = v.clone();
                            }
                            if let Some(h) = t.get("headers") {
                                fields(h, &["Host"])?;
                                ensure!(h["Host"].is_string(), "WS Host 无效");
                                opts["headers"] = h.clone();
                            }
                            p["ws-opts"] = opts;
                        }
                        "grpc" => {
                            fields(t, &["type", "service_name"])?;
                            p["network"] = "grpc".into();
                            if let Some(v) = t.get("service_name") {
                                ensure!(v.is_string(), "gRPC service_name 无效");
                                p["grpc-opts"] = json!({"grpc-service-name":v});
                            }
                        }
                        _ => anyhow::bail!("此 sing-box transport 尚未开放"),
                    }
                }
                proxies.push(p);
            }
        }
    }
    let fix = |s: &str| rename.get(s).cloned().unwrap_or_else(|| s.into());
    for g in &mut groups {
        for m in g["proxies"].as_array_mut().unwrap() {
            *m = fix(m.as_str().unwrap()).into();
        }
    }
    let route = root
        .get("route")
        .ok_or_else(|| anyhow::anyhow!("sing-box 需要显式 route.final"))?;
    fields(route, &["rules", "final", "rule_set"])?;
    let mut sets = HashMap::new();
    if let Some(items) = route.get("rule_set") {
        let items = items
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("rule_set 须为数组"))?;
        ensure!(items.len() <= 32, "规则集过多");
        for item in items {
            fields(item, &["type", "tag", "rules"])?;
            ensure!(
                item.get("type").is_none_or(|v| v == "inline"),
                "当前 sing-box 规则集仅支持 inline；外部文件请转为 Clash provider 显式导入"
            );
            let tag = text(item, "tag")?;
            let rules = item
                .get("rules")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("规则集缺少 rules"))?;
            ensure!(!rules.is_empty() && rules.len() <= 4096, "规则集为空或过大");
            for rule in rules {
                ensure!(
                    rule.get("action").is_none() && rule.get("outbound").is_none(),
                    "规则集不能包含路由动作"
                );
                condition(rule, 0, &HashMap::new())?;
            }
            ensure!(
                sets.insert(tag.to_owned(), rules.clone()).is_none(),
                "规则集 tag 重复"
            );
        }
    }
    let mut rules = Vec::new();
    let mut rule_bytes = 0usize;
    if let Some(rr) = route.get("rules") {
        let rr = rr
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("route.rules 须为数组"))?;
        ensure!(rr.len() <= 65535, "规则过多");
        for rule in rr {
            let target = match rule.get("action").and_then(Value::as_str) {
                Some("reject") => {
                    ensure!(rule.get("outbound").is_none(), "reject 不能指定出口");
                    "REJECT".into()
                }
                None | Some("route") => fix(text(rule, "outbound")?),
                _ => anyhow::bail!("此 sing-box 路由动作尚未支持"),
            };
            atom("TARGET", &target)?;
            let expression = format!("{},{target}", condition(rule, 0, &sets)?);
            rule_bytes += expression.len();
            ensure!(
                rule_bytes <= crate::script::MAX_CONFIG,
                "展开后的路由规则过大"
            );
            rules.push(expression);
        }
    }
    let final_target = fix(text(route, "final")?);
    atom("TARGET", &final_target)?;
    rules.push(format!("MATCH,{final_target}"));
    let mut out = json!({"proxies":proxies,"proxy-groups":groups,"rules":rules});
    if let Some(dns) = root.get("dns") {
        out["dns"] = dns_convert(dns, &fix)?;
    }
    if let Some(flag) = root.get("prism-allow-plain-dns") {
        ensure!(flag.is_boolean(), "明文 DNS 开关无效");
        out["prism-allow-plain-dns"] = flag.clone();
    }
    if let Some(experimental) = root.get("experimental") {
        fields(experimental, &["clash_api"])?;
        if let Some(api) = experimental.get("clash_api") {
            fields(api, &["default_mode"])?;
            let m = text(api, "default_mode")?;
            ensure!(matches!(m, "rule" | "global" | "direct"), "默认模式无效");
            out["mode"] = m.into();
        }
    }
    // Android owns inbound listeners and logs; never start imported services.
    if let Some(inbounds) = root.get("inbounds") {
        ensure!(
            inbounds
                .as_array()
                .is_some_and(|a| a.len() <= 64 && a.iter().all(Value::is_object)),
            "inbounds 格式无效"
        );
    }
    Ok(out)
}

fn dns_convert(dns: &Value, fix: &impl Fn(&str) -> String) -> Result<Value> {
    fields(dns, &["servers", "final", "strategy", "rules"])?;
    let mut servers = HashMap::new();
    let items = dns
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("sing-box DNS 缺少服务器"))?;
    ensure!(!items.is_empty() && items.len() <= 16, "DNS 服务器数量无效");
    for s in items {
        fields(
            s,
            &[
                "tag",
                "address",
                "type",
                "server",
                "server_port",
                "path",
                "detour",
            ],
        )?;
        let tag = text(s, "tag")?;
        let detour = fix(text(s, "detour")?);
        ensure!(
            !matches!(detour.as_str(), "DIRECT" | "REJECT") && !detour.contains(['#', '&']),
            "sing-box DNS 须显式指定有效代理 detour"
        );
        let endpoint = if let Some(address) = s.get("address") {
            ensure!(
                s.get("type").is_none()
                    && s.get("server").is_none()
                    && s.get("server_port").is_none()
                    && s.get("path").is_none(),
                "新旧 DNS 字段不能混用"
            );
            address
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("DNS 地址无效"))?
                .to_owned()
        } else {
            let scheme = match text(s, "type")? {
                "https" => "https",
                "tls" => "tls",
                "udp" => "udp",
                "tcp" => "tcp",
                _ => anyhow::bail!("此 DNS 类型尚未支持"),
            };
            let server = text(s, "server")?;
            let ip: std::net::IpAddr = server
                .parse()
                .map_err(|_| anyhow::anyhow!("sing-box DNS 当前须为 IP 字面地址"))?;
            let host = if ip.is_ipv6() {
                format!("[{ip}]")
            } else {
                ip.to_string()
            };
            let port = match s.get("server_port") {
                None => match scheme {
                    "https" => 443,
                    "tls" => 853,
                    _ => 53,
                },
                Some(v) => v
                    .as_u64()
                    .filter(|p| *p > 0 && *p <= 65535)
                    .ok_or_else(|| anyhow::anyhow!("DNS 端口无效"))?,
            };
            let path = if scheme == "https" {
                s.get("path")
                    .map(|v| v.as_str().ok_or_else(|| anyhow::anyhow!("DNS path 无效")))
                    .transpose()?
                    .unwrap_or("/dns-query")
            } else {
                ensure!(s.get("path").is_none(), "非 HTTPS DNS 不能带 path");
                ""
            };
            format!("{scheme}://{host}:{port}{path}")
        };
        let url = url::Url::parse(&endpoint).map_err(|_| anyhow::anyhow!("DNS 地址无效"))?;
        ensure!(
            url.fragment().is_none()
                && url.host_str().is_some_and(|h| h
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok()),
            "sing-box DNS 地址不能隐式依赖域名引导或片段"
        );
        ensure!(
            servers
                .insert(tag.to_owned(), format!("{endpoint}#{detour}"))
                .is_none(),
            "DNS tag 重复"
        );
    }
    let final_tag = text(dns, "final")?;
    let final_server = servers
        .get(final_tag)
        .ok_or_else(|| anyhow::anyhow!("DNS final 不存在"))?;
    let ipv6 = match dns.get("strategy").and_then(Value::as_str) {
        Some("ipv4_only") => false,
        Some("prefer_ipv4") => true,
        _ => anyhow::bail!("请显式指定 ipv4_only 或 prefer_ipv4 DNS 策略"),
    };
    let mut policies = Map::new();
    if let Some(rules) = dns.get("rules") {
        let rules = rules
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("DNS rules 须为数组"))?;
        ensure!(rules.len() <= 256, "DNS 规则过多");
        for rule in rules {
            fields(rule, &["domain", "domain_suffix", "server", "action"])?;
            ensure!(
                rule.get("action").is_none() || rule["action"] == "route",
                "此 DNS 动作尚未支持"
            );
            let server = servers
                .get(text(rule, "server")?)
                .ok_or_else(|| anyhow::anyhow!("DNS 规则引用不存在的服务器"))?;
            let mut count = 0;
            for (field, prefix) in [("domain", ""), ("domain_suffix", "+.")] {
                if let Some(v) = rule.get(field) {
                    for domain in strings(v)? {
                        let prefix = if field == "domain_suffix" && domain.starts_with('.') {
                            "."
                        } else {
                            prefix
                        };
                        let domain = if field == "domain_suffix" {
                            domain.strip_prefix('.').unwrap_or(&domain)
                        } else {
                            domain.as_str()
                        };
                        ensure!(
                            !domain.is_empty()
                                && !domain.starts_with('.')
                                && !domain.contains(['*', ',', '#', '&']),
                            "DNS 策略域名无效"
                        );
                        let pattern = format!("{prefix}{domain}");
                        ensure!(
                            !policies.contains_key(&pattern),
                            "重复 DNS 策略可能改变优先级"
                        );
                        policies.insert(pattern, json!([server]));
                        count += 1;
                    }
                }
            }
            ensure!(count > 0, "DNS 规则缺少条件");
        }
    }
    let entries: Vec<_> = policies.iter().collect();
    for (i, (a, sa)) in entries.iter().enumerate() {
        for (b, sb) in entries.iter().skip(i + 1) {
            if sa == sb {
                continue;
            }
            let (ad, asu) = a
                .strip_prefix("+.")
                .or_else(|| a.strip_prefix('.'))
                .map(|d| (d, true))
                .unwrap_or((a.as_str(), false));
            let (bd, bsu) = b
                .strip_prefix("+.")
                .or_else(|| b.strip_prefix('.'))
                .map(|d| (d, true))
                .unwrap_or((b.as_str(), false));
            let ad = ad.to_ascii_lowercase();
            let bd = bd.to_ascii_lowercase();
            ensure!(
                !(ad == bd
                    || (asu && bd.ends_with(&format!(".{ad}")))
                    || (bsu && ad.ends_with(&format!(".{bd}")))),
                "DNS 策略存在可能改变优先级的重叠条件"
            );
        }
    }
    ensure!(policies.len() <= 256, "DNS 策略条目过多");
    Ok(json!({"nameserver":[final_server],"ipv6":ipv6,"nameserver-policy":policies}))
}

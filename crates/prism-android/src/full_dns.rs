//! DNS normalization for full configurations. Legacy DNS settings keep their
//! existing encrypted defaults; plaintext DNS requires an explicit document flag.
use anyhow::{ensure, Result};
use prism_core::config::Profile;
use serde_json::{json, Value};
use std::collections::HashSet;

fn list(v: Option<&Value>) -> Result<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(a)) if a.iter().all(Value::is_string) => {
            Ok(a.iter().map(|x| x.as_str().unwrap().into()).collect())
        }
        _ => anyhow::bail!("DNS 上游须为字符串或字符串数组"),
    }
}
fn endpoint(
    spec: &str,
    bootstrap: bool,
    plain: bool,
    target: &str,
    known: &HashSet<String>,
) -> Result<String> {
    ensure!(
        spec.len() <= 4096 && !spec.chars().any(char::is_control),
        "DNS 上游地址无效"
    );
    let (address, fragment) = spec
        .split_once('#')
        .map(|(a, b)| (a, Some(b)))
        .unwrap_or((spec, None));
    let address = if address.contains("://") {
        address.to_owned()
    } else {
        format!("udp://{address}")
    };
    let u = url::Url::parse(&address).map_err(|_| anyhow::anyhow!("DNS 上游地址无效"))?;
    ensure!(
        u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.port() != Some(0),
        "DNS 地址不能带认证信息、查询参数或无效端口"
    );
    ensure!(
        matches!(u.scheme(), "https" | "tls" | "udp" | "tcp"),
        "DNS 当前支持 DoH、DoT、UDP 和 TCP"
    );
    ensure!(
        plain || matches!(u.scheme(), "https" | "tls"),
        "使用明文 DNS 须显式启用 prism-allow-plain-dns"
    );
    if u.scheme() != "https" {
        ensure!(
            u.path().is_empty() || u.path() == "/",
            "非 DoH 上游不能带路径"
        );
    }
    if bootstrap {
        ensure!(fragment.is_none(), "节点引导 DNS 不能再依赖代理组");
        let ip: std::net::IpAddr = u
            .host_str()
            .unwrap()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| anyhow::anyhow!("节点引导 DNS 须使用 IP 字面地址"))?;
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast(),
            "节点引导 DNS 地址无效"
        );
        if let std::net::IpAddr::V4(ip) = ip {
            ensure!(
                !ipnet::Ipv4Net::new("198.18.0.0".parse().unwrap(), 16)
                    .unwrap()
                    .contains(&ip)
                    && !ipnet::Ipv4Net::new("172.19.0.0".parse().unwrap(), 30)
                        .unwrap()
                        .contains(&ip),
                "引导 DNS 不能指向 VPN 自身地址"
            );
        }
        return Ok(u.to_string());
    }
    let outbound = if let Some(f) = fragment {
        let mut items = f.split('&');
        let n = items.next().unwrap_or("");
        ensure!(
            items.all(|p| p == "proxy-only=true"),
            "DNS detour 参数不受支持"
        );
        n
    } else {
        target
    };
    ensure!(
        known.contains(outbound)
            && !matches!(outbound, "DIRECT" | "REJECT")
            && !outbound.contains(['#', '&', '=']),
        "DNS 代理出口不存在或不能用于代理 DNS"
    );
    Ok(format!("{}#{outbound}&proxy-only=true", u))
}

pub fn apply(root: &mut Value, p: &Profile) -> Result<()> {
    let plain = root
        .get("prism-allow-plain-dns")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_node = p
        .proxies
        .first()
        .or_else(|| p.proxy_providers.iter().flat_map(|x| &x.inline).next())
        .ok_or_else(|| anyhow::anyhow!("完整配置至少需要一个可用代理节点"))?;
    let target = root
        .get("prism-dns-outbound")
        .and_then(Value::as_str)
        .unwrap_or(&default_node.name)
        .to_owned();
    let known: HashSet<_> = p
        .proxies
        .iter()
        .map(|x| x.name.clone())
        .chain(
            p.proxy_providers
                .iter()
                .flat_map(|x| &x.inline)
                .map(|x| x.name.clone()),
        )
        .chain(p.groups.iter().map(|x| x.name.clone()))
        .collect();
    let mut dns = root.get("dns").cloned().unwrap_or(json!({}));
    ensure!(dns.is_object(), "DNS 配置须为对象");
    let defaults = crate::dns::Config::default();
    let convert = |items: Vec<String>, bootstrap: bool| -> Result<Vec<String>> {
        ensure!(
            !items.is_empty() && items.len() <= 16,
            "DNS 上游数量须为 1–16"
        );
        items
            .iter()
            .map(|s| endpoint(s, bootstrap, plain, &target, &known))
            .collect()
    };
    let mut primary = list(dns.get("nameserver"))?;
    if primary.is_empty() {
        primary = defaults.nameservers;
    }
    dns["nameserver"] = serde_json::to_value(convert(primary, false)?)?;
    let mut boot = list(dns.get("proxy-server-nameserver"))?;
    if boot.is_empty() {
        boot = list(dns.get("default-nameserver"))?;
    }
    if boot.is_empty() {
        boot = defaults.bootstrap;
    }
    dns["proxy-server-nameserver"] = serde_json::to_value(convert(boot, true)?)?;
    // Never let the resolver fall back to system DNS.
    dns["default-nameserver"] = json!([]);
    let fallback = list(dns.get("fallback"))?;
    if !fallback.is_empty() {
        dns["fallback"] = serde_json::to_value(convert(fallback, false)?)?;
    }
    if let Some(policy) = dns.get_mut("nameserver-policy") {
        let policy = policy
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("DNS 策略须为对象"))?;
        ensure!(policy.len() <= 256, "DNS 策略过多");
        for (pattern, servers) in policy {
            ensure!(
                !pattern.is_empty()
                    && pattern.len() <= 512
                    && !pattern.chars().any(char::is_control),
                "DNS 策略模式无效"
            );
            *servers = serde_json::to_value(convert(list(Some(servers))?, false)?)?;
        }
    }
    if let Some(f) = dns.get("fallback-filter") {
        ensure!(f.is_object(), "fallback-filter 须为对象");
        for cidr in list(f.get("ipcidr"))? {
            cidr.parse::<ipnet::IpNet>()
                .map_err(|_| anyhow::anyhow!("DNS fallback CIDR 无效"))?;
        }
    } else {
        dns["fallback-filter"] = json!({"geoip":false});
    }
    let ipv6 = dns.get("ipv6").and_then(Value::as_bool).unwrap_or(false);
    dns["enable"] = true.into();
    dns["ipv6"] = ipv6.into();
    dns["enhanced-mode"] = "fake-ip".into();
    dns["fake-ip-range"] = "198.18.0.1/16".into();
    dns.as_object_mut().unwrap().remove("listen");
    if let Some(hosts) = root.get("hosts") {
        let hosts = hosts
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("hosts 须为对象"))?;
        ensure!(hosts.len() <= 4096, "hosts 条目过多");
        for (name, addresses) in hosts {
            ensure!(
                !name.is_empty() && name.len() <= 253 && !name.chars().any(char::is_control),
                "hosts 域名无效"
            );
            let values = list(Some(addresses))?;
            ensure!(
                !values.is_empty() && values.len() <= 16,
                "hosts 地址数量无效"
            );
            for address in values {
                let ip: std::net::IpAddr = address
                    .parse()
                    .map_err(|_| anyhow::anyhow!("hosts 地址须为 IPv4/IPv6"))?;
                ensure!(!ip.is_unspecified() && !ip.is_multicast(), "hosts 地址无效");
                if let std::net::IpAddr::V4(ip) = ip {
                    ensure!(
                        !ipnet::Ipv4Net::new("198.18.0.0".parse().unwrap(), 16)
                            .unwrap()
                            .contains(&ip)
                            && !ipnet::Ipv4Net::new("172.19.0.0".parse().unwrap(), 30)
                                .unwrap()
                                .contains(&ip),
                        "hosts 不能指向 fake-IP 或 VPN 内部地址"
                    );
                }
            }
        }
        dns["prism-fake-ip-hosts"] = true.into();
    }
    root["dns"] = dns;
    root["prism-block-ipv6"] = (!ipv6).into();
    root["prism-dns-outbound"] = target.into();
    Ok(())
}

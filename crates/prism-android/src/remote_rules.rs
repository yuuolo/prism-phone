//! Fetch source documents before conversion/JavaScript; no deferred runtime rules.
use crate::{
    document::Document,
    full::{self, Plan, Request},
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

fn fields(v: &Value, keys: &[&str]) -> Result<()> {
    ensure!(
        v.as_object()
            .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str()))),
        "远程规则集包含未支持字段"
    );
    Ok(())
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or_else(|| anyhow::anyhow!("远程规则集缺少有效字符串字段"))
}
fn detour<'a>(root: &'a Value, owner: &'a Value, key: &str) -> Result<&'a str> {
    if owner.get(key).is_some() {
        return string(owner, key);
    }
    let route = root
        .get("route")
        .ok_or_else(|| anyhow::anyhow!("无法确定规则集默认下载出口，请显式指定 detour"))?;
    ensure!(
        route.get("default_http_client").is_none(),
        "共享默认 HTTP client 尚未支持，请显式配置逐规则集 http_client"
    );
    string(route, "final")
        .map_err(|_| anyhow::anyhow!("无法确定规则集默认下载出口，请显式指定 detour"))
}
fn interval(value: Option<&Value>) -> Result<u64> {
    let Some(value) = value else { return Ok(86400) };
    let mut text = value
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("update_interval 须为时长字符串"))?;
    let mut total = 0u64;
    while !text.is_empty() {
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        ensure!(
            digits > 0 && digits < text.len(),
            "update_interval 仅支持整数 s/m/h/d 组合"
        );
        let n = text[..digits]
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("update_interval 超限"))?;
        let factor = match text.as_bytes()[digits] {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86400,
            _ => anyhow::bail!("update_interval 仅支持整数 s/m/h/d 组合"),
        };
        total = total
            .checked_add(
                n.checked_mul(factor)
                    .ok_or_else(|| anyhow::anyhow!("update_interval 超限"))?,
            )
            .ok_or_else(|| anyhow::anyhow!("update_interval 超限"))?;
        text = &text[digits + 1..];
    }
    ensure!(
        (60..=30 * 86400).contains(&total),
        "update_interval 须为 60 秒至 30 天"
    );
    Ok(total)
}

/// Only remote JSON source is admitted here. Inline rules retain their old path.
pub fn requests(root: &Value) -> Result<Vec<Request>> {
    if root.get("outbounds").is_none() && root.get("inbounds").is_none() {
        return Ok(vec![]);
    }
    let Some(items) = root.get("route").and_then(|r| r.get("rule_set")) else {
        return Ok(vec![]);
    };
    let items = items
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("rule_set 须为数组"))?;
    ensure!(items.len() <= 32, "最多 32 个 sing-box 规则集");
    let mut names = HashSet::new();
    let mut result = Vec::new();
    for item in items {
        let tag = string(item, "tag")?;
        ensure!(
            tag.len() <= 255 && names.insert(tag),
            "规则集 tag 重复或过长"
        );
        if item.get("type").is_none_or(|v| v == "inline") {
            continue;
        }
        ensure!(
            item["type"] == "remote",
            "当前仅支持 inline 和 remote 规则集"
        );
        fields(
            item,
            &[
                "type",
                "tag",
                "format",
                "url",
                "update_interval",
                "download_detour",
                "http_client",
            ],
        )?;
        let address = string(item, "url")?;
        let url = url::Url::parse(address).map_err(|_| anyhow::anyhow!("远程规则集地址无效"))?;
        ensure!(
            item.get("format")
                .map_or_else(|| url.path().ends_with(".json"), |v| v == "source"),
            "远程规则集当前须使用 JSON source；SRS binary 尚未开放"
        );
        ensure!(
            root.get("http_clients").is_none() && root.get("default_http_client").is_none(),
            "共享 HTTP client 尚未支持，请逐规则集显式配置下载路径"
        );
        let (detour, headers) = if let Some(client) = item.get("http_client") {
            ensure!(
                item.get("download_detour").is_none(),
                "http_client 与 download_detour 不能混用"
            );
            fields(
                client,
                &["detour", "headers", "version", "disable_version_fallback"],
            )?;
            ensure!(
                client.get("version").is_none_or(|v| v == 1),
                "HTTP client 当前仅支持 HTTP/1.1"
            );
            ensure!(
                client
                    .get("disable_version_fallback")
                    .is_none_or(Value::is_boolean),
                "HTTP client fallback 开关无效"
            );
            ensure!(
                client.get("disable_version_fallback") != Some(&Value::Bool(true))
                    || client.get("version") == Some(&json!(1)),
                "禁止版本回退时须显式使用 version: 1"
            );
            let mut headers = client.get("headers").cloned().unwrap_or_else(|| json!({}));
            let map = headers
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("HTTP headers 须为对象"))?;
            for value in map.values_mut() {
                if value.is_string() {
                    *value = json!([value.clone()]);
                }
            }
            (detour(root, client, "detour")?, headers)
        } else {
            (detour(root, item, "download_detour")?, json!({}))
        };
        let nodes = root
            .get("outbounds")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("缺少 outbounds"))?;
        let mut tags = HashSet::new();
        for node in nodes {
            ensure!(tags.insert(string(node, "tag")?), "outbound tag 重复");
        }
        let node = nodes
            .iter()
            .find(|n| n.get("tag").and_then(Value::as_str) == Some(detour))
            .ok_or_else(|| anyhow::anyhow!("下载 detour 引用不存在"))?;
        ensure!(node["type"] != "block", "下载 detour 不能为 block");
        if node["type"] == "direct" {
            fields(node, &["type", "tag"])?;
        }
        let proxy = if node["type"] == "direct" {
            "DIRECT"
        } else {
            detour
        };
        let spec = json!({"type":"http","url":address,"proxy":proxy,"header":headers,"interval":interval(item.get("update_interval"))?});
        let vehicle = json!({"rule-providers":{tag:spec.clone()}});
        let mut request = full::requests(&vehicle)?.remove(0);
        request.key = full::fingerprint(
            "singbox-source",
            tag,
            &json!({"declaration":item,"vehicle":spec}),
        );
        result.push(request);
    }
    Ok(result)
}

pub fn resolve(envelope: &Value, contents: &BTreeMap<String, String>) -> Result<Plan> {
    fields(envelope, &["prism-pending-singbox"])?;
    let document: Document = serde_json::from_value(envelope["prism-pending-singbox"].clone())
        .map_err(|_| anyhow::anyhow!("远程源文档无效"))?;
    let mut root = document.root()?;
    let manifest = requests(&root)?;
    ensure!(
        !manifest.is_empty()
            && contents.len() == manifest.len()
            && manifest.iter().all(|r| contents.contains_key(&r.key)),
        "远程规则集缓存缺失或与声明不匹配"
    );
    let mut total = 0;
    for request in &manifest {
        let encoded = &contents[&request.key];
        ensure!(
            encoded.len() <= full::MAX_PROVIDER * 4 / 3 + 8,
            "远程规则集过大"
        );
        let bytes = prism_core::config::uri::b64_decode(encoded)
            .ok_or_else(|| anyhow::anyhow!("远程规则集缓存编码无效"))?;
        total += bytes.len();
        ensure!(
            !bytes.is_empty() && bytes.len() <= full::MAX_PROVIDER && total <= full::MAX_SNAPSHOT,
            "远程规则集内容为空或超限"
        );
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("远程规则集须为 UTF-8 JSON"))?;
        serde_json::from_str::<Value>(text)
            .map_err(|_| anyhow::anyhow!("远程规则集须为有效 JSON"))?;
        let source = crate::yaml_document::parse(text)
            .map_err(|_| anyhow::anyhow!("远程规则集 JSON 重复键或展开超限"))?;
        fields(&source, &["version", "rules"])?;
        ensure!(
            source["version"]
                .as_u64()
                .is_some_and(|v| (1..=5).contains(&v)),
            "远程规则集 source 版本不支持"
        );
        let rules = source["rules"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 4096)
            .ok_or_else(|| anyhow::anyhow!("远程规则集为空或条目超限"))?;
        for rule in rules {
            crate::full_singbox::check_headless(rule)?;
        }
        let item = root["route"]["rule_set"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|v| v["tag"] == request.name)
            .unwrap();
        *item = json!({"type":"inline","tag":request.name,"rules":rules});
    }
    ensure!(
        serde_json::to_vec(&root)?.len() <= full::MAX_SNAPSHOT,
        "远程规则集展开超限"
    );
    let plan = full::plan_root(&document, root)?;
    ensure!(
        plan.requests.len() + manifest.len() <= 32,
        "两阶段外部资源合计超过 32 项"
    );
    Ok(plan)
}

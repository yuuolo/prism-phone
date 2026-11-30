//! One bounded HTTPS hop through an explicitly selected live outbound.
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use prism_core::{common::Address, outbound::Registry};
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn hop(reg: Arc<Registry>, request: &Value) -> Result<Value> {
    let url = url::Url::parse(request["url"].as_str().unwrap_or(""))?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "provider 地址无效"
    );
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("provider 缺少主机"))?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().unwrap_or(443);
    let proxy = request["proxy"].as_str().unwrap_or("");
    ensure!(
        !proxy.is_empty() && proxy != "DIRECT",
        "此入口须指定运行中的代理"
    );
    let headers = crate::full::provider_headers(request.get("header"))?;
    let (out, chain) = reg.resolve(proxy, &Address::new(host, port))?;
    ensure!(
        !chain
            .iter()
            .any(|n| matches!(n.as_str(), "DIRECT" | "REJECT" | "PASS")),
        "provider 下载组当前不是有效代理出口"
    );
    for name in &chain {
        if let Some(o) = reg.get(name) {
            if let Some(g) = o
                .as_group()
                .filter(|g| g.kind() == prism_core::config::GroupKind::Relay)
            {
                ensure!(
                    g.members().iter().all(|n| reg.is_protocol_node(n)),
                    "provider 下载仅支持固定协议节点链"
                );
            }
        }
    }
    let stream = prism_core::http::connect(host, port, true, Some(&out)).await?;
    exchange(stream, &url, headers).await
}

async fn exchange(
    mut stream: prism_core::common::BoxedStream,
    url: &url::Url,
    headers: std::collections::BTreeMap<String, Vec<String>>,
) -> Result<Value> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("主机缺失"))?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().unwrap_or(443);
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut raw=format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept-Encoding: identity\r\nConnection: close\r\n");
    if !headers.contains_key("user-agent") {
        raw.push_str("User-Agent: Prism-Android\r\n");
    }
    for (key, values) in headers {
        for value in values {
            raw.push_str(&format!("{key}: {value}\r\n"));
        }
    }
    raw.push_str("\r\n");
    prism_core::http::write_all(&mut stream, raw.as_bytes()).await?;
    let response =
        prism_core::http::read_response_limited(&mut stream, crate::full::MAX_PROVIDER).await?;
    ensure!(
        response
            .header("content-encoding")
            .is_none_or(|s| s.eq_ignore_ascii_case("identity")),
        "provider 压缩传输尚未支持"
    );
    Ok(
        json!({"status":response.status,"location":response.header("location"),"body":STANDARD.encode(&response.body)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn actual_request_carries_headers_and_chunked_bytes_are_bounded() {
        for malformed in [false, true] {
            let (client, mut server) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let mut raw = Vec::new();
                while !raw.ends_with(b"\r\n\r\n") {
                    raw.push(server.read_u8().await.unwrap());
                }
                let raw = String::from_utf8(raw).unwrap();
                assert!(raw.starts_with("GET /rules?key=test HTTP/1.1\r\n"));
                assert!(raw.contains("\r\nauthorization: Bearer fixture\r\n"));
                assert!(raw.contains("\r\nuser-agent: configured-agent\r\n"));
                assert!(!raw.contains("User-Agent: Prism-Android"));
                let raw = if malformed {
                    &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nrules\r\n0\r\n\r\n"
                        [..]
                } else {
                    &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nrules\r\n0\r\n\r\n"
                        [..]
                };
                server.write_all(raw).await.unwrap();
            });
            let headers = crate::full::provider_headers(Some(
                &json!({"Authorization":["Bearer fixture"],"User-Agent":["configured-agent"]}),
            ))
            .unwrap();
            // Deliberately malformed chunk delimiter must fail rather than cache a prefix.
            let result = exchange(
                Box::new(client),
                &url::Url::parse("https://example.test/rules?key=test").unwrap(),
                headers,
            )
            .await;
            if malformed {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap()["body"], STANDARD.encode(b"rules"));
            }
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn live_group_with_direct_member_is_not_a_proxy_download_path() {
        let profile=prism_core::config::parse_any("proxies: [{name: edge,type: socks5,server: 127.0.0.1,port: 9}]\nproxy-groups: [{name: download,type: select,proxies: [DIRECT,edge]}]\nrules: ['MATCH,edge']\ndns: {enable: false}").unwrap();
        let hub = prism_core::hub::Hub::new_checked(Default::default(), ".".into(), profile)
            .await
            .unwrap();
        let request = json!({"url":"https://example.test/rules","proxy":"download"});
        let error = hop(hub.core().tunnel.reg.clone(), &request)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("有效代理出口"));
        hub.core().shutdown.cancel();
    }
}

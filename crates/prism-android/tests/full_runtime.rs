use base64::{engine::general_purpose::STANDARD, Engine};
use prism_android::{document::Document, full};
use prism_core::{
    common::Address,
    config,
    hub::Hub,
    tunnel::{Metadata, Network},
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn root() -> Value {
    json!({"proxies":[{"name":"a","type":"socks5","server":"127.0.0.1","port":9}],"proxy-groups":[{"name":"choice","type":"select","proxies":["a"]}],"rules":["MATCH,choice"]})
}

#[test]
fn provider_headers_and_proxy_are_fingerprinted_validated_and_removed_from_snapshot() {
    let mut r=root();
    r["rule-providers"]=json!({"ads":{"type":"http","behavior":"domain","url":"https://example.test/rules","proxy":"choice","header":{"Authorization":["Bearer test-only"],"User-Agent":["Prism-test"]}}});
    let document=Document{version:1,name:"headers".into(),source:r.to_string(),script:String::new()};
    let plan=full::plan(&document).unwrap();let req=&plan.requests[0];
    assert_eq!(req.proxy,"choice");assert_eq!(req.headers["authorization"],["Bearer test-only"]);
    let contents=BTreeMap::from([(req.key.clone(),STANDARD.encode(b"payload: ['+.ads.test']"))]);
    let resolved=full::resolve(plan.document,&contents).unwrap();
    assert!(resolved["rule-providers"]["ads"].get("header").is_none());
    assert!(resolved["rule-providers"]["ads"].get("proxy").is_none());
    r["rule-providers"]["ads"]["header"]["Authorization"]=json!(["Bearer changed"]);
    let other=Document{source:r.to_string(),..document};
    let plan=full::plan(&other).unwrap();assert_ne!(plan.requests[0].key,req.key);
    assert!(full::resolve(plan.document,&contents).is_err());
    for header in [json!({"Host":["evil.test"]}),json!({"X-Test":["ok\r\nInjected: true"]}),json!({"Authorization":"not-an-array"}),json!({"A":["a"],"a":["b"]})]{
        assert!(full::provider_headers(Some(&header)).is_err());
    }
}
#[test]
fn invalid_modes_and_implicit_group_cycles_are_rejected() {
    for mode in [json!("unknown"), json!("RULE"), json!(null), json!(42)] {
        let mut r = root();
        r["mode"] = mode;
        assert!(full::validate_structure(&r).is_err());
    }
    for mode in ["rule", "global", "direct"] {
        let mut r = root();
        r["mode"] = json!(mode);
        assert!(full::validate_structure(&r).is_ok());
    }
    let mut r = root();
    r["proxy-groups"][0]["proxies"] = json!(["GLOBAL"]);
    assert!(full::validate_structure(&r).is_err());
}

#[tokio::test]
async fn round_robin_uses_real_distinct_exits_and_retains_position_after_reload() {
    let (a, ta) = marker_server(b"NODE").await;
    let (b, tb) = marker_server(b"NEXT").await;
    let mut r = root();
    r["proxies"] = json!([{"name":"a","type":"http","server":"127.0.0.1","port":a},
        {"name":"b","type":"http","server":"127.0.0.1","port":b}]);
    r["proxy-groups"][0] = json!({"name":"choice","type":"load-balance","strategy":"round-robin","proxies":["a","b"]});
    let (p, _, _, _) = full::compile(r, ".".as_ref(), None, None).unwrap();
    let hub = Hub::new_checked(Default::default(), ".".into(), p.clone()).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = tokio::spawn(prism_core::inbound::serve(listener, hub.clone()));
    for expected in [*b"NODE", *b"NEXT", *b"NODE"] {
        assert_eq!(marker(&mut connection(port).await).await, expected);
    }
    hub.reload_checked(p, true).await.unwrap();
    assert_eq!(marker(&mut connection(port).await).await, *b"NEXT");
    hub.core().shutdown.cancel();
    serve.abort(); ta.abort(); tb.abort();
}

#[tokio::test]
async fn explicit_udp_bans_apply_to_nodes_and_nested_groups() {
    for ban_node in [true, false] {
        let mut r = root();
        if ban_node { r["proxies"][0]["udp"] = json!(false); }
        else { r["proxy-groups"][0]["disable-udp"] = json!(true); }
        let (p, _, _, _) = full::compile(r, ".".as_ref(), None, None).unwrap();
        let hub = Hub::new_checked(Default::default(), ".".into(), p).await.unwrap();
        let destination = Address::new("192.0.2.1", 53);
        let (out, _) = hub.core().tunnel.reg.resolve("choice", &destination).unwrap();
        assert!(!out.udp());
        assert!(out.connect_udp(&destination).await.is_err());
        hub.core().shutdown.cancel();
    }
}

#[test]
fn classical_logical_rules_keep_conjunction_and_no_resolve_semantics() {
    let mut r = root();
    r["rule-providers"] = json!({"combined":{"type":"inline","behavior":"classical","payload":[
        "AND,((DOMAIN-SUFFIX,example.test),(DST-PORT,443))", "IP-CIDR,192.0.2.0/24,no-resolve"]}});
    r["rules"] = json!(["RULE-SET,combined,REJECT", "MATCH,choice"]);
    let (p, _, _, _) = full::compile(r.clone(), ".".as_ref(), None, None).unwrap();
    let mut warnings = Vec::new();
    let set = Arc::new(prism_core::rules::RuleSet::new("combined", "classical", &p.rule_providers[0].inline, &mut warnings));
    assert!(warnings.is_empty());
    let sets = std::collections::HashMap::from([("combined".into(), set)]);
    let (router, warnings) = prism_core::rules::Router::build(&p.rules, ".".as_ref(), &sets);
    assert!(warnings.is_empty());
    for (host, port, expected) in [("a.example.test",443,"REJECT"),("a.example.test",80,"choice"),("other.test",443,"choice"),("192.0.2.5",80,"REJECT")] {
        let meta = Metadata::new(Network::Tcp, "Tun", "172.19.0.1:1234".parse().unwrap(), Address::new(host,port),None);
        assert_eq!(router.test(&meta,None).target,expected);
    }
    r["rule-providers"]["combined"]["payload"] = json!(["DST-PORT,443-80"]);
    assert!(full::compile(r, ".".as_ref(), None, None).is_err());
}
#[test]
fn provider_snapshots_are_exact_bounded_and_never_turn_missing_groups_into_direct() {
    let document=Document{version:1,name:"test".into(),script:"function main(c){c.rules.unshift('RULE-SET,ads,REJECT');return c;}".into(),source:serde_json::to_string(&json!({"proxy-providers":{"nodes":{"type":"http","url":"https://example.com/private?token=secret"}},"rule-providers":{"ads":{"type":"file","behavior":"domain","path":"../../private"}},"proxy-groups":[{"name":"choice","type":"select","use":["nodes"]}],"rules":["MATCH,choice"]})).unwrap()};
    let plan = full::plan(&document).unwrap();
    assert_eq!(plan.requests.len(), 2);
    assert!(full::resolve(plan.document.clone(), &BTreeMap::new()).is_err());
    let mut contents = BTreeMap::new();
    for request in &plan.requests {
        contents.insert(
            request.key.clone(),
            STANDARD.encode(if request.name == "nodes" {
                "proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: 9}]"
            } else {
                "payload: ['+.ads.test']"
            }),
        );
    }
    let resolved = full::resolve(plan.document.clone(), &contents).unwrap();
    assert_eq!(resolved["proxy-providers"]["nodes"]["type"], "inline");
    assert!(resolved["proxy-providers"]["nodes"].get("url").is_none());
    let (p, _, _, _) = full::compile(resolved, ".".as_ref(), None, None).unwrap();
    let (router, w) = prism_core::rules::Router::build(&p.rules, ".".as_ref(), &{
        let mut sets = std::collections::HashMap::new();
        let rc = &p.rule_providers[0];
        sets.insert(
            rc.name.clone(),
            Arc::new(prism_core::rules::RuleSet::new(
                &rc.name,
                &rc.behavior,
                &rc.inline,
                &mut Vec::new(),
            )),
        );
        sets
    });
    assert!(w.is_empty());
    let meta = Metadata::new(
        Network::Tcp,
        "Tun",
        "172.19.0.1:1234".parse().unwrap(),
        Address::new("x.ads.test", 443),
        None,
    );
    assert_eq!(router.test(&meta, None).target, "REJECT");
    let mut changed = document.clone();
    changed.source = changed.source.replace("token=secret", "token=changed");
    let next = full::plan(&changed).unwrap();
    assert!(full::resolve(next.document, &contents).is_err());
    let key = plan
        .requests
        .iter()
        .find(|r| r.name == "nodes")
        .unwrap()
        .key
        .clone();
    contents.insert(key, STANDARD.encode("proxies: []"));
    assert!(full::resolve(plan.document, &contents).is_err());
}
#[test]
fn full_dns_retains_policies_fallback_hosts_and_explicit_ipv6_without_legacy_regression() {
    let mut r = root();
    r["dns"] = json!({"ipv6":true,"nameserver":["https://1.1.1.1/dns-query"],"proxy-server-nameserver":["tls://1.1.1.1"],"nameserver-policy":{"+.example.org":["tls://8.8.8.8"]},"fallback":["https://8.8.8.8/dns-query"],"fallback-filter":{"geoip":false,"ipcidr":["2001:db8::/32"]}});
    r["hosts"] = json!({"v6.test":["2001:db8::1","203.0.113.5"]});
    let (p, raw, _, _) = full::compile(r.clone(), ".".as_ref(), None, None).unwrap();
    assert!(p.dns.ipv6 && !p.general.block_ipv6);
    assert_eq!(p.hosts.len(), 2);
    assert!(p.dns.nameserver[0].ends_with("#a&proxy-only=true"));
    assert_eq!(p.dns.nameserver_policy.len(), 1);
    assert_eq!(p.dns.fallback_filter.ipcidr, ["2001:db8::/32"]);
    assert!(config::parse_any(&raw).unwrap().dns.ipv6);
    r["dns"]["nameserver"] = json!(["udp://1.1.1.1"]);
    assert!(full::compile(r.clone(), ".".as_ref(), None, None).is_err());
    r["prism-allow-plain-dns"] = true.into();
    assert!(full::compile(r, ".".as_ref(), None, None).is_ok());
    let mut r = root();
    r["rules"] = json!(["NOT-A-RULE,a,DIRECT", "MATCH,choice"]);
    assert!(full::compile(r, ".".as_ref(), None, None).is_err());
    let mut r = root();
    r["proxies"][0]["type"] = "hysteria2".into();
    assert!(full::compile(r, ".".as_ref(), None, None).is_err());
}
#[test]
fn application_rules_use_real_uid_packages_and_reject_unknown_ownership() {
    let mut r = root();
    r["rules"] = json!([
        "PACKAGE-NAME,dev.example,DIRECT",
        "UID,10045,choice",
        "MATCH,REJECT"
    ]);
    let (p, _, _, _) = full::compile(r, ".".as_ref(), None, None).unwrap();
    let (router, w) = prism_core::rules::Router::build(&p.rules, ".".as_ref(), &Default::default());
    assert!(w.is_empty() && router.needs_apps());
    let mut m = Metadata::new(
        Network::Tcp,
        "Tun",
        "172.19.0.1:15000".parse().unwrap(),
        Address::new("example.org", 443),
        None,
    );
    assert_eq!(router.test(&m, None).kind, "APP-UNKNOWN");
    m.app = Some(Arc::new(prism_core::app_owner::AppOwner {
        uid: 10045,
        packages: vec!["other.example".into()],
    }));
    assert_eq!(router.test(&m, None).target, "choice");
    m.app = Some(Arc::new(prism_core::app_owner::AppOwner {
        uid: 10099,
        packages: vec!["dev.example".into()],
    }));
    assert_eq!(router.test(&m, None).target, "DIRECT");
    let mut r = root();
    r["proxies"][0]["password"] = "not-a-rule UID,secret".into();
    let (p, _, _, _) = full::compile(r, ".".as_ref(), None, None).unwrap();
    assert!(
        !prism_core::rules::Router::build(&p.rules, ".".as_ref(), &Default::default())
            .0
            .needs_apps()
    );
}

async fn marker_server(marker: &'static [u8; 4]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    if head.len() > 8192 {
                        return;
                    }
                    match socket.read_u8().await {
                        Ok(b) => head.push(b),
                        Err(_) => return,
                    }
                }
                assert!(head.starts_with(b"CONNECT "));
                socket
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut frame = [0; 4];
                while socket.read_exact(&mut frame).await.is_ok() {
                    if socket.write_all(marker).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}
async fn connection(port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"CONNECT service.test:443 HTTP/1.1\r\nHost: service.test\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    s
}
async fn marker(s: &mut TcpStream) -> [u8; 4] {
    s.write_all(b"PING").await.unwrap();
    let mut b = [0; 4];
    tokio::time::timeout(std::time::Duration::from_secs(3), s.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    b
}
#[tokio::test]
async fn actual_streams_selections_stats_and_rules_survive_checked_reload_and_failures() {
    let (a, ta) = marker_server(b"NODE").await;
    let (b, tb) = marker_server(b"NEXT").await;
    let mut r = root();
    r["proxies"] = json!([{"name":"a","type":"http","server":"127.0.0.1","port":a},{"name":"b","type":"http","server":"127.0.0.1","port":b}]);
    r["proxy-groups"][0]["proxies"] = json!(["a", "b"]);
    let (p, _, _, _) = full::compile(r.clone(), ".".as_ref(), None, None).unwrap();
    let hub = Hub::new_checked(Default::default(), ".".into(), p.clone())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = tokio::spawn(prism_core::inbound::serve(listener, hub.clone()));
    let mut old = connection(port).await;
    assert_eq!(marker(&mut old).await, *b"NODE");
    hub.core()
        .tunnel
        .reg
        .get("choice")
        .unwrap()
        .as_group()
        .unwrap()
        .select("b")
        .unwrap();
    let mut selected = connection(port).await;
    assert_eq!(marker(&mut selected).await, *b"NEXT");
    let before = hub.core().tunnel.stats.clone();
    r["rules"] = json!(["DOMAIN-SUFFIX,blocked.test,REJECT", "MATCH,choice"]);
    let (next, _, _, _) = full::compile(r, ".".as_ref(), None, None).unwrap();
    hub.reload_checked(next.clone(), true).await.unwrap();
    assert!(Arc::ptr_eq(&before, &hub.core().tunnel.stats));
    assert_eq!(marker(&mut old).await, *b"NODE");
    let mut fresh = connection(port).await;
    assert_eq!(marker(&mut fresh).await, *b"NEXT");
    let stable = hub.core();
    let mut invalid = next.clone();
    invalid.groups[0].proxies = vec!["missing".into()];
    assert!(hub.reload_checked(invalid, true).await.is_err());
    assert!(Arc::ptr_eq(&stable, &hub.core()));
    hub.reload_checked(next, true).await.unwrap();
    let mut recovered = connection(port).await;
    assert_eq!(marker(&mut recovered).await, *b"NEXT");
    let m = Metadata::new(
        Network::Tcp,
        "Tun",
        "172.19.0.1:1234".parse().unwrap(),
        Address::new("x.blocked.test", 443),
        None,
    );
    assert_eq!(hub.core().tunnel.router.test(&m, None).target, "REJECT");
    drop((old, selected, fresh, recovered));
    hub.core().shutdown.cancel();
    serve.abort();
    ta.abort();
    tb.abort();
}

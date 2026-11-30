use prism_android::{document::Document, full};
use prism_core::{
    common::Address,
    rules::Router,
    tunnel::{Metadata, Network},
};
use serde_json::{json, Value};

fn base() -> Value {
    json!({"outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":9},{"type":"direct","tag":"local"},{"type":"block","tag":"blocked"},{"type":"selector","tag":"choice","outbounds":["edge","local"],"default":"local"}],"route":{"final":"choice","rules":[]}})
}
fn doc(v: Value, script: &str) -> Document {
    Document {
        version: 1,
        name: "sing-box test".into(),
        source: v.to_string(),
        script: script.into(),
    }
}
fn target(p: &prism_core::config::Profile, host: &str, port: u16, ip: Option<&str>) -> String {
    let (router, w) = Router::build(&p.rules, ".".as_ref(), &Default::default());
    assert!(w.is_empty(), "{w:?}");
    let meta = Metadata::new(
        Network::Tcp,
        "Tun",
        "172.19.0.1:1234".parse().unwrap(),
        Address::new(host, port),
        None,
    );
    router.test(&meta, ip.map(|s| s.parse().unwrap())).target
}
#[test]
fn destination_alternatives_are_or_but_ports_and_network_are_and() {
    let mut r = base();
    r["route"]["rules"] = json!([{"domain_suffix":[".example.test"],"ip_cidr":["192.0.2.0/24"],"port":[443],"port_range":["8000:8100"],"network":"tcp","outbound":"blocked"}]);
    let result = doc(r, "").preview().unwrap();
    let p = &result.profile;
    for (host, port, ip, want) in [
        ("a.example.test", 443, None, "REJECT"),
        ("other.test", 443, Some("192.0.2.5"), "REJECT"),
        ("a.example.test", 8050, None, "REJECT"),
        ("a.example.test", 80, None, "choice"),
        ("other.test", 443, Some("198.51.100.5"), "choice"),
    ] {
        assert_eq!(target(p, host, port, ip), want);
    }
    assert_eq!(p.groups[0].proxies, ["DIRECT", "edge"]);
    let root: Value = serde_json::from_str(&result.json).unwrap();
    assert!(full::compile(root, ".".as_ref(), None, None).is_ok());
}
#[test]
fn nested_logic_inversion_and_script_operate_on_generated_clash() {
    let mut r = base();
    r["route"]["rules"] = json!([{"type":"logical","mode":"and","rules":[{"domain_suffix":"example.test"},{"port":443,"invert":true}],"outbound":"blocked"}]);
    let result=doc(r,"function main(c){if(c.outbounds)throw Error('wrong format');c.rules.unshift('DOMAIN,override.test,DIRECT');return c;}").preview().unwrap();
    assert_eq!(
        target(&result.profile, "a.example.test", 80, None),
        "REJECT"
    );
    assert_eq!(
        target(&result.profile, "a.example.test", 443, None),
        "choice"
    );
    assert_eq!(target(&result.profile, "override.test", 80, None), "DIRECT");
}

#[test]
fn leading_dot_suffix_excludes_apex_in_routes_and_dns_policies() {
    let mut r = base();
    r["route"]["rules"] = json!([{"domain_suffix":".example.test","outbound":"blocked"}]);
    r["dns"] = json!({"servers":[{"tag":"main","type":"https","server":"1.1.1.1","detour":"edge"}],"final":"main","strategy":"ipv4_only","rules":[{"domain_suffix":".example.test","server":"main"}]});
    let result = doc(r, "").preview().unwrap();
    assert_eq!(target(&result.profile, "example.test", 443, None), "choice");
    assert_eq!(
        target(&result.profile, "a.example.test", 443, None),
        "REJECT"
    );
    assert_eq!(
        target(&result.profile, "b.a.example.test", 443, None),
        "REJECT"
    );
    assert_eq!(result.profile.dns.nameserver_policy[0].0, ".example.test");
}
#[test]
fn unsupported_or_malformed_semantics_are_never_dropped() {
    for rule in [
        json!({"process_name":"chrome","outbound":"edge"}),
        json!({"domain":"a.test","protocol":"tls","outbound":"edge"}),
        json!({"domain":"a.test","action":"sniff"}),
        json!({"domain":[],"outbound":"edge"}),
        json!({"port":65536,"outbound":"edge"}),
        json!({"port_range":"443:80","outbound":"edge"}),
        json!({"domain":"a.test","invert":"true","outbound":"edge"}),
        json!({"domain":"a.test","rule_set":"remote","outbound":"edge"}),
    ] {
        let mut r = base();
        r["route"]["rules"] = json!([rule]);
        assert!(doc(r, "").preview().is_err());
    }
    for field in ["detour", "multiplex", "tcp_fast_open", "domain_resolver"] {
        let mut r = base();
        r["outbounds"][0][field] = json!(true);
        assert!(doc(r, "").preview().is_err());
    }
    let mut r = base();
    r["outbounds"][0]["server_port"] = json!(65536);
    assert!(doc(r, "").preview().is_err());
}
#[test]
fn tls_security_fields_are_not_silently_ignored_or_enabled() {
    let mut r = base();
    r["outbounds"][0] = json!({"type":"trojan","tag":"edge","server":"example.test","server_port":443,"password":"test"});
    assert!(doc(r.clone(), "").preview().is_err());
    r["outbounds"][0]["tls"] =
        json!({"enabled":true,"server_name":"sni.example.test","alpn":["h2"]});
    let result = doc(r.clone(), "").preview().unwrap();
    assert_eq!(
        result.profile.proxies[0].sni.as_deref(),
        Some("sni.example.test")
    );
    r["outbounds"][0]["tls"]["certificate_path"] = json!("/private/cert");
    assert!(doc(r, "").preview().is_err());
}
#[test]
fn dns_servers_policies_and_ipv6_strategy_keep_explicit_proxy_paths() {
    let mut r = base();
    r["dns"] = json!({"servers":[{"tag":"main","type":"https","server":"1.1.1.1","detour":"edge"},{"tag":"other","type":"tls","server":"2606:4700:4700::1111","detour":"choice"}],"final":"main","strategy":"prefer_ipv4","rules":[{"domain_suffix":"example.test","server":"other"}]});
    let result = doc(r.clone(), "").preview().unwrap();
    let root: Value = serde_json::from_str(&result.json).unwrap();
    let (p, _, _, _) = full::compile(root, ".".as_ref(), None, None).unwrap();
    assert!(p.dns.ipv6);
    assert_eq!(
        p.dns.nameserver,
        ["https://1.1.1.1/dns-query#edge&proxy-only=true"]
    );
    assert!(p.dns.nameserver_policy[0].1[0].contains("#choice&proxy-only=true"));
    r["dns"]["servers"][0]["detour"] = json!("local");
    assert!(doc(r, "").preview().is_err());
}
#[test]
fn overlapping_dns_policies_are_rejected_instead_of_reordered() {
    let mut r = base();
    r["dns"] = json!({"servers":[{"tag":"one","address":"https://1.1.1.1/dns-query","detour":"edge"},{"tag":"two","address":"https://8.8.8.8/dns-query","detour":"choice"}],"final":"one","strategy":"ipv4_only","rules":[{"domain_suffix":"example.test","server":"one"},{"domain":"a.example.test","server":"two"}]});
    assert!(doc(r, "").preview().is_err());
}

#[test]
fn inline_rule_sets_preserve_single_rule_merge_and_multiple_rule_conjunction() {
    let mut r=base();
    r["route"]["rule_set"]=json!([
        {"type":"inline","tag":"single","rules":[{"domain":"inner.test","port":443}]},
        {"type":"inline","tag":"multi","rules":[{"domain":"one.test"},{"domain":"two.test"}]}
    ]);
    r["route"]["rules"]=json!([
        {"domain":"outer.test","rule_set":"single","port":80,"outbound":"blocked"},
        {"rule_set":"multi","port":8080,"outbound":"blocked"}
    ]);
    let p=doc(r.clone(),"").preview().unwrap().profile;
    for(host,port,want)in[("inner.test",80,"REJECT"),("outer.test",443,"REJECT"),("other.test",443,"choice"),("one.test",8080,"REJECT"),("two.test",80,"choice")]{assert_eq!(target(&p,host,port,None),want);}
    r["route"]["rules"]=json!([{"rule_set":["single","multi"],"invert":true,"outbound":"blocked"}]);
    let p=doc(r.clone(),"").preview().unwrap().profile;
    assert_eq!(target(&p,"one.test",80,None),"choice");
    assert_eq!(target(&p,"other.test",80,None),"REJECT");
    r["route"]["rule_set"][0]["rules"][0]["action"]=json!("reject");
    assert!(doc(r,"").preview().is_err());
}

#[test]
fn inline_rule_set_non_grouped_fields_remain_and_instead_of_becoming_or(){
    let mut r=base();
    r["route"]["rule_set"]=json!([{"tag":"tcp-only","rules":[{"network":"tcp"}]}]);
    r["route"]["rules"]=json!([{"network":"udp","rule_set":"tcp-only","outbound":"blocked"}]);
    let p=doc(r,"").preview().unwrap().profile;
    assert_eq!(target(&p,"example.test",443,None),"choice");
}

#[test]
fn different_rule_sets_never_union_their_partially_satisfied_groups(){
    let mut r=base();
    r["route"]["rule_set"]=json!([
        {"tag":"source","rules":[{"source_port":1234}]},
        {"tag":"destination","rules":[{"domain":"example.test"}]}
    ]);
    r["route"]["rules"]=json!([{"source_port":9999,"ip_cidr":"203.0.113.0/24","rule_set":["source","destination"],"outbound":"blocked"}]);
    let p=doc(r,"").preview().unwrap().profile;
    assert_eq!(target(&p,"example.test",443,None),"choice");
    assert_eq!(target(&p,"example.test",443,Some("203.0.113.1")),"REJECT");
}

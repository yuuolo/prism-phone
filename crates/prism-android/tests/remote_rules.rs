use base64::{engine::general_purpose::STANDARD, Engine};
use prism_android::{document::Document, full, remote_rules};
use prism_core::{
    common::Address,
    rules::Router,
    tunnel::{Metadata, Network},
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn root() -> Value {
    json!({"outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":9},{"type":"direct","tag":"local"},{"type":"block","tag":"blocked"}],"route":{"final":"edge","rule_set":[{"type":"remote","tag":"remote","format":"source","url":"https://example.test/rules.json?token=fixture","download_detour":"local"}],"rules":[{"domain":"outer.test","port":443,"rule_set":"remote","outbound":"blocked"}]}})
}
fn doc(root: Value, script: &str) -> Document {
    Document {
        version: 1,
        name: "remote fixture".into(),
        source: root.to_string(),
        script: script.into(),
    }
}
fn bytes(plan: &full::Plan, body: &[u8]) -> BTreeMap<String, String> {
    BTreeMap::from([(plan.requests[0].key.clone(), STANDARD.encode(body))])
}
fn resolve(root: Value, source: Value, script: &str) -> Value {
    let d = doc(root, script);
    let p = full::plan(&d).unwrap();
    assert_eq!(p.phase, "singbox-source");
    let cache = bytes(&p, source.to_string().as_bytes());
    let resolved = remote_rules::resolve(&p.document, &cache).unwrap();
    assert_eq!(resolved.phase, "clash");
    assert!(resolved.requests.is_empty());
    full::resolve(resolved.document, &BTreeMap::new()).unwrap()
}
fn target(root: &Value, host: &str, port: u16) -> String {
    let (p, _, _, _) = full::compile(root.clone(), ".".as_ref(), None, None).unwrap();
    let (router, warnings) = Router::build(&p.rules, ".".as_ref(), &Default::default());
    assert!(warnings.is_empty());
    let meta = Metadata::new(
        Network::Tcp,
        "Tun",
        "172.19.0.1:1234".parse().unwrap(),
        Address::new(host, port),
        None,
    );
    router.test(&meta, None).target
}
#[test]
fn remote_single_and_multi_rule_shapes_keep_real_router_semantics_before_script() {
    let single = resolve(
        root(),
        json!({"version":1,"rules":[{"domain":"inner.test"}]}),
        "function main(c){c.rules.unshift('DOMAIN,script.test,DIRECT');return c;}",
    );
    for (host, port, want) in [
        ("inner.test", 443, "REJECT"),
        ("outer.test", 443, "REJECT"),
        ("inner.test", 80, "edge"),
        ("script.test", 443, "DIRECT"),
    ] {
        assert_eq!(target(&single, host, port), want);
    }
    assert_eq!(
        single["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r.as_str() == Some("DOMAIN,script.test,DIRECT"))
            .count(),
        1
    );
    let multi = resolve(
        root(),
        json!({"version":5,"rules":[{"domain":"inner.test"},{"domain":"other.test"}]}),
        "",
    );
    assert_eq!(target(&multi, "inner.test", 443), "edge");
    assert_eq!(target(&multi, "outer.test", 443), "edge");
    let mut r = root();
    r["route"]["rules"][0] = json!({"network":"udp","rule_set":"remote","outbound":"blocked"});
    let result = resolve(r, json!({"version":3,"rules":[{"network":"tcp"}]}), "");
    assert_eq!(target(&result, "any.test", 443), "edge");
}
#[test]
fn declaration_plan_never_runs_script_or_becomes_a_runnable_placeholder() {
    let d = doc(root(), "throw Error('do not execute before sources');");
    let plan = full::plan(&d).unwrap();
    assert_eq!(plan.requests[0].name, "remote");
    assert_eq!(plan.requests[0].proxy, "DIRECT");
    assert_eq!(plan.requests[0].interval, 86400);
    assert!(d.preview().is_err());
    assert!(full::resolve(plan.document.clone(), &BTreeMap::new()).is_err());
    let cache = bytes(&plan, br#"{"version":1,"rules":[{"domain":"inner.test"}]}"#);
    assert!(remote_rules::resolve(&plan.document, &cache).is_err());
}
#[test]
fn cache_identity_includes_source_and_download_policy_and_rejects_missing_or_extra_entries() {
    let d = doc(root(), "");
    let p = full::plan(&d).unwrap();
    let cache = bytes(&p, br#"{"version":1,"rules":[{"domain":"inner.test"}]}"#);
    assert!(remote_rules::resolve(&p.document, &BTreeMap::new()).is_err());
    let mut extra = cache.clone();
    extra.insert("unrelated".into(), STANDARD.encode(b"{}"));
    assert!(remote_rules::resolve(&p.document, &extra).is_err());
    for (key, value) in [
        ("url", json!("https://other.test/rules.json")),
        ("download_detour", json!("edge")),
        ("update_interval", json!("2h")),
    ] {
        let mut r = root();
        r["route"]["rule_set"][0][key] = value;
        let other = full::plan(&doc(r, "")).unwrap();
        assert_ne!(p.requests[0].key, other.requests[0].key);
        assert!(remote_rules::resolve(&other.document, &cache).is_err());
    }
}
#[test]
fn unsupported_or_corrupt_sources_fail_before_a_script_can_remove_them() {
    let p = full::plan(&doc(
        root(),
        "function main(c){c.rules=['MATCH,DIRECT'];return c;}",
    ))
    .unwrap();
    for body in [
        br#"{"version":1,"version":2,"rules":[{"domain":"a.test"}]}"#.as_slice(),
        br#"{"version":6,"rules":[{"domain":"a.test"}]}"#,
        br#"{"version":1,"rules":[]}"#,
        br#"{"version":1,"rules":[{"process_name":"secret-fixture"}]}"#,
        br#"{"version":1,"rules":[{"domain":"a.test","action":"route","outbound":"edge"}]}"#,
        b"not-json",
        b"\xff\xfe",
    ] {
        let error = remote_rules::resolve(&p.document, &bytes(&p, body))
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("secret-fixture"));
    }
    let oversized = vec![b' '; full::MAX_PROVIDER + 1];
    assert!(remote_rules::resolve(&p.document, &bytes(&p, &oversized)).is_err());
}
#[test]
fn explicit_transport_and_supported_formats_are_required_before_any_download() {
    for (key, value) in [
        ("format", json!("binary")),
        ("url", json!("http://example.test/rules.json")),
        ("download_detour", json!("missing")),
        ("initial_path", json!("/private/path")),
    ] {
        let mut r = root();
        r["route"]["rule_set"][0][key] = value;
        assert!(full::plan(&doc(r, "")).is_err());
    }
    let mut r = root();
    r["route"]["rule_set"][0]
        .as_object_mut()
        .unwrap()
        .remove("download_detour");
    assert_eq!(
        full::plan(&doc(r.clone(), "")).unwrap().requests[0].proxy,
        "edge"
    );
    r["route"]["final"] = json!("local");
    assert_eq!(
        full::plan(&doc(r.clone(), "")).unwrap().requests[0].proxy,
        "DIRECT"
    );
    r["route"].as_object_mut().unwrap().remove("final");
    assert!(full::plan(&doc(r, "")).is_err());
    let mut r = root();
    r["outbounds"][1]["bind_interface"] = json!("special");
    assert!(full::plan(&doc(r, "")).is_err());
    let mut r = root();
    let duplicate = r["outbounds"][1].clone();
    r["outbounds"].as_array_mut().unwrap().push(duplicate);
    assert!(full::plan(&doc(r, "")).is_err());
}
#[test]
fn embedded_http_client_headers_and_composite_intervals_use_existing_provider_limits() {
    let mut r = root();
    let spec = &mut r["route"]["rule_set"][0];
    spec.as_object_mut().unwrap().remove("download_detour");
    spec["http_client"] =
        json!({"detour":"edge","version":1,"headers":{"Authorization":"Bearer test-only"}});
    spec["update_interval"] = json!("1h30m");
    let p = full::plan(&doc(r.clone(), "")).unwrap();
    assert_eq!(p.requests[0].interval, 5400);
    assert_eq!(p.requests[0].proxy, "edge");
    assert_eq!(p.requests[0].headers["authorization"], ["Bearer test-only"]);
    let mut no_fallback = r.clone();
    no_fallback["route"]["rule_set"][0]["http_client"]
        .as_object_mut()
        .unwrap()
        .remove("version");
    no_fallback["route"]["rule_set"][0]["http_client"]["disable_version_fallback"] = json!(true);
    assert!(full::plan(&doc(no_fallback, "")).is_err());
    for value in [
        "",
        "0s",
        "10s",
        "1.5h",
        "-1h",
        "18446744073709551615d",
        "31d",
    ] {
        r["route"]["rule_set"][0]["update_interval"] = json!(value);
        assert!(full::plan(&doc(r.clone(), "")).is_err());
    }
    r["route"]["rule_set"][0]["update_interval"] = json!("1d");
    r["route"]["rule_set"][0]["http_client"]["headers"] = json!({"Host":"other.test"});
    assert!(full::plan(&doc(r, "")).is_err());
}

#[test]
fn script_generated_clash_providers_are_a_separate_second_stage() {
    let script="function main(c){c['rule-providers']={followup:{type:'file',path:'../../never-read',behavior:'domain'}};c.rules.unshift('RULE-SET,followup,REJECT');return c;}";
    let p = full::plan(&doc(root(), script)).unwrap();
    let resolved = remote_rules::resolve(
        &p.document,
        &bytes(&p, br#"{"version":1,"rules":[{"domain":"inner.test"}]}"#),
    )
    .unwrap();
    assert_eq!(resolved.phase, "clash");
    assert_eq!(resolved.requests.len(), 1);
    assert_eq!(resolved.requests[0].kind, "file");
    assert_ne!(p.requests[0].key, resolved.requests[0].key);
    let cache = BTreeMap::from([(
        resolved.requests[0].key.clone(),
        STANDARD.encode(b"payload: ['+.ads.test']"),
    )]);
    assert!(full::resolve(resolved.document, &cache).is_ok());
    let excessive=full::plan(&doc(root(),"function main(c){c['rule-providers']={};for(var i=0;i<32;i++)c['rule-providers']['p'+i]={type:'file',path:'file'+i,behavior:'domain'};return c;}")).unwrap();
    assert!(remote_rules::resolve(
        &excessive.document,
        &bytes(
            &excessive,
            br#"{"version":1,"rules":[{"domain":"inner.test"}]}"#
        )
    )
    .is_err());
}

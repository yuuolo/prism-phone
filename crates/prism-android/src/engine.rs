use crate::profile::{self, Session};
use jni::{
    objects::{JClass, JObject, JString, JValue},
    sys::{jint, jstring},
    JNIEnv,
};
use prism_core::{
    hub::{Hub, Source},
    net,
};
use serde_json::{json, Value};
use std::{
    io,
    os::fd::FromRawFd,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::mpsc as channel};
use tokio_util::sync::CancellationToken;

struct Running {
    full_mode: bool,
    live: Arc<tokio::sync::Mutex<LiveConfiguration>>,
    revision: Arc<AtomicU64>,
    base_home: PathBuf,
    geo_snapshot: Option<crate::geodata::Snapshot>,
    cancel: CancellationToken,
    join: std::thread::JoinHandle<()>,
    hub: Arc<Hub>,
    handle: Handle,
    alive: Arc<AtomicBool>,
    changes: channel::Sender<()>,
    network_rebuilds: Arc<AtomicU64>,
    recovery: Arc<Mutex<crate::recovery::Report>>,
    started: Instant,
    session_id: u64,
    node_name: String,
    node_id: String,
    direct_rules: usize,
    active_rules: usize,
    default_target: String,
    automatic: Option<crate::automatic::Plan>,
    geo_valid: Arc<AtomicBool>,
    ads_enabled: bool,
    chain: Option<crate::chain::Plan>,
    local_proxy: Arc<tokio::sync::Mutex<Option<crate::local_proxy::LocalProxy>>>,
    can_lan: Arc<dyn Fn() -> bool + Send + Sync>,
    proxy_notify: Arc<dyn Fn(bool, bool, u16) + Send + Sync>,
    loopback_node_ports: Vec<u16>,
}
struct LiveConfiguration {
    raw: String,
    full: bool,
    geo_used: bool,
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_providerDownload(mut env:JNIEnv,_:JClass,raw:JString)->jstring {
    ffi(&mut env,|env| {
        let result=(||->anyhow::Result<Value>{
            let raw=input(env,&raw).map_err(|_|anyhow::anyhow!("provider 请求无效"))?;
            anyhow::ensure!(raw.len()<=32768,"provider 请求过大");
            let request:Value=serde_json::from_str(&raw)?;
            let (core,handle,cancel,session,revision)={
                let slot=ENGINE.lock().unwrap_or_else(|p|p.into_inner());
                let r=slot.as_ref().filter(|r|r.alive.load(Ordering::Acquire)).ok_or_else(||anyhow::anyhow!("指定代理下载须先连接已有配置"))?;
                anyhow::ensure!(request["sessionId"].as_str()==Some(r.session_id.to_string().as_str())&&request["revision"].as_str()==Some(r.revision.load(Ordering::Acquire).to_string().as_str()),"下载会话或配置已变化");
                (r.hub.core(),r.handle.clone(),r.cancel.clone(),r.session_id,r.revision.load(Ordering::Acquire))
            };
            let timeout=request["timeoutMs"].as_u64().filter(|n|*n>0&&*n<=15000).ok_or_else(||anyhow::anyhow!("下载时限无效"))?;
            let response=handle.block_on(async {tokio::select!{
                _=cancel.cancelled()=>Err(anyhow::anyhow!("下载已取消")),
                value=tokio::time::timeout(Duration::from_millis(timeout),crate::provider_download::hop(core.tunnel.reg.clone(),&request))=>value.map_err(|_|anyhow::anyhow!("provider 下载超时"))?
            }})?;
            let slot=ENGINE.lock().unwrap_or_else(|p|p.into_inner());
            anyhow::ensure!(slot.as_ref().is_some_and(|r|r.session_id==session&&r.alive.load(Ordering::Acquire)&&r.revision.load(Ordering::Acquire)==revision),"下载会话或配置已变化");
            Ok(response)
        })();
        // Underlying HTTP/TLS errors can contain private URLs; do not expose them.
        result.unwrap_or_else(|_|json!({"error":"指定代理下载失败；请确认已连接、代理名称、出口、证书及网络；未回退直连"}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_testGroup(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let result = (|| -> anyhow::Result<Value> {
            let raw = input(env, &raw).map_err(|_| anyhow::anyhow!("检测请求无效"))?;
            anyhow::ensure!(raw.len() <= 4096, "检测请求过大");
            let request: Value =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("检测请求无效"))?;
            let (hub, handle, cancel, session, revision) = {
                let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
                let r = slot
                    .as_ref()
                    .filter(|r| r.alive.load(Ordering::Acquire))
                    .ok_or_else(|| anyhow::anyhow!("请先连接"))?;
                anyhow::ensure!(
                    request["sessionId"].as_str() == Some(r.session_id.to_string().as_str())
                        && request["revision"].as_str()
                            == Some(r.revision.load(Ordering::Acquire).to_string().as_str()),
                    "运行配置已变化，请刷新"
                );
                (
                    r.hub.clone(),
                    r.handle.clone(),
                    r.cancel.clone(),
                    r.session_id,
                    r.revision.load(Ordering::Acquire),
                )
            };
            let core = hub.core();
            let out = core
                .tunnel
                .reg
                .get(request["group"].as_str().unwrap_or(""))
                .ok_or_else(|| anyhow::anyhow!("代理组不存在"))?;
            let group = out
                .as_group()
                .ok_or_else(|| anyhow::anyhow!("目标不是代理组"))?;
            let complete=handle.block_on(async {tokio::select!{_ = cancel.cancelled()=>false,r=tokio::time::timeout(Duration::from_secs(20),group.health_check())=>r.is_ok()}});
            let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
            anyhow::ensure!(
                slot.as_ref().is_some_and(|r| r.session_id == session
                    && r.alive.load(Ordering::Acquire)
                    && r.revision.load(Ordering::Acquire) == revision),
                "会话或配置已变化，请重新读取检测结果"
            );
            Ok(json!({"ok":true,"complete":complete}))
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_runtimeControl(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let result = (|| -> anyhow::Result<Value> {
            let raw = input(env, &raw).map_err(|_| anyhow::anyhow!("无法读取运行配置请求"))?;
            anyhow::ensure!(raw.len() <= 24 * 1024 * 1024, "运行配置请求过大");
            let request: Value =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("运行配置请求无效"))?;
            let mut slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
            let r = slot
                .as_mut()
                .filter(|r| r.alive.load(Ordering::Acquire))
                .ok_or_else(|| anyhow::anyhow!("内核未运行"))?;
            if let Some(session) = request["sessionId"].as_str() {
                anyhow::ensure!(
                    session == r.session_id.to_string(),
                    "VPN 会话已变化，请刷新"
                );
            }
            let action = request["action"].as_str().unwrap_or("");
            let handle = r.handle.clone();
            let live = r.live.clone();
            let mut current = handle.block_on(live.lock());
            if action != "groups" {
                anyhow::ensure!(
                    request["sessionId"].as_str() == Some(r.session_id.to_string().as_str()),
                    "缺少当前会话标识"
                );
                anyhow::ensure!(
                    request["revision"].as_str()
                        == Some(r.revision.load(Ordering::Acquire).to_string().as_str()),
                    "运行配置已变化，请刷新后重试"
                );
            }
            match action {
                "groups" => {
                    let c = r.hub.core();
                    let groups:Vec<_>=c.tunnel.reg.order.iter().filter_map(|name|{
                        let o=c.tunnel.reg.get(name)?;let g=o.as_group()?;
                        let quality:serde_json::Map<String,Value>=g.members().iter().map(|n|(n.clone(),json!({"history":c.tunnel.reg.delays.history(n),"knownAlive":c.tunnel.reg.delays.known_alive(n)}))).collect();
                    Some(json!({"name":name,"type":g.cfg.kind.clash_type(),"selected":g.now(),"members":g.members(),"url":g.cfg.url,"interval":g.cfg.interval,"tolerance":g.cfg.tolerance,"quality":quality}))
                    }).collect();
                    Ok(
                        json!({"sessionId":r.session_id.to_string(),"revision":r.revision.load(Ordering::Acquire).to_string(),"mode":c.tunnel.mode().as_str(),"groups":groups}),
                    )
                }
                "mode" => {
                    let mode =
                        prism_core::config::Mode::parse(request["mode"].as_str().unwrap_or(""))
                            .ok_or_else(|| anyhow::anyhow!("路由模式无效"))?;
                    let mut doc: serde_yaml::Value = serde_yaml::from_str(&current.raw)?;
                    doc["mode"] = mode.as_str().into();
                    let raw = if current.full {
                        serde_json::to_string(&doc)?
                    } else {
                        serde_yaml::to_string(&doc)?
                    };
                    *r.hub.core().tunnel.mode.write().unwrap() = mode;
                    current.raw = raw;
                    let revision = r.revision.fetch_add(1, Ordering::AcqRel) + 1;
                    Ok(json!({"ok":true,"revision":revision.to_string()}))
                }
                "select" => {
                    let c = r.hub.core();
                    let name = request["group"].as_str().unwrap_or("");
                    let member = request["member"].as_str().unwrap_or("");
                    let out = c
                        .tunnel
                        .reg
                        .get(name)
                        .ok_or_else(|| anyhow::anyhow!("代理组不存在"))?;
                    let group = out
                        .as_group()
                        .ok_or_else(|| anyhow::anyhow!("目标不是代理组"))?;
                    group
                        .select(member)
                        .map_err(|_| anyhow::anyhow!("该组不支持选择或成员已移除"))?;
                    let revision = r.revision.fetch_add(1, Ordering::AcqRel) + 1;
                    Ok(json!({"ok":true,"revision":revision.to_string()}))
                }
                "applyFull" => {
                    let session = &request["session"];
                    let geo = serde_json::to_value(&r.geo_snapshot)?;
                    anyhow::ensure!(session["geodata"] == geo, "地区数据快照已变化，请先重连");
                    let ads: Option<crate::adblock::Config> =
                        serde_json::from_value(session["adblock"].clone())
                            .map_err(|_| anyhow::anyhow!("广告配置无效"))?;
                    let (p, raw, home, used) = crate::full::compile(
                        session["fullConfig"].clone(),
                        &r.base_home,
                        r.geo_snapshot.as_ref(),
                        ads.as_ref(),
                    )?;
                    anyhow::ensure!(&home == r.hub.home(), "地区数据目录变化，请先重连");
                    let ports = crate::full::loopback_ports(&p);
                    if let Some(proxy) = handle.block_on(r.local_proxy.lock()).as_ref() {
                        anyhow::ensure!(
                            !proxy.status()["port"]
                                .as_u64()
                                .is_some_and(|port| ports.contains(&(port as u16))),
                            "请先停止与新节点端口冲突的本机代理"
                        );
                    }
                    let count = p.rules.len().saturating_sub(1);
                    let direct = p
                        .rules
                        .iter()
                        .filter(|v| v.kind != "MATCH" && v.target == "DIRECT")
                        .count();
                    let last = p.rules.last().map(|v| v.target.clone()).unwrap_or_default();
                    handle.block_on(async {
                        tokio::select! {biased;
                            _=r.cancel.cancelled()=>anyhow::bail!("VPN 已断开"),
                            result=tokio::time::timeout(Duration::from_secs(8),r.hub.reload_checked(p,false))=>result.map_err(|_|anyhow::anyhow!("配置重载超时，原配置保留"))?.map_err(|_|anyhow::anyhow!("配置未能完整构建，原配置保留")),
                        }
                    })?;
                    current.raw = raw;
                    current.full = true;
                    current.geo_used = used;
                    r.full_mode = true;
                    r.automatic = None;
                    r.chain = None;
                    r.node_id = "full-config".into();
                    r.node_name = session["fullName"]
                        .as_str()
                        .unwrap_or("完整配置")
                        .chars()
                        .take(128)
                        .collect();
                    r.active_rules = count;
                    r.direct_rules = direct;
                    r.default_target = last;
                    r.loopback_node_ports = ports;
                    r.ads_enabled = ads.as_ref().is_some_and(|a| a.enabled);
                    r.geo_valid.store(true, Ordering::Release);
                    let revision = r.revision.fetch_add(1, Ordering::AcqRel) + 1;
                    Ok(json!({"ok":true,"revision":revision.to_string()}))
                }
                _ => anyhow::bail!("运行操作不受支持"),
            }
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
static ENGINE: Mutex<Option<Running>> = Mutex::new(None);
fn current_node_name(r: &Running) -> String {
    if r.automatic
        .as_ref()
        .is_some_and(|p| p.policy == crate::automatic::Policy::LoadBalance)
    {
        return "按目标负载均衡".into();
    }
    if let Some(chain) = &r.chain {
        return chain
            .hops
            .last()
            .map(|h| h.node.name.clone())
            .unwrap_or_default();
    }
    r.automatic
        .as_ref()
        .and_then(|p| {
            let current = r
                .hub
                .core()
                .tunnel
                .reg
                .get(crate::automatic::GROUP)
                .and_then(|g| g.as_group().map(|g| g.now()))?;
            p.candidates
                .iter()
                .find(|c| crate::automatic::name(&c.id) == current)
                .map(|c| c.node.name.clone())
        })
        .unwrap_or_else(|| r.node_name.clone())
}
fn node_labels(r: &Running) -> std::collections::HashMap<String, String> {
    let mut labels = std::collections::HashMap::new();
    if let Some(chain) = &r.chain {
        labels.insert("手机节点".into(), "链式代理".into());
        for hop in &chain.hops {
            labels.insert(crate::chain::name(&hop.id), hop.node.name.clone());
        }
    }
    if let Some(plan) = &r.automatic {
        labels.insert(
            "手机节点".into(),
            match plan.policy {
                crate::automatic::Policy::UrlTest => "自动优选",
                crate::automatic::Policy::Fallback => "故障转移",
                crate::automatic::Policy::LoadBalance => "按目标负载均衡",
            }
            .into(),
        );
        for c in &plan.candidates {
            labels.insert(crate::automatic::name(&c.id), c.node.name.clone());
        }
    }
    labels
}
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_documentControl(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let result = (|| -> anyhow::Result<Value> {
            let raw = input(env, &raw).map_err(|_| anyhow::anyhow!("无法读取配置请求"))?;
            anyhow::ensure!(raw.len() <= 32 * 1024 * 1024, "配置请求过大");
            let v: Value =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("配置请求无效"))?;
            match v["action"].as_str() {
                Some("fromNodes") => {
                    let mut nodes: Vec<prism_core::config::ProxyConfig> =
                        serde_json::from_value(v["nodes"].clone())
                            .map_err(|_| anyhow::anyhow!("节点格式无效"))?;
                    anyhow::ensure!(
                        !nodes.is_empty()
                            && nodes.len() <= 4096
                            && nodes.iter().all(crate::profile::supported),
                        "请先导入已支持的节点"
                    );
                    let mut names: std::collections::HashSet<String> =
                        ["DIRECT", "REJECT", "GLOBAL", "选择", "自动优选"]
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                    for (i, node) in nodes.iter_mut().enumerate() {
                        let base = if node.name.is_empty() {
                            format!("节点 {}", i + 1)
                        } else {
                            node.name.clone()
                        };
                        node.name = base.clone();
                        let mut suffix = 1;
                        while !names.insert(node.name.clone()) {
                            node.name = format!("{base} · {}.{suffix}", i + 1);
                            suffix += 1;
                        }
                    }
                    let members: Vec<_> = nodes.iter().map(|n| n.name.clone()).collect();
                    let proxies: Vec<_> = nodes
                        .iter()
                        .map(|node| {
                            let mut value = prism_core::config::clash::emit_proxy(node);
                            // Legacy nodes did not interpret an absent UDP switch as a ban.
                            if !node.block_udp { value.as_mapping_mut().unwrap().remove(serde_yaml::Value::String("udp".into())); }
                            value
                        })
                        .collect();
                    let mut select = vec!["自动优选".to_owned()];
                    select.extend(members.clone());
                    select.push("DIRECT".into());
                    Ok(
                        json!({"source":serde_yaml::to_string(&json!({"proxies":proxies,"proxy-groups":[{"name":"自动优选","type":"url-test","proxies":members,"url":prism_core::config::DEFAULT_TEST_URL,"interval":300,"tolerance":50},{"name":"选择","type":"select","proxies":select}],"rules":["MATCH,选择"]}))?}),
                    )
                }
                Some("plan") => {
                    let d: crate::document::Document =
                        serde_json::from_value(v["document"].clone())
                            .map_err(|_| anyhow::anyhow!("配置文档无效"))?;
                    Ok(serde_json::to_value(crate::full::plan(&d)?)?)
                }
                Some("resolveSources")=>{
                    let contents:std::collections::BTreeMap<String,String>=serde_json::from_value(v["contents"].clone()).map_err(|_|anyhow::anyhow!("远程规则集缓存无效"))?;
                    Ok(serde_json::to_value(crate::remote_rules::resolve(&v["document"],&contents)?)?)
                }
                Some("prepare") => {
                    let contents: std::collections::BTreeMap<String, String> =
                        serde_json::from_value(v["contents"].clone())
                            .map_err(|_| anyhow::anyhow!("provider 快照无效"))?;
                    let root = crate::full::resolve(v["document"].clone(), &contents)?;
                    let geo: Option<crate::geodata::Snapshot> =
                        serde_json::from_value(v["geodata"].clone())
                            .map_err(|_| anyhow::anyhow!("地区数据配置无效"))?;
                    let ads: Option<crate::adblock::Config> =
                        serde_json::from_value(v["adblock"].clone())
                            .map_err(|_| anyhow::anyhow!("广告配置无效"))?;
                    let (p, _, _, _) = crate::full::compile(
                        root.clone(),
                        std::path::Path::new(
                            v["home"]
                                .as_str()
                                .ok_or_else(|| anyhow::anyhow!("缺少应用目录"))?,
                        ),
                        geo.as_ref(),
                        ads.as_ref(),
                    )?;
                    Ok(
                        json!({"snapshot":root,"digest":crate::full::digest(&root),"nodes":crate::full::nodes(&p).count(),"groups":p.groups.len(),"rules":p.rules.len(),"packages":crate::full::packages(&p),"needsApps":!crate::full::app_rules(&p).is_empty()}),
                    )
                }
                _ => anyhow::bail!("配置操作无效"),
            }
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_validateDns(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let result = (|| -> anyhow::Result<Value> {
            let raw = input(env, &raw).map_err(|_| anyhow::anyhow!("无法读取 DNS 配置"))?;
            anyhow::ensure!(raw.len() <= 64 * 1024, "DNS 配置超过 64 KiB");
            let cfg: crate::dns::Config = serde_json::from_str(&raw)
                .map_err(|_| anyhow::anyhow!("DNS 配置字段或格式无效"))?;
            cfg.validate()?;
            Ok(json!({"ok":true}))
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_validateChain(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let result = (|| -> anyhow::Result<Value> {
            let raw = input(env, &raw).map_err(|_| anyhow::anyhow!("链式配置无效"))?;
            anyhow::ensure!(raw.len() <= 128 * 1024, "链式配置过长");
            let chain: crate::chain::Plan =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("链式配置格式无效"))?;
            chain.validate()?;
            Ok(json!({"ok":true,"udpPossible":chain.udp_possible()}))
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_resetAdStats(
    mut env: JNIEnv,
    _: JClass,
    session: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(session) = input(env, &session) else {
            return json!({"error":"会话参数无效"});
        };
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(r) = slot
            .as_ref()
            .filter(|r| r.alive.load(Ordering::Acquire) && r.session_id.to_string() == session)
        else {
            return json!({"error":"VPN 会话已变化，请刷新后重试"});
        };
        r.hub
            .core()
            .tunnel
            .stats
            .ads_blocked
            .store(0, Ordering::Relaxed);
        json!({"ok":true})
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_geodata(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"地区数据参数无效"});
        };
        let result = (|| -> anyhow::Result<Value> {
            anyhow::ensure!(raw.len() <= 32768, "地区数据参数过长");
            let request: Value = serde_json::from_str(&raw)?;
            let snapshot: crate::geodata::Snapshot =
                serde_json::from_value(request["snapshot"].clone())
                    .map_err(|_| anyhow::anyhow!("地区数据快照格式无效"))?;
            let home = PathBuf::from(
                request["home"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("无法读取地区数据目录"))?,
            );
            let info = snapshot.inspect(&home)?;
            if !request["routing"].is_null() {
                let routing: crate::routing::Routing =
                    serde_json::from_value(request["routing"].clone())
                        .map_err(|_| anyhow::anyhow!("地区规则格式无效"))?;
                routing.compile()?;
                snapshot.validate_rules(&home, &routing)?;
            }
            Ok(info)
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_routing(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"规则参数无效"});
        };
        let result = (|| -> anyhow::Result<Value> {
            anyhow::ensure!(raw.len() <= 256 * 1024, "规则参数过长");
            let request: Value = serde_json::from_str(&raw)?;
            match request["action"].as_str() {
                Some("validate") => {
                    let routing: crate::routing::Routing =
                        serde_json::from_value(request["routing"].clone())
                            .map_err(|_| anyhow::anyhow!("规则配置格式无效"))?;
                    let count = routing.compile()?.len() - 1;
                    let snapshot: Option<crate::geodata::Snapshot> =
                        serde_json::from_value(request["geodata"].clone())
                            .map_err(|_| anyhow::anyhow!("地区数据快照格式无效"))?;
                    let home = PathBuf::from(request["home"].as_str().unwrap_or_default());
                    let ads: Option<crate::adblock::Config> =
                        serde_json::from_value(request["adblock"].clone())
                            .map_err(|_| anyhow::anyhow!("广告拦截配置格式无效"))?;
                    crate::geodata::validate_policy(
                        &home,
                        snapshot.as_ref(),
                        Some(&routing),
                        ads.as_ref(),
                    )?;
                    Ok(json!({"ok":true,"activeRules":count}))
                }
                Some("import") => Ok(
                    json!({"rules":crate::routing::Routing::import(request["text"].as_str().unwrap_or_default())?}),
                ),
                _ => anyhow::bail!("不支持的规则操作"),
            }
        })();
        result.unwrap_or_else(|e| json!({"error":e.to_string()}))
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_proxyControl(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        use crate::local_proxy::{LocalProxy, Request, Scope};
        let Ok(request) = input(env, &raw).and_then(|s| Request::parse(&s).map_err(|_| ())) else {
            return json!({"error":"代理参数无效，端口须为 0 或 1024–65535"});
        };
        let snapshot = {
            let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
            let Some(r) = slot.as_ref().filter(|r| r.alive.load(Ordering::Acquire)) else {
                return if matches!(request, Request::Status {}) {
                    json!({"running":false,"vpnRunning":false})
                } else {
                    json!({"error":"请先连接 VPN"})
                };
            };
            if request
                .session()
                .is_some_and(|s| s != r.session_id.to_string())
            {
                return json!({"error":"VPN 会话已变化，请刷新"});
            }
            if matches!(
                request,
                Request::Start {
                    scope: Scope::Lan,
                    ..
                }
            ) && !(r.can_lan)()
            {
                return json!({"error":"局域网访问权限未授予"});
            }
            if matches!(request,Request::Start{port,..} if port!=0 && r.loopback_node_ports.contains(&port))
            {
                return json!({"error":"监听端口会回连到所选本机节点，请更换端口"});
            }
            (
                r.hub.clone(),
                r.handle.clone(),
                r.cancel.clone(),
                r.local_proxy.clone(),
                r.session_id,
                r.proxy_notify.clone(),
                r.loopback_node_ports.clone(),
            )
        };
        let (hub, handle, root, manager, session, notify, forbidden) = snapshot;
        let (tx, rx) = mpsc::channel();
        handle.spawn(async move {
            let mut slot = manager.lock().await;
            if slot.as_ref().is_some_and(|p| !p.alive()) {
                if let Some(p) = slot.take() {
                    p.stop().await;
                }
            }
            let mut error = None;
            match request {
                Request::Status {} => {}
                Request::Stop { .. } => {
                    if let Some(p) = slot.take() {
                        p.stop().await;
                    }
                }
                Request::Start { port, scope, .. } => {
                    if slot.is_some() {
                        error = Some("代理服务已运行，请先停止");
                    } else {
                        match LocalProxy::start(hub, &root, port, scope).await {
                            Ok(p) if forbidden.contains(&p.address.port()) => {
                                p.stop().await;
                                error = Some("监听端口会回连到所选本机节点，请更换端口");
                            }
                            Ok(p) => *slot = Some(p),
                            Err(_) => error = Some("监听失败：端口冲突、系统拒绝绑定或 VPN 已停止"),
                        }
                    }
                }
            }
            let mut result = slot
                .as_ref()
                .map(|p| p.status())
                .unwrap_or_else(|| json!({"running":false}));
            result["vpnRunning"] = json!(!root.is_cancelled());
            result["sessionId"] = json!(session.to_string());
            if let Some(error) = error {
                result["error"] = json!(error);
            }
            if let Some(p) = slot.as_ref().filter(|p| p.alive()) {
                notify(true, p.scope == Scope::Lan, p.address.port());
            } else {
                notify(false, false, 0);
            }
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| json!({"error":"代理控制超时，请刷新状态"}));
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        if slot
            .as_ref()
            .is_some_and(|r| r.session_id == session && r.alive.load(Ordering::Acquire))
        {
            result
        } else {
            json!({"error":"VPN 会话已结束，代理服务已停止"})
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_diagnose(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(request) =
            input(env, &raw).and_then(|s| crate::diagnostics::Request::parse(&s).map_err(|_| ()))
        else {
            return json!({"error":"请输入有效域名/IPv4 和端口；当前不支持 IPv6 目标","stage":"input"});
        };
        let Some((hub, handle, session, node_name, labels, chain_path)) = ENGINE
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .filter(|r| r.alive.load(Ordering::Acquire))
            .map(|r| {
                (
                    r.hub.clone(),
                    r.handle.clone(),
                    r.session_id,
                    current_node_name(r),
                    node_labels(r),
                    r.chain.as_ref().map(|p| {
                        p.hops
                            .iter()
                            .map(|h| h.node.name.clone())
                            .collect::<Vec<_>>()
                            .join(" → ")
                    }),
                )
            })
        else {
            return json!({"error":"请先连接 VPN","stage":"session"});
        };
        let dns = matches!(request, crate::diagnostics::Request::Dns { .. });
        let (tx, rx) = mpsc::channel();
        handle.spawn(async move {
            let core = hub.core();
            let mut result = crate::diagnostics::run(&core, request).await;
            result["sessionId"] = json!(session.to_string());
            result["nodeName"] = json!(node_name);
            if let Some(chains) = result.get("chains").and_then(|v| v.as_array()).cloned() {
                result["chainIds"] = json!(chains.clone());
                result["chains"] = json!(chains
                    .iter()
                    .map(|v| v
                        .as_str()
                        .map(|s| labels.get(s).cloned().unwrap_or_else(|| s.to_owned()))
                        .unwrap_or_default())
                    .collect::<Vec<_>>());
            }
            if dns {
                result["path"] = json!(chain_path
                    .map(|path| format!("链式代理 {path} → 加密 DoH（可能命中内核缓存）"))
                    .unwrap_or_else(|| "当前代理出口 → 加密 DoH（可能命中内核缓存）".into()));
            }
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(Duration::from_secs(9))
            .unwrap_or_else(|_| json!({"error":"检测已取消或超时","stage":"timeout"}));
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        if slot
            .as_ref()
            .is_some_and(|r| r.session_id == session && r.alive.load(Ordering::Acquire))
        {
            result
        } else {
            json!({"error":"VPN 会话已变化，请重新检测","stage":"session"})
        }
    })
}
fn traffic_snapshot(hub: &Hub, node_id: &str, session_id: u64) -> Value {
    let stats = hub.core().tunnel.stats.clone();
    let buckets: Vec<_> = stats
        .traffic
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|((node, policy), counts)| (node.clone(), policy.clone(), counts.clone()))
        .collect();
    let buckets: Vec<_> = buckets.into_iter().map(|(node, policy, counts)| json!({
        "node":if node == "手机节点" {node_id.to_owned()} else if let Some(id)=node.strip_prefix("候选.").or_else(||node.strip_prefix("链节点.")) {id.to_owned()} else {node}, "policy":policy,
        "upload":counts.upload.load(Ordering::Relaxed), "download":counts.download.load(Ordering::Relaxed)
    })).collect();
    let apps:Vec<_>=stats.app_traffic.lock().unwrap_or_else(|p|p.into_inner()).iter()
        .map(|((uid,packages),counts)|json!({"uid":uid,"packages":packages,"upload":counts.upload.load(Ordering::Relaxed),"download":counts.download.load(Ordering::Relaxed)})).collect();
    json!({"sessionId":session_id.to_string(),"buckets":buckets,"apps":apps})
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_traffic(
    mut env: JNIEnv,
    _: JClass,
) -> jstring {
    ffi(&mut env, |_| {
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(r) = slot.as_ref() else {
            return json!({"error":"内核未运行"});
        };
        traffic_snapshot(&r.hub, &r.node_id, r.session_id)
    })
}
fn text(env: &mut JNIEnv, value: Value) -> jstring {
    env.new_string(value.to_string())
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
fn ffi(env: &mut JNIEnv, run: impl FnOnce(&mut JNIEnv) -> Value) -> jstring {
    let v = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(env)))
        .unwrap_or_else(|_| json!({"error":"内核操作失败"}));
    text(env, v)
}
fn input(env: &mut JNIEnv, s: &JString) -> Result<String, ()> {
    env.get_string(s).map(Into::into).map_err(|_| ())
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_connections(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(query) =
            input(env, &raw).and_then(|s| crate::connections::Query::parse(&s).map_err(|_| ()))
        else {
            return json!({"error":"连接查询参数无效"});
        };
        let snapshot = {
            let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
            slot.as_ref()
                .filter(|r| r.alive.load(Ordering::Acquire))
                .map(|r| {
                    (
                        r.hub.core().tunnel.stats.clone(),
                        r.session_id.to_string(),
                        node_labels(r),
                    )
                })
        };
        match snapshot {
            Some((stats, session, labels)) => {
                serde_json::to_value(query.snapshot_with_labels(&stats, session, &labels)).unwrap()
            }
            None => json!({"error":"内核未运行"}),
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_closeConnection(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(request) = input(env, &raw).and_then(|s| {
            if s.len() > 512 {
                return Err(());
            }
            serde_json::from_str::<crate::connections::Close>(&s).map_err(|_| ())
        }) else {
            return json!({"error":"关闭请求无效"});
        };
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(r) = slot.as_ref().filter(|r| {
            r.alive.load(Ordering::Acquire) && r.session_id.to_string() == request.session_id
        }) else {
            return json!({"error":"连接会话已变化，请刷新"});
        };
        json!({"closed":r.hub.core().tunnel.stats.close(&request.id)})
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_previewDocument(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"无法读取配置文档"});
        };
        // JSON escaping can expand the bounded source/script by up to sixfold.
        if raw.len() > 6 * (crate::script::MAX_CONFIG + crate::script::MAX_SCRIPT + 1024) {
            return json!({"error":"配置文档超过大小限制"});
        }
        let Ok(doc) = serde_json::from_str::<crate::document::Document>(&raw) else {
            return json!({"error":"配置文档格式无效"});
        };
        let pending=(||->anyhow::Result<usize>{Ok(crate::remote_rules::requests(&doc.root()?)?.len())})();
        match pending {
            Ok(n) if n>0=>return json!({"activated":false,"pendingResources":n}),
            Err(e)=>return json!({"error":e.to_string()}),
            _=>{}
        }
        match doc.preview() {
            Ok(result) => json!({
                "document": serde_json::from_str::<Value>(&result.json).unwrap(),
                "nodes": result.profile.proxies.len(),
                "groups": result.profile.groups.len(),
                "rules": result.profile.rules.len(),
                "proxyProviders": result.profile.proxy_providers.len(),
                "ruleProviders": result.profile.rule_providers.len(),
                "activated": false,
            }),
            Err(e) => json!({"error": e.to_string()}),
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_importProfile(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"无法读取导入内容"});
        };
        match profile::import(&raw) {
            Ok(p) => serde_json::to_value(p).unwrap(),
            Err(e) => json!({"error":e.to_string()}), // Import errors contain no parser excerpts.
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_start(
    mut env: JNIEnv,
    _: JClass,
    fd: jint,
    raw: JString,
    home: JString,
    service: JObject,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"无法读取配置"});
        };
        let Ok(home) = input(env, &home) else {
            return json!({"error":"无法读取应用目录"});
        };
        let Ok(session) = serde_json::from_str::<Session>(&raw) else {
            return json!({"error":"节点配置无效"});
        };
        let request: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let is_full = request.get("fullConfig").is_some();
        let mut node_name = session.node.name.clone();
        let mut automatic = session.automatic.clone();
        let mut chain = session.chain.clone();
        let upstreams: Vec<_> = chain
            .as_ref()
            .map(|p| p.hops.iter().map(|h| &h.node).collect())
            .or_else(|| {
                automatic
                    .as_ref()
                    .map(|p| p.candidates.iter().map(|c| &c.node).collect())
            })
            .unwrap_or_else(|| vec![&session.node]);
        let mut loopback_node_ports = upstreams
            .into_iter()
            .filter_map(|n| {
                if n.server
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
                    || n.server
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case("localhost")
                    || session
                        .dns
                        .as_ref()
                        .is_some_and(|dns| dns.node_is_loopback(&n.server))
                {
                    Some(n.port)
                } else {
                    None
                }
            })
            .collect();
        let node_id = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v["node"]["_id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "legacy".into());
        let node_id = if is_full {
            "full-config".into()
        } else {
            node_id
        };
        let mut active_rules = session
            .routing
            .as_ref()
            .and_then(|r| r.compile().ok())
            .map(|r| r.len() - 1)
            .unwrap_or(session.direct.len());
        let mut direct_rules = session
            .routing
            .as_ref()
            .map(|r| {
                r.groups
                    .iter()
                    .filter(|g| g.enabled)
                    .flat_map(|g| &g.rules)
                    .filter(|r| r.enabled && r.target == "DIRECT")
                    .count()
            })
            .unwrap_or(session.direct.len());
        let mut default_target = session
            .routing
            .as_ref()
            .map(|r| r.default_target.clone())
            .unwrap_or_else(|| "SELECTED".into());
        let geo_snapshot = session.geodata.clone();
        let geo_routing = session.routing.clone();
        let ads = session.adblock.clone();
        let ads_enabled = ads.as_ref().is_some_and(|a| a.enabled);
        let full_result = if is_full {
            match crate::full::compile(
                request["fullConfig"].clone(),
                std::path::Path::new(&home),
                geo_snapshot.as_ref(),
                ads.as_ref(),
            ) {
                Ok(v) => Some(v),
                Err(e) => return json!({"error":e.to_string()}),
            }
        } else {
            None
        };
        let full_home = full_result.as_ref().map(|v| v.2.clone());
        let full_geo = full_result.as_ref().is_some_and(|v| v.3);
        let (profile, reload) = if let Some((p, raw, _, _)) = full_result {
            node_name = request["fullName"]
                .as_str()
                .unwrap_or("完整配置")
                .chars()
                .take(128)
                .collect();
            automatic = None;
            chain = None;
            loopback_node_ports = crate::full::loopback_ports(&p);
            active_rules = p.rules.len().saturating_sub(1);
            direct_rules = p
                .rules
                .iter()
                .filter(|r| r.kind != "MATCH" && r.target == "DIRECT")
                .count();
            default_target = p.rules.last().map(|r| r.target.clone()).unwrap_or_default();
            (p, raw)
        } else {
            match profile::build(session) {
                Ok(v) => v,
                Err(_) => return json!({"error":"节点或路由规则不受支持"}),
            }
        };
        let geo_base = PathBuf::from(&home);
        let geo_used = full_geo
            || ads_enabled
            || geo_routing.as_ref().is_some_and(|r| {
                let (a, b) = r.geo_codes();
                !a.is_empty() || !b.is_empty()
            });
        let home = if let Some(dir) = full_home {
            dir.to_string_lossy().into_owned()
        } else {
            match crate::geodata::validate_policy(
                &geo_base,
                geo_snapshot.as_ref(),
                geo_routing.as_ref(),
                ads.as_ref(),
            ) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(_) => {
                    return json!({"error":"地区数据缺失、损坏或分类不可用，请检查地区数据与规则"})
                }
            }
        };
        let reload = if automatic.is_some() {
            match crate::automatic::Plan::reload_payload(&reload) {
                Ok(raw) => raw,
                Err(_) => return json!({"error":"无法生成优选网络恢复配置"}),
            }
        } else {
            reload
        };
        let mut slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return json!({"error":"已有连接，请先断开"});
        }
        let Ok(vm) = env.get_java_vm() else {
            return json!({"error":"无法接入 Android 运行环境"});
        };
        let Ok(service) = env.new_global_ref(service) else {
            return json!({"error":"无法接入 VPN 服务"});
        };
        let vm = Arc::new(vm);
        let notify_vm = vm.clone();
        let notify_service = service.clone();
        let proxy_notify = Arc::new(move |running: bool, lan: bool, port: u16| {
            if let Ok(mut env) = notify_vm.attach_current_thread() {
                let _ = env.call_method(
                    notify_service.as_obj(),
                    "onProxyStateChanged",
                    "(ZZI)V",
                    &[
                        JValue::Bool(running as u8),
                        JValue::Bool(lan as u8),
                        JValue::Int(port as i32),
                    ],
                );
                let _ = env.exception_clear();
            }
        });
        let permission_vm = vm.clone();
        let permission_service = service.clone();
        let can_lan = Arc::new(move || {
            let Ok(mut env) = permission_vm.attach_current_thread() else {
                return false;
            };
            let result = env
                .call_method(
                    permission_service.as_obj(),
                    "hasLocalNetworkAccess",
                    "()Z",
                    &[],
                )
                .and_then(|v| v.z());
            if result.is_err() {
                let _ = env.exception_clear();
            }
            result.unwrap_or(false)
        });
        let vm_protect = vm.clone();
        let service_protect = service.clone();
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return json!({"error":"无效的 VPN 句柄"});
        }
        let descriptor = unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) };
        let owner_vm = vm.clone();
        let owner_service = service.clone();
        prism_core::app_owner::install(Some(Arc::new(move |network, local, remote| {
            let mut env = owner_vm.attach_current_thread().ok()?;
            let value = (|| -> Option<prism_core::app_owner::AppOwner> {
                let l = JObject::from(env.new_string(local.ip().to_string()).ok()?);
                let d = JObject::from(env.new_string(remote.ip().to_string()).ok()?);
                let result = env
                    .call_method(
                        owner_service.as_obj(),
                        "lookupAppOwner",
                        "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;",
                        &[
                            JValue::Int(if network == prism_core::tunnel::Network::Tcp {
                                6
                            } else {
                                17
                            }),
                            JValue::Object(&l),
                            JValue::Int(local.port() as i32),
                            JValue::Object(&d),
                            JValue::Int(remote.port() as i32),
                        ],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let result = JString::from(result);
                let text: String = env.get_string(&result).ok()?.into();
                if text.len() > 32768 {
                    return None;
                }
                serde_json::from_str(&text).ok()
            })();
            let _ = env.exception_clear();
            value
        })));
        net::set_android_protector(Some(Arc::new(move |socket| {
            let mut env = vm_protect
                .attach_current_thread()
                .map_err(|_| io::Error::other("VPN thread unavailable"))?;
            match env
                .call_method(
                    service_protect.as_obj(),
                    "protectSocket",
                    "(I)Z",
                    &[JValue::Int(socket)],
                )
                .and_then(|v| v.z())
            {
                Ok(true) => Ok(()),
                _ => {
                    let _ = env.exception_clear();
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "VPN protect() refused",
                    ))
                }
            }
        })));
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let alive = Arc::new(AtomicBool::new(false));
        let living = alive.clone();
        let geo_valid = Arc::new(AtomicBool::new(true));
        let geo_validation = geo_valid.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (changes, mut changes_rx) = crate::recovery::channel();
        let network_rebuilds = Arc::new(AtomicU64::new(0));
        let rebuild_count = network_rebuilds.clone();
        let recovery = Arc::new(Mutex::new(crate::recovery::Report::new()));
        let recovery_worker = recovery.clone();
        let live = Arc::new(tokio::sync::Mutex::new(LiveConfiguration {
            raw: reload,
            full: is_full,
            geo_used,
        }));
        let live_worker = live.clone();
        let revision = Arc::new(AtomicU64::new(1));
        let snapshot_for_running = geo_snapshot.clone();
        let base_for_running = geo_base.clone();
        let selections = request["selections"].clone();
        let join = std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> anyhow::Result<()> {
                    let runtime = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()?;
                    let result = runtime.block_on(async {
                    let home = PathBuf::from(home); std::fs::create_dir_all(&home)?;
                    let hub = tokio::time::timeout(Duration::from_secs(8), async {
                        if is_full {Hub::new_checked(Source::default(),home,profile).await} else {Hub::new(Source::default(),home,profile).await}
                    }).await??;
                    if let Some(selections)=selections.as_object(){let core=hub.core();for (name,member) in selections {if let Some(o)=core.tunnel.reg.get(name){if let (Some(g),Some(m))=(o.as_group(),member.as_str()){g.restore_selection(m);}}}}
                    let tun = prism_core::tun::attach_android(descriptor, hub.clone(), stop.clone())?;
                    living.store(true, Ordering::Release);
                    let _ = ready_tx.send((hub.clone(), Handle::current(), Instant::now()));
                    tokio::pin!(tun);
                    loop {
                        tokio::select! {
                            _ = stop.cancelled() => break,
                            result = &mut tun => {result?; break;},
                            event = changes_rx.next() => {
                                if event.is_none() {break}
                                recovery_worker.lock().unwrap_or_else(|p|p.into_inner()).begin();
                                let current=live_worker.lock().await;
                                if current.geo_used {
                                    let valid=geo_snapshot.as_ref().is_some_and(|s|s.verify(&geo_base).is_ok());
                                    geo_validation.store(valid,Ordering::Release);
                                    if !valid {
                                        recovery_worker.lock().unwrap_or_else(|p|p.into_inner()).finish(Some(crate::recovery::Failure::Geodata));
                                        continue;
                                    }
                                }
                                // Rebuild sockets and DNS; preserve the VPN fd and fake-IP mappings.
                                let rebuilt = tokio::select! {
                                    _ = stop.cancelled() => break,
                                    r = tokio::time::timeout(Duration::from_secs(8),async {
                                        if current.full {
                                            let root:Value=serde_json::from_str(&current.raw)?;
                                            hub.reload_checked(crate::full::validate_structure(&root)?,true).await
                                        } else {hub.reload(Some(current.raw.clone())).await}
                                    }) => r,
                                };
                                if matches!(rebuilt,Ok(Ok(()))) {hub.core().tunnel.stats.close_all();rebuild_count.fetch_add(1,Ordering::Relaxed);}
                                let failure = match rebuilt {
                                    Ok(Ok(())) => None,
                                    Ok(Err(_)) => Some(crate::recovery::Failure::Reload),
                                    Err(_) => Some(crate::recovery::Failure::Timeout),
                                };
                                recovery_worker.lock().unwrap_or_else(|p|p.into_inner()).finish(failure);
                            }
                        }
                    }
                    hub.core().shutdown.cancel();
                    Ok::<(),anyhow::Error>(())
                });
                    runtime.shutdown_timeout(Duration::from_secs(1));
                    result
                },
            ));
            living.store(false, Ordering::Release);
            net::set_resolver(None);
            net::set_android_protector(None);
            prism_core::app_owner::install(None);
            if let Ok(mut env) = vm.attach_current_thread() {
                let _ = env.call_method(service.as_obj(), "onCoreStopped", "()V", &[]);
                let _ = env.exception_clear();
            }
        });
        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok((hub, handle, started)) => {
                *slot = Some(Running {
                    full_mode: is_full,
                    live,
                    revision,
                    base_home: base_for_running,
                    geo_snapshot: snapshot_for_running,
                    cancel,
                    join,
                    hub,
                    handle,
                    alive,
                    changes,
                    network_rebuilds,
                    recovery,
                    started,
                    session_id: NEXT_SESSION.fetch_add(1, Ordering::Relaxed),
                    node_name,
                    node_id,
                    direct_rules,
                    active_rules,
                    default_target,
                    automatic,
                    geo_valid,
                    ads_enabled,
                    chain,
                    local_proxy: Arc::new(tokio::sync::Mutex::new(None)),
                    can_lan,
                    proxy_notify,
                    loopback_node_ports,
                });
                json!({"ok":true})
            }
            Err(_) => {
                cancel.cancel();
                let _ = join.join();
                json!({"error":"内核启动失败，请检查节点参数"})
            }
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_validateSession(
    mut env: JNIEnv,
    _: JClass,
    raw: JString,
) -> jstring {
    ffi(&mut env, |env| {
        let Ok(raw) = input(env, &raw) else {
            return json!({"error":"配置无效"});
        };
        if let Ok(request) = serde_json::from_str::<Value>(&raw) {
            if request.get("fullConfig").is_some() {
                let result = (|| -> anyhow::Result<()> {
                    let session: Session = serde_json::from_str(&raw)?;
                    crate::full::compile(
                        request["fullConfig"].clone(),
                        std::path::Path::new(request["home"].as_str().unwrap_or("")),
                        session.geodata.as_ref(),
                        session.adblock.as_ref(),
                    )?;
                    Ok(())
                })();
                return match result {
                    Ok(()) => json!({"ok":true}),
                    Err(_) => json!({"error":"完整配置或 DNS/规则不受支持"}),
                };
            }
        }
        match serde_json::from_str::<Session>(&raw)
            .ok()
            .and_then(|s| profile::build(s).ok())
        {
            Some(_) => json!({"ok":true}),
            None => json!({"error":"节点或路由规则不受支持"}),
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_stop(_: JNIEnv, _: JClass) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(running) = ENGINE.lock().unwrap_or_else(|p| p.into_inner()).take() {
            running.cancel.cancel();
            let _ = running.join.join();
        }
    });
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_stopAndTraffic(
    mut env: JNIEnv,
    _: JClass,
) -> jstring {
    ffi(&mut env, |_| {
        let mut slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        let Some(r) = slot.take() else {
            return json!({"error":"内核未运行"});
        };
        r.cancel.cancel();
        let _ = r.join.join();
        // All relay tasks have stopped. Capture the final counters before dropping the hub.
        traffic_snapshot(&r.hub, &r.node_id, r.session_id)
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_networkChanged(_: JNIEnv, _: JClass) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(r) = ENGINE.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            let _ = r.changes.try_send(());
        }
    });
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_status(
    mut env: JNIEnv,
    _: JClass,
) -> jstring {
    ffi(&mut env, |_| {
        let slot = ENGINE.lock().unwrap_or_else(|p| p.into_inner());
        match slot.as_ref() {
            Some(r) => {
                let s = r.hub.core().tunnel.stats.clone();
                let (received, sent) = prism_core::tun::android_packet_counts();
                let connections = s.conns.lock().unwrap_or_else(|p| p.into_inner()).len();
                json!({"running":r.alive.load(Ordering::Acquire),"upload":s.upload.load(Ordering::Relaxed),"download":s.download.load(Ordering::Relaxed),"tunReceived":received,"tunSent":sent,
                    "sessionId":r.session_id.to_string(),"configRevision":r.revision.load(Ordering::Acquire).to_string(),"fullConfig":r.full_mode,"mode":r.hub.core().tunnel.mode().as_str(),"uptimeMs":r.started.elapsed().as_millis() as u64,
                    "networkRecovery":*r.recovery.lock().unwrap_or_else(|p|p.into_inner()),
                    "connections":connections,"nodeName":current_node_name(r),"directRules":r.direct_rules,"activeRules":r.active_rules,"defaultTarget":r.default_target,
                    "automatic":r.automatic.as_ref().map(|p|p.snapshot(&r.hub)).unwrap_or_else(||json!({"enabled":false})),"geodataValid":r.geo_valid.load(Ordering::Acquire),
                    "adblockEnabled":r.ads_enabled,"adsBlocked":s.ads_blocked.load(Ordering::Relaxed),"networkRebuilds":r.network_rebuilds.load(Ordering::Relaxed),"chain":r.chain.as_ref().map(|p|p.snapshot()).unwrap_or_else(||json!({"enabled":false}))})
            }
            None => json!({"running":false,"upload":0,"download":0}),
        }
    })
}
#[no_mangle]
pub extern "system" fn Java_dev_prism_android_CoreBridge_probe(
    mut env: JNIEnv,
    _: JClass,
) -> jstring {
    ffi(&mut env, |_| {
        let Some((hub, handle)) = ENGINE
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| (r.hub.clone(), r.handle.clone()))
        else {
            return json!({"error":"请先连接"});
        };
        let (tx, rx) = mpsc::channel();
        handle.spawn(async move {
            use prism_core::{common::Address,tunnel::{Metadata,Network}};
            use tokio::io::{AsyncReadExt,AsyncWriteExt};
            let start=Instant::now();
            let result=tokio::time::timeout(Duration::from_secs(5),async {
                let t=hub.core().tunnel.clone();
                let mut m=Metadata::new(Network::Tcp,"AndroidProbe","127.0.0.1:0".parse().unwrap(),Address::new("www.gstatic.com",80),None);
                let mut dial=t.dial(&mut m).await?;
                dial.stream.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n").await?;
                let mut bytes=[0;128]; let n=dial.stream.read(&mut bytes).await?;
                let line=String::from_utf8_lossy(&bytes[..n]);
                if !line.starts_with("HTTP/1.1 204") && !line.starts_with("HTTP/1.1 200") {return Err(io::Error::other("probe response"))}
                Ok::<(),io::Error>(())
            }).await;
            let _=tx.send(if matches!(result,Ok(Ok(()))) {json!({"ms":start.elapsed().as_millis()})} else {json!({"error":"当前节点探测失败"})});
        });
        rx.recv_timeout(Duration::from_secs(6))
            .unwrap_or(json!({"error":"探测已取消"}))
    })
}

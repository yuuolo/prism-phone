//! Outbounds: concrete protocols plus proxy groups, all addressed by name
//! through the [`Registry`].

pub mod anytls;
pub mod basic;
pub mod ctls;
pub mod dialer;
pub mod group;
pub mod hysteria2;
pub mod shadowsocks;
pub mod ss2022;
pub mod tls;
pub mod transport;
pub mod trojan;
pub mod tuic;
pub mod vision;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock, Weak};

use async_trait::async_trait;

use crate::common::{Address, BoxedStream, UdpPipe};
use crate::config::{ProxyConfig, ProxyKind};
use crate::delay::DelayStore;

pub use dialer::Dialer;
pub use group::ProxyGroup;

#[async_trait]
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    /// Type name for the Clash REST API (Shadowsocks, Trojan, Selector, ...).
    fn api_type(&self) -> &'static str;
    /// Whether [`Outbound::connect_udp`] is supported.
    fn udp(&self) -> bool {
        false
    }
    async fn connect(&self, target: &Address) -> io::Result<BoxedStream>;
    /// Opens a UDP session to `target` (one destination per session).
    async fn connect_udp(&self, _target: &Address) -> io::Result<UdpPipe> {
        Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name())))
    }
    fn as_group(&self) -> Option<&ProxyGroup> {
        None
    }
}

/// All outbounds of a running config, in profile order.
pub struct Registry {
    pub map: HashMap<String, Arc<dyn Outbound>>,
    pub order: Vec<String>,
    pub delays: Arc<DelayStore>,
    /// mihomo's unified-delay: URL tests time only a warm second request.
    pub unified_delay: bool,
    /// Configs of the protocol outbounds, for rebuilding them as relay hops.
    pub configs: HashMap<String, ProxyConfig>,
}

impl Registry {
    /// A configured concrete proxy, excluding built-ins and name collisions with groups.
    pub fn is_protocol_node(&self,name:&str)->bool {
        !crate::config::BUILTIN.contains(&name) && self.configs.contains_key(name) && self.map.get(name).is_some_and(|node|node.as_group().is_none())
    }
    pub fn get(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        self.map.get(name).cloned()
    }

    /// Follows group selections down to a concrete outbound. Returns the
    /// outbound plus the chain of names, rule target first.
    pub fn resolve(&self, name: &str, target: &Address) -> io::Result<(Arc<dyn Outbound>, Vec<String>)> {
        let mut out = self.get(name).ok_or_else(|| crate::common::other(format!("unknown proxy {name}")))?;
        let mut block_udp=out.as_group().is_some_and(|g|g.cfg.block_udp);
        let mut chain = vec![name.to_string()];
        for _ in 0..16 {
            // A relay group dials its chain itself.
            let Some(next) = out.as_group().filter(|g| g.kind() != crate::config::GroupKind::Relay).map(|g| g.pick(target)) else {
                break;
            };
            let next = next.ok_or_else(|| crate::common::other(format!("group {} has no usable member", out.name())))?;
            chain.push(next.name().to_string());
            out = next;
            block_udp|=out.as_group().is_some_and(|g|g.cfg.block_udp);
        }
        if let Some(group)=out.as_group().filter(|g|g.kind()==crate::config::GroupKind::Relay) {
            // Fixed protocol-node relays have an unambiguous wire order. The
            // tunnel reverses this list so its first entry is the actual exit.
            if group.members().iter().all(|name|self.is_protocol_node(name)) {
                chain.extend(group.members().iter().cloned());
            }
        }
        if out.as_group().is_some_and(|g|g.kind()!=crate::config::GroupKind::Relay) {
            return Err(crate::common::other("proxy group cycle or depth limit"));
        }
        if block_udp {out=Arc::new(TcpOnly(out));}
        Ok((out, chain))
    }
}

/// Non-owning link: groups are constructed before the registry and cannot
/// own it back. A live tunnel owns the registry while connections need it.
#[derive(Default)]
pub struct RegistryLink(OnceLock<Weak<Registry>>);
impl RegistryLink {
    pub fn get(&self)->Option<Arc<Registry>> {self.0.get()?.upgrade()}
    pub fn set(&self,registry:Arc<Registry>)->Result<(),Arc<Registry>> {
        self.0.set(Arc::downgrade(&registry)).map_err(|_|registry)
    }
}
pub type RegistryCell = Arc<RegistryLink>;

/// Builds a protocol outbound that reaches its server through `dialer`.
/// Errors mean "unsupported by prism-core".
pub fn build_proxy(p: &ProxyConfig, dialer: Dialer) -> anyhow::Result<Arc<dyn Outbound>> {
    let out=build_proxy_inner(p,dialer)?;
    Ok(if p.block_udp {Arc::new(TcpOnly(out))} else {out})
}
struct TcpOnly(Arc<dyn Outbound>);
#[async_trait]
impl Outbound for TcpOnly {
    fn name(&self)->&str{self.0.name()}
    fn api_type(&self)->&'static str{self.0.api_type()}
    fn as_group(&self)->Option<&ProxyGroup>{self.0.as_group()}
    async fn connect(&self,target:&Address)->io::Result<BoxedStream>{self.0.connect(target).await}
}
fn build_proxy_inner(p: &ProxyConfig, dialer: Dialer) -> anyhow::Result<Arc<dyn Outbound>> {
    let transports = matches!(p.kind(), ProxyKind::Vless | ProxyKind::Trojan | ProxyKind::Vmess);
    if !transports && p.network.as_deref().is_some_and(|n| n != "tcp") {
        anyhow::bail!("{}: transport {} is not supported by prism-core", p.name, p.network.as_deref().unwrap());
    }
    Ok(match p.kind() {
        ProxyKind::AnyTls => Arc::new(anytls::AnyTls::new(p, dialer)?),
        ProxyKind::Shadowsocks if ss2022::is_2022(p.cipher.as_deref().unwrap_or("")) => Arc::new(ss2022::Ss2022::new(p, dialer)?),
        ProxyKind::Shadowsocks => Arc::new(shadowsocks::Shadowsocks::new(p, dialer)?),
        ProxyKind::Trojan => Arc::new(trojan::Trojan::new(p, dialer)?),
        ProxyKind::Vless => Arc::new(vless::Vless::new(p, dialer)?),
        ProxyKind::Socks5 => Arc::new(basic::Socks5::new(p, dialer)?),
        ProxyKind::Http => Arc::new(basic::Http::new(p, dialer)?),
        ProxyKind::Hysteria2 => Arc::new(hysteria2::Hysteria2::new(p, dialer)?),
        ProxyKind::Tuic => Arc::new(tuic::Tuic::new(p, dialer)?),
        ProxyKind::WireGuard => Arc::new(wireguard::WireGuard::new(p, dialer)?),
        ProxyKind::Vmess => Arc::new(vmess::Vmess::new(p, dialer)?),
    })
}

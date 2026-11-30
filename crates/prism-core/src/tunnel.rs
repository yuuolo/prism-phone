//! Routes inbound connections to outbounds and relays traffic, keeping the
//! per-connection statistics exposed by the Clash API.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::common::{Address, BoxedStream, ProxyStream, UdpPipe};
use crate::config::Mode;
use crate::outbound::Registry;
use crate::rules::Router;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub network: Network,
    /// Inbound protocol: HTTP, HTTPS (CONNECT), Socks5 or Tun.
    pub inbound: &'static str,
    pub src: SocketAddr,
    pub dst: Address,
    /// Resolved destination IP (only when an IP rule needed it).
    pub dst_ip: Option<IpAddr>,
    /// Program that opened the connection (looked up on demand).
    pub process: Option<Arc<crate::process::ProcessInfo>>,
    pub process_checked: bool,
    pub app: Option<Arc<crate::app_owner::AppOwner>>,
    pub app_checked: bool,
}

impl Metadata {
    pub fn new(network: Network, inbound: &'static str, src: SocketAddr, dst: Address, dst_ip: Option<IpAddr>) -> Self {
        Metadata { network, inbound, src, dst, dst_ip, process: None, process_checked: false,app:None,app_checked:false }
    }
    pub async fn lookup_app(&mut self) {
        if self.app_checked || self.inbound!="Tun" {return}
        self.app_checked=true;
        static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
        let Ok(permit)=SLOTS.get_or_init(||Arc::new(tokio::sync::Semaphore::new(16))).clone().try_acquire_owned() else{return};
        let Some(ip)=self.dst.ip().or(self.dst_ip) else{return};
        let (network,local,remote)=(self.network,self.src,std::net::SocketAddr::new(ip,self.dst.port()));
        self.app=tokio::time::timeout(Duration::from_secs(1),tokio::task::spawn_blocking(move||{let _permit=permit;crate::app_owner::find(network,local,remote)})).await.ok().and_then(Result::ok).flatten();
    }

    /// Finds the owning process once (blocking table lookup off the runtime).
    pub async fn lookup_process(&mut self) {
        if self.process_checked {
            return;
        }
        self.process_checked = true;
        let (network, src) = (self.network, self.src);
        self.process = tokio::task::spawn_blocking(move || crate::process::find(network, src)).await.ok().flatten();
    }

    /// `src` with the process name, mihomo style: `127.0.0.1:5000(chrome.exe)`.
    pub fn source(&self) -> String {
        match &self.process {
            Some(p) => format!("{}({})", self.src, p.name),
            None => self.src.to_string(),
        }
    }
}

/// When to look up the process of a connection (`find-process-mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FindProcess {
    /// Every connection (shown in /connections).
    Always,
    /// Only when a PROCESS-* rule is evaluated.
    #[default]
    Strict,
    Off,
}

impl FindProcess {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "always" => FindProcess::Always,
            "off" => FindProcess::Off,
            _ => FindProcess::Strict,
        }
    }
}

pub struct Conn {
    pub id: String,
    pub meta: Metadata,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub start: DateTime<Utc>,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub traffic: Arc<Traffic>,
    pub app_traffic: Arc<Traffic>,
    cancel: CancellationToken,
}

/// Payload counters survive connection removal and hub reloads. Keys contain
/// only the actual outbound and rule category, never destination history.
#[derive(Default)]
pub struct Traffic {
    pub upload: AtomicU64,
    pub download: AtomicU64,
}

#[derive(Default)]
pub struct Stats {
    /// Mobile ad-block refusal attempts; no destination history.
    pub ads_blocked: AtomicU64,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub conns: Mutex<HashMap<String, Arc<Conn>>>,
    pub traffic: Mutex<BTreeMap<(String, String), Arc<Traffic>>>,
    /// UID counts include completed flows; shared UIDs are never split per package.
    pub app_traffic: Mutex<BTreeMap<(Option<u32>,Vec<String>), Arc<Traffic>>>,
}

/// Managed mobile listeners can abort client tasks; always remove their row.
struct ConnGuard { stats: Arc<Stats>, id: String }
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.stats.conns.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

impl Stats {
    pub fn snapshot(&self) -> Vec<Arc<Conn>> {
        let mut v: Vec<_> = self.conns.lock().unwrap().values().cloned().collect();
        v.sort_by_key(|c| c.start);
        v
    }

    pub fn close(&self, id: &str) -> bool {
        match self.conns.lock().unwrap().get(id) {
            Some(c) => {
                c.cancel.cancel();
                true
            }
            None => false,
        }
    }

    pub fn close_all(&self) {
        for c in self.conns.lock().unwrap().values() {
            c.cancel.cancel();
        }
    }
}

pub struct Dialed {
    pub stream: BoxedStream,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
}

pub struct DialedUdp {
    pub pipe: UdpPipe,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
}

pub struct Tunnel {
    pub reg: Arc<Registry>,
    pub router: Router,
    pub mode: RwLock<Mode>,
    pub stats: Arc<Stats>,
    pub dns: Option<Arc<crate::dns::Resolver>>,
    pub find_process: FindProcess,
    pub block_ipv6: bool,
    pub tailscale_bypass: bool,
}

impl Tunnel {
    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap()
    }

    /// A destination that is a fake-ip handed out by our DNS is replaced by
    /// the domain it stands for. A fake-ip that came along with a sniffed
    /// domain (TUN) is dropped too: it is not the server's address, and IP
    /// rules (198.18.0.0/15 is "private" in common rule sets) must not see it.
    pub fn restore_fake_ip(&self, meta: &mut Metadata) {
        let Some(dns) = &self.dns else { return };
        if meta.dst_ip.is_some_and(|ip| dns.is_fake(ip)) {
            meta.dst_ip = None;
        }
        let Address::Ip(sa) = &meta.dst else { return };
        if !dns.is_fake(sa.ip()) {
            return;
        }
        if let Some(domain) = dns.fake_domain(sa.ip()) {
            meta.dst = Address::Domain(domain, sa.port());
            meta.dst_ip = None;
        }
    }

    /// Picks the outbound name for a connection: (target, rule, payload).
    async fn target(&self, meta: &mut Metadata) -> (String, String, String) {
        if self.router.needs_apps() || crate::app_owner::enabled() {meta.lookup_app().await;}
        self.restore_fake_ip(meta);
        if self.tailscale_bypass && (meta.dst.ip().is_some_and(crate::net::is_tailnet_ip) || meta.dst_ip.is_some_and(crate::net::is_tailnet_ip)
            || meta.dst.domain().is_some_and(|d| d.ends_with(".ts.net"))) {
            return ("DIRECT".into(), "Tailscale".into(), "tailnet".into());
        }
        if self.block_ipv6 && (meta.dst.ip().is_some_and(|ip| ip.is_ipv6()) || meta.dst_ip.is_some_and(|ip| ip.is_ipv6())) {
            return ("REJECT".into(), "IPv6Blocked".into(), "::/0".into());
        }
        match self.find_process {
            FindProcess::Always => meta.lookup_process().await,
            FindProcess::Off => meta.process_checked = true,
            FindProcess::Strict => {}
        }
        match self.mode() {
            Mode::Direct => ("DIRECT".to_string(), "Direct".to_string(), String::new()),
            Mode::Global => ("GLOBAL".to_string(), "Global".to_string(), String::new()),
            Mode::Rule => match self.router.route(meta).await {
                Some(r) => {
                    if r.kind == "PRISM-ADS" && r.target == "REJECT" { self.stats.ads_blocked.fetch_add(1,Ordering::Relaxed); }
                    (r.target.clone(), r.display(), r.payload.clone())
                },
                None => ("DIRECT".to_string(), "Match".to_string(), String::new()),
            },
        }
    }

    pub async fn dial_udp(&self, meta: &mut Metadata) -> io::Result<DialedUdp> {
        let (target, rule, payload) = self.target(meta).await;
        let (out, chain) = self.reg.resolve(&target, &meta.dst).map_err(|e| {
            tracing::warn!("异常拒绝: {} --> {} match {rule} using {target}: {e}", meta.source(), meta.dst);
            e
        })?;
        let shown = if chain.len() > 1 { format!("{target}[{}]", chain.last().unwrap()) } else { target.clone() };
        let destination=self.host_destination(&meta.dst);
        let res = tokio::time::timeout(Duration::from_secs(10), out.connect_udp(&destination)).await;
        let pipe = match res {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::warn!("[UDP] {} --> {} match {rule} using {shown} failed: {e}", meta.source(), meta.dst);
                return Err(e);
            }
            Err(_) => {
                tracing::warn!("[UDP] {} --> {} match {rule} using {shown} failed: timeout", meta.source(), meta.dst);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "dial timeout"));
            }
        };
        tracing::info!("[UDP] {} --> {} match {rule} using {shown}", meta.source(), meta.dst);
        let mut chains = chain;
        chains.reverse();
        Ok(DialedUdp { pipe, chains, rule, rule_payload: payload })
    }

    fn register(&self, meta: Metadata, chains: Vec<String>, rule: String, rule_payload: String) -> Arc<Conn> {
        let key = (chains.first().cloned().unwrap_or_else(|| "UNKNOWN".into()), rule.clone());
        let traffic = self.stats.traffic.lock().unwrap().entry(key).or_default().clone();
        let app_traffic = {
            let mut buckets = self.stats.app_traffic.lock().unwrap();
            let mut packages=meta.app.as_ref().map(|a|a.packages.clone()).unwrap_or_default();packages.sort();packages.dedup();
            let mut identity = (meta.app.as_ref().map(|a| a.uid),packages);
            if buckets.len() >= 4096 && !buckets.contains_key(&identity) { identity = (None,vec![]); }
            buckets.entry(identity).or_default().clone()
        };
        let conn = Arc::new(Conn {
            id: uuid::Uuid::new_v4().to_string(),
            meta,
            chains,
            rule,
            rule_payload,
            start: Utc::now(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            traffic,
            app_traffic,
            cancel: CancellationToken::new(),
        });
        self.stats.conns.lock().unwrap().insert(conn.id.clone(), conn.clone());
        conn
    }

    pub async fn dial(&self, meta: &mut Metadata) -> io::Result<Dialed> {
        let (target, rule, payload) = self.target(meta).await;
        let (out, chain) = self.reg.resolve(&target, &meta.dst).map_err(|e| {
            tracing::warn!("异常拒绝: {} --> {} match {rule} using {target}: {e}", meta.source(), meta.dst);
            e
        })?;
        let shown = if chain.len() > 1 { format!("{target}[{}]", chain.last().unwrap()) } else { target.clone() };
        let destination=self.host_destination(&meta.dst);
        let res = tokio::time::timeout(Duration::from_secs(10), out.connect(&destination)).await;
        let stream = match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::warn!("[TCP] {} --> {} match {rule} using {shown} failed: {e}", meta.source(), meta.dst);
                return Err(e);
            }
            Err(_) => {
                tracing::warn!("[TCP] {} --> {} match {rule} using {shown} failed: timeout", meta.source(), meta.dst);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "dial timeout"));
            }
        };
        tracing::info!("[TCP] {} --> {} match {rule} using {shown}", meta.source(), meta.dst);
        let mut chains = chain;
        chains.reverse(); // leaf first, like mihomo
        Ok(Dialed { stream, chains, rule, rule_payload: payload })
    }

    fn host_destination(&self,dst:&Address)->Address {
        dst.domain().and_then(|h|self.dns.as_ref()?.host_override(h)).map(|ip|Address::new(&ip.to_string(),dst.port())).unwrap_or_else(||dst.clone())
    }

    /// Relays until both directions finish or the connection is closed via API.
    pub async fn relay<C: ProxyStream>(&self, client: C, dialed: Dialed, meta: Metadata, initial: &[u8]) {
        let conn = self.register(meta, dialed.chains, dialed.rule, dialed.rule_payload);
        let _guard = ConnGuard { stats: self.stats.clone(), id: conn.id.clone() };

        let (cr, cw) = tokio::io::split(client);
        let (rr, mut rw) = tokio::io::split(dialed.stream);
        let stats = self.stats.clone();
        let work = async {
            if !initial.is_empty() {
                rw.write_all(initial).await?;
                rw.flush().await?;
                conn.upload.fetch_add(initial.len() as u64, Ordering::Relaxed);
                stats.upload.fetch_add(initial.len() as u64, Ordering::Relaxed);
                conn.traffic.upload.fetch_add(initial.len() as u64, Ordering::Relaxed);
                conn.app_traffic.upload.fetch_add(initial.len() as u64, Ordering::Relaxed);
            }
            tokio::try_join!(
                copy_count(cr, rw, &conn.upload, &stats.upload, &conn.traffic.upload, &conn.app_traffic.upload),
                copy_count(rr, cw, &conn.download, &stats.download, &conn.traffic.download, &conn.app_traffic.download),
            )
        };
        tokio::select! {
            r = work => {
                if let Err(e) = r {
                    tracing::debug!("relay {}: {e}", conn.meta.dst);
                }
            }
            _ = conn.cancel.cancelled() => {}
        }
    }
}

async fn copy_count<R, W>(mut r: R, mut w: W, conn: &AtomicU64, total: &AtomicU64, traffic: &AtomicU64, app: &AtomicU64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
        conn.fetch_add(n as u64, Ordering::Relaxed);
        total.fetch_add(n as u64, Ordering::Relaxed);
        traffic.fetch_add(n as u64, Ordering::Relaxed);
        app.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// A datagram between a client and a destination, as seen by the inbound.
pub struct UdpPacket {
    /// The client.
    pub src: SocketAddr,
    /// The destination the client addressed (replies appear to come from it).
    pub dst: Address,
    pub data: Vec<u8>,
}

struct UdpSession {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

/// UDP session table for one inbound: one outbound session per
/// (client, destination). Replies go to `reply`, tagged with the client and
/// the destination address the client used.
pub struct UdpNat {
    inbound: &'static str,
    sessions: Mutex<HashMap<(SocketAddr, Address), Arc<UdpSession>>>,
    reply: tokio::sync::mpsc::Sender<UdpPacket>,
    cancel: CancellationToken,
    session_limit: usize,
    queue_size: usize,
}

impl UdpNat {
    pub fn new(inbound: &'static str, reply: tokio::sync::mpsc::Sender<UdpPacket>) -> Arc<Self> {
        Arc::new(UdpNat { inbound, sessions: Mutex::new(HashMap::new()), reply, cancel: CancellationToken::new(), session_limit: usize::MAX, queue_size: 256 })
    }
    pub fn with_cancel(inbound: &'static str, reply: tokio::sync::mpsc::Sender<UdpPacket>, cancel: CancellationToken) -> Arc<Self> {
        Arc::new(UdpNat { inbound, sessions: Mutex::new(HashMap::new()), reply, cancel, session_limit: 128, queue_size: 16 })
    }

    /// Sends a client datagram, opening a session (routed through `tunnel`)
    /// on first use.
    pub fn send(self: &Arc<Self>, tunnel: &Arc<Tunnel>, pkt: UdpPacket) {
        self.send_scoped(tunnel, pkt, &self.cancel);
    }
    pub fn send_scoped(self: &Arc<Self>, tunnel: &Arc<Tunnel>, pkt: UdpPacket, scope: &CancellationToken) {
        if self.cancel.is_cancelled() || scope.is_cancelled() {return}
        let key = (pkt.src, pkt.dst.clone());
        let (session, rx) = {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(s) = sessions.get(&key).filter(|s| !s.cancel.is_cancelled()) {
                let _ = s.tx.try_send(pkt.data); return;
            }
            sessions.remove(&key);
            if sessions.len() >= self.session_limit {return}
            let (tx, rx) = tokio::sync::mpsc::channel(self.queue_size);
            let session = Arc::new(UdpSession {tx, cancel: scope.child_token()});
            let _ = session.tx.try_send(pkt.data);
            sessions.insert(key.clone(),session.clone());
            (session,rx)
        };
        let nat = self.clone();
        let tunnel = tunnel.clone();
        tokio::spawn(async move {
            nat.run_session(tunnel, key.0, key.1.clone(), rx, session.cancel.clone()).await;
            let mut map = nat.sessions.lock().unwrap();
            if map.get(&key).is_some_and(|s| Arc::ptr_eq(s, &session)) {
                map.remove(&key);
            }
        });
    }

    async fn run_session(&self, tunnel: Arc<Tunnel>, src: SocketAddr, dst: Address, mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>, scope: CancellationToken) {
        let mut meta = Metadata::new(Network::Udp, self.inbound, src, dst.clone(), dst.ip());
        let dialed = tokio::select! { _ = self.cancel.cancelled() => return, _ = scope.cancelled() => return, result = tunnel.dial_udp(&mut meta) => result };
        let Ok(dialed) = dialed else { return };
        let conn = tunnel.register(meta, dialed.chains, dialed.rule, dialed.rule_payload);
        let _guard = ConnGuard { stats: tunnel.stats.clone(), id: conn.id.clone() };
        let UdpPipe { tx: out, rx: mut inc } = dialed.pipe;
        let stats = tunnel.stats.clone();
        // DNS sessions are short-lived; everything else idles out after 60s.
        let idle = Duration::from_secs(if dst.port() == 53 { 10 } else { 60 });
        loop {
            tokio::select! {
                p = rx.recv() => match p {
                    Some(p) => {
                        conn.upload.fetch_add(p.len() as u64, Ordering::Relaxed);
                        stats.upload.fetch_add(p.len() as u64, Ordering::Relaxed);
                        conn.traffic.upload.fetch_add(p.len() as u64, Ordering::Relaxed);
                        conn.app_traffic.upload.fetch_add(p.len() as u64, Ordering::Relaxed);
                        if out.send(p).await.is_err() { break; }
                    }
                    None => break,
                },
                p = inc.recv() => match p {
                    Some(p) => {
                        conn.download.fetch_add(p.len() as u64, Ordering::Relaxed);
                        stats.download.fetch_add(p.len() as u64, Ordering::Relaxed);
                        conn.traffic.download.fetch_add(p.len() as u64, Ordering::Relaxed);
                        conn.app_traffic.download.fetch_add(p.len() as u64, Ordering::Relaxed);
                        if self.reply.send(UdpPacket { src, dst: dst.clone(), data: p }).await.is_err() { break; }
                    }
                    None => break,
                },
                _ = tokio::time::sleep(idle) => break,
                _ = conn.cancel.cancelled() => break,
                _ = self.cancel.cancelled() => break,
                _ = scope.cancelled() => break,
            }
        }
    }
}

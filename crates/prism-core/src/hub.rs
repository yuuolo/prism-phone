//! Holds the running [`Core`] and swaps it on reload. Listeners (mixed
//! port, TUN, DNS, API) stay up and look up the current core per connection,
//! so a reload (config change, provider update) doesn't drop them; existing
//! connections finish on the core they started with.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::config::{self, Profile};
use crate::tunnel::Stats;
use crate::{build, BuildEnv, Core};

/// Where the config comes from, plus command-line overrides that must
/// survive reloads.
#[derive(Clone, Debug, Default)]
pub struct Source {
    pub path: Option<PathBuf>,
    pub ext_ctl: Option<String>,
    pub secret: Option<String>,
    pub tun: bool,
}

impl Source {
    fn apply(&self, mut p: Profile) -> Profile {
        if let Some(c) = &self.ext_ctl {
            p.general.external_controller = Some(c.clone());
        }
        if let Some(s) = &self.secret {
            p.general.secret = s.clone();
        }
        if self.tun {
            p.general.tun.enable = true;
            p.general.tun.auto_route = true;
        }
        p
    }
}

pub struct Hub {
    core: RwLock<Arc<Core>>,
    source: Source,
    home: PathBuf,
    env: BuildEnv,
    reload_lock: tokio::sync::Mutex<()>,
}

impl Hub {
    pub async fn new(source: Source, home: PathBuf, profile: Profile) -> Result<Arc<Hub>> {
        Self::create(source, home, profile, false).await
    }
    pub async fn new_checked(source: Source, home: PathBuf, profile: Profile) -> Result<Arc<Hub>> {
        Self::create(source, home, profile, true).await
    }
    async fn create(source: Source, home: PathBuf, profile: Profile, strict: bool) -> Result<Arc<Hub>> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let env = BuildEnv { stats: Arc::new(Stats::default()), reload: tx, fake_pool: Default::default() };
        let core = build(source.apply(profile), &home, &env).await?;
        if strict && !core.warnings.is_empty() {
            core.shutdown.cancel();
            anyhow::bail!("configuration could not be compiled without omissions");
        }
        let hub = Arc::new(Hub { core: RwLock::new(Arc::new(core)), source, home, env, reload_lock: Default::default() });
        hub.install();
        // Providers ask for a reload when their content changes.
        let weak = Arc::downgrade(&hub);
        tokio::spawn(async move {
            while rx.recv().await.is_some() {
                while rx.try_recv().is_ok() {}
                let Some(hub) = weak.upgrade() else { break };
                if let Err(e) = hub.reload(None).await {
                    tracing::warn!("reload after provider update failed: {e:#}");
                }
            }
        });
        Ok(hub)
    }

    pub fn core(&self) -> Arc<Core> {
        self.core.read().unwrap().clone()
    }

    pub fn home(&self) -> &std::path::Path {
        &self.home
    }

    /// Process-wide state that follows the current core.
    fn install(&self) {
        crate::net::set_resolver(self.core().dns.clone());
        crate::net::set_tailscale_bypass(self.core().general.tailscale_bypass);
    }

    /// Rebuilds the core from the config file (or `payload`) and swaps it in.
    /// Node selections and the current mode carry over.
    pub async fn reload(&self, payload: Option<String>) -> Result<()> {
        let _guard = self.reload_lock.lock().await;
        let raw = match payload {
            Some(p) => p,
            None => {
                let path = self.source.path.as_ref().context("no config file to reload")?;
                std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
            }
        };
        let profile = config::parse_any(&raw)?;
        self.replace(profile, false, true).await
    }

    /// Mobile passes a fully validated immutable snapshot, without parse_any's
    /// lossy sanitization. A failed build never replaces the current core.
    pub async fn reload_checked(&self, profile: Profile, inherit_mode: bool) -> Result<()> {
        let _guard = self.reload_lock.lock().await;
        self.replace(profile, true, inherit_mode).await
    }
    async fn replace(&self, profile: Profile, strict: bool, inherit_mode: bool) -> Result<()> {
        let new = build(self.source.apply(profile), &self.home, &self.env).await?;
        if strict && !new.warnings.is_empty() {
            new.shutdown.cancel();
            anyhow::bail!("configuration could not be compiled without omissions");
        }
        let old = self.core();
        if inherit_mode { *new.tunnel.mode.write().unwrap() = old.tunnel.mode(); }
        for name in &old.tunnel.reg.order {
            let (Some(o), Some(n)) = (old.tunnel.reg.get(name), new.tunnel.reg.get(name)) else { continue };
            if let (Some(og), Some(ng)) = (o.as_group(), n.as_group()) {
                ng.restore_selection(&og.now());
                ng.inherit_cursor(og);
                // A mobile network rebuild defers probes. Preserve only known
                // availability of unchanged nodes under the same probe policy;
                // history stays empty, so old samples are not presented as new.
                if ng.cfg.health_initial_delay>1 && ng.cfg.kind==og.cfg.kind && ng.cfg.url==og.cfg.url && ng.cfg.proxies==og.cfg.proxies {
                    for member in &ng.cfg.proxies {
                        let same=match(old.tunnel.reg.configs.get(member),new.tunnel.reg.configs.get(member)) {
                            (Some(a),Some(b))=>matches!((serde_json::to_value(a),serde_json::to_value(b)),(Ok(a),Ok(b)) if a==b),
                            _=>false,
                        };
                        if same {if let Some(alive)=old.tunnel.reg.delays.known_alive(member) {new.tunnel.reg.delays.inherit_alive(member,alive);}}
                    }
                }
            }
        }
        for w in &new.warnings {
            tracing::warn!("{w}");
        }
        *self.core.write().unwrap() = Arc::new(new);
        self.install();
        old.shutdown.cancel();
        tracing::info!("configuration reloaded");
        Ok(())
    }
}

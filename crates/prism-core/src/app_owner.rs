//! Platform socket ownership is separate from desktop process-name lookup.
use crate::tunnel::Network;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock, RwLock},
};
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AppOwner {
    pub uid: u32,
    pub packages: Vec<String>,
}
pub type Lookup = Arc<dyn Fn(Network, SocketAddr, SocketAddr) -> Option<AppOwner> + Send + Sync>;
static LOOKUP: OnceLock<RwLock<Option<Lookup>>> = OnceLock::new();
pub fn enabled() -> bool {
    LOOKUP.get().is_some_and(|v| v.read().unwrap_or_else(|p| p.into_inner()).is_some())
}
pub fn install(callback: Option<Lookup>) {
    *LOOKUP
        .get_or_init(Default::default)
        .write()
        .unwrap_or_else(|p| p.into_inner()) = callback;
}
pub fn find(network: Network, local: SocketAddr, remote: SocketAddr) -> Option<Arc<AppOwner>> {
    let callback = LOOKUP
        .get_or_init(Default::default)
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()?;
    let owner = callback(network, local, remote)?;
    if owner.packages.len() > 64 || owner.packages.iter().any(|p| p.len() > 255) {
        return None;
    }
    Some(Arc::new(owner))
}

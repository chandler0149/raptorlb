use dashmap::DashMap;
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(feature = "fast-hash")]
type FastBuildHasher = rustc_hash::FxBuildHasher;
#[cfg(not(feature = "fast-hash"))]
type FastBuildHasher = std::collections::hash_map::RandomState;

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub enum ClientId {
    Ip(std::net::IpAddr),
    Unix,
}

impl std::fmt::Display for ClientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientId::Ip(ip) => write!(f, "{}", ip),
            ClientId::Unix => write!(f, "unix"),
        }
    }
}

#[repr(align(64))]
#[derive(Default)]
pub struct ClientStats {
    pub total_connections: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

#[derive(Serialize)]
pub struct ClientStatsView {
    pub ip: String,
    pub total_connections: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

const CLIENT_STATS_HIGH_WATERMARK: usize = 4096;
const CLIENT_STATS_PRUNE_TARGET: usize = 2048;

struct PruningResetGuard(Arc<AtomicBool>);
impl Drop for PruningResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
pub struct ClientStatsManager {
    map: Arc<DashMap<ClientId, Arc<ClientStats>, FastBuildHasher>>,
    approx_len: Arc<std::sync::atomic::AtomicUsize>,
    is_pruning: Arc<AtomicBool>,
    /// Lock-free dedicated fast-path slot for all Unix domain socket connections.
    unix_stats: Arc<ClientStats>,
}

impl ClientStatsManager {
    pub fn new() -> Self {
        Self {
            map: Arc::new(DashMap::with_hasher(FastBuildHasher::default())),
            approx_len: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            is_pruning: Arc::new(AtomicBool::new(false)),
            unix_stats: Arc::new(ClientStats::default()),
        }
    }

    #[inline]
    pub fn get_or_create(&self, id: &ClientId) -> Arc<ClientStats> {
        if matches!(id, ClientId::Unix) {
            return Arc::clone(&self.unix_stats);
        }
        if let Some(stats) = self.map.get(id) {
            return stats.clone();
        }
        if self.approx_len.load(Ordering::Relaxed) >= CLIENT_STATS_HIGH_WATERMARK
            && !self.is_pruning.swap(true, Ordering::Acquire)
        {
            let this = self.clone();
            std::thread::spawn(move || {
                let _guard = PruningResetGuard(this.is_pruning.clone());
                this.prune_to(CLIENT_STATS_PRUNE_TARGET);
            });
        }
        let mut inserted = false;
        let res = self
            .map
            .entry(id.clone())
            .or_insert_with(|| {
                inserted = true;
                Arc::new(ClientStats::default())
            })
            .clone();
        if inserted {
            self.approx_len.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn prune_to(&self, limit: usize) {
        let len = self.map.len();
        if len <= limit {
            self.approx_len.store(len, Ordering::Relaxed);
            return;
        }
        let mut entries: Vec<_> = self
            .map
            .iter()
            .map(|entry| {
                let stats = entry.value();
                let score = stats.tx_bytes.load(Ordering::Relaxed)
                    + stats.rx_bytes.load(Ordering::Relaxed)
                    + stats.total_connections.load(Ordering::Relaxed);
                (entry.key().clone(), score)
            })
            .collect();
        entries.sort_unstable_by_key(|(_, score)| std::cmp::Reverse(*score));
        for (client_id, _) in entries.into_iter().skip(limit) {
            self.map.remove(&client_id);
        }
        self.approx_len.store(self.map.len(), Ordering::Relaxed);
    }

    pub fn get_views(&self) -> Vec<ClientStatsView> {
        let mut views: Vec<_> = self
            .map
            .iter()
            .map(|entry| {
                let stats = entry.value();
                ClientStatsView {
                    ip: entry.key().to_string(),
                    total_connections: stats.total_connections.load(Ordering::Relaxed),
                    tx_bytes: stats.tx_bytes.load(Ordering::Relaxed),
                    rx_bytes: stats.rx_bytes.load(Ordering::Relaxed),
                }
            })
            .collect();

        let unix_conns = self.unix_stats.total_connections.load(Ordering::Relaxed);
        if unix_conns > 0 {
            views.push(ClientStatsView {
                ip: "unix".to_string(),
                total_connections: unix_conns,
                tx_bytes: self.unix_stats.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: self.unix_stats.rx_bytes.load(Ordering::Relaxed),
            });
        }

        // Sort by data usage (tx + rx) descending
        views.sort_unstable_by_key(|v| std::cmp::Reverse(v.tx_bytes + v.rx_bytes));
        views.truncate(100);
        views
    }
}

#[repr(align(64))]
#[derive(Default)]
pub struct DomainStats {
    pub total_connections: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

#[derive(Serialize)]
pub struct DomainStatsView {
    pub domain: String,
    pub total_connections: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

const DOMAIN_STATS_HIGH_WATERMARK: usize = 512;
const DOMAIN_STATS_PRUNE_TARGET: usize = 256;

#[derive(Clone)]
pub struct DomainStatsManager {
    map: Arc<DashMap<String, Arc<DomainStats>, FastBuildHasher>>,
    approx_len: Arc<std::sync::atomic::AtomicUsize>,
    is_pruning: Arc<AtomicBool>,
}

impl DomainStatsManager {
    pub fn new() -> Self {
        Self {
            map: Arc::new(DashMap::with_capacity_and_hasher(
                DOMAIN_STATS_HIGH_WATERMARK,
                FastBuildHasher::default(),
            )),
            approx_len: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            is_pruning: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn get_or_create(&self, domain: &str) -> Arc<DomainStats> {
        if let Some(stats) = self.map.get(domain) {
            return stats.clone();
        }

        if self.approx_len.load(Ordering::Relaxed) >= DOMAIN_STATS_HIGH_WATERMARK
            && !self.is_pruning.swap(true, Ordering::Acquire)
        {
            let this = self.clone();
            std::thread::spawn(move || {
                let _guard = PruningResetGuard(this.is_pruning.clone());
                this.prune_to(DOMAIN_STATS_PRUNE_TARGET);
            });
        }

        let mut inserted = false;
        let res = self
            .map
            .entry(domain.to_string())
            .or_insert_with(|| {
                inserted = true;
                Arc::new(DomainStats::default())
            })
            .clone();
        if inserted {
            self.approx_len.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn prune_to(&self, limit: usize) {
        let len = self.map.len();
        if len <= limit {
            self.approx_len.store(len, Ordering::Relaxed);
            return;
        }

        let mut entries: Vec<_> = self
            .map
            .iter()
            .map(|entry| {
                let stats = entry.value();
                let score = stats.tx_bytes.load(Ordering::Relaxed)
                    + stats.rx_bytes.load(Ordering::Relaxed)
                    + stats.total_connections.load(Ordering::Relaxed);
                (entry.key().clone(), score)
            })
            .collect();

        // Sort descending by score
        entries.sort_unstable_by_key(|(_, score)| std::cmp::Reverse(*score));

        // Remove elements that fall outside the top 'limit'
        for (domain, _) in entries.into_iter().skip(limit) {
            self.map.remove(&domain);
        }
        self.approx_len.store(self.map.len(), Ordering::Relaxed);
    }

    pub fn increment_block(&self, domain: &str) {
        let stats = self.get_or_create(domain);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get_views(&self) -> Vec<DomainStatsView> {
        let mut views: Vec<_> = self
            .map
            .iter()
            .map(|entry| {
                let stats = entry.value();
                DomainStatsView {
                    domain: entry.key().clone(),
                    total_connections: stats.total_connections.load(Ordering::Relaxed),
                    tx_bytes: stats.tx_bytes.load(Ordering::Relaxed),
                    rx_bytes: stats.rx_bytes.load(Ordering::Relaxed),
                }
            })
            .collect();
        // Sort by data usage (tx + rx) or connection count descending
        views.sort_unstable_by_key(|v| {
            std::cmp::Reverse(v.tx_bytes + v.rx_bytes + v.total_connections)
        });
        views.truncate(15);
        views
    }
}

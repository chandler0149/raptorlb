use dashmap::DashMap;
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(feature = "fast-hash")]
type FastBuildHasher = rustc_hash::FxBuildHasher;
#[cfg(not(feature = "fast-hash"))]
type FastBuildHasher = std::collections::hash_map::RandomState;

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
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
        // Snapshot (ClientId, Arc<ClientStats>) quickly so shard read locks are released
        // before formatting IP strings and sorting.
        let snapshot: Vec<(ClientId, Arc<ClientStats>)> = self
            .map
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect();

        let mut views: Vec<_> = snapshot
            .into_iter()
            .map(|(id, stats)| ClientStatsView {
                ip: id.to_string(),
                total_connections: stats.total_connections.load(Ordering::Relaxed),
                tx_bytes: stats.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: stats.rx_bytes.load(Ordering::Relaxed),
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

/// Live metadata and kill-switch token for an active relayed connection.
///
/// Stores lightweight `Copy` / `Arc<str>` / `TargetAddr` fields directly and defers
/// `String` formatting and `Utc::now()` conversion until `list()` is called, keeping
/// the per-connection datapath fast.
pub struct ActiveConnection {
    pub id: u64,
    pub client: ClientId,
    pub inbound: Arc<str>,
    pub protocol: &'static str,
    pub target: crate::outbound::TargetAddr,
    pub backend: Arc<str>,
    pub started_instant: std::time::Instant,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub cancel: tokio_util::sync::CancellationToken,
}

/// Serializable view of an active connection for `GET /api/connections`.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveConnectionView {
    pub id: u64,
    pub client: String,
    pub inbound: String,
    pub protocol: &'static str,
    pub target: String,
    pub backend: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub duration_secs: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// RAII guard that automatically removes an active connection entry when the relay exits.
pub struct ActiveConnectionGuard {
    id: u64,
    map: Arc<DashMap<u64, Arc<ActiveConnection>, FastBuildHasher>>,
    pub conn: Arc<ActiveConnection>,
}

impl ActiveConnectionGuard {
    #[inline]
    pub fn cancel(&self) -> &tokio_util::sync::CancellationToken {
        &self.conn.cancel
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.map.remove(&self.id);
    }
}

/// Lock-free registry of live active connections supporting inspection and kill-switch cancellation.
#[derive(Clone)]
pub struct ActiveConnectionManager {
    next_id: Arc<AtomicU64>,
    map: Arc<DashMap<u64, Arc<ActiveConnection>, FastBuildHasher>>,
}

impl ActiveConnectionManager {
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            map: Arc::new(DashMap::with_hasher(FastBuildHasher::default())),
        }
    }

    pub fn register(
        &self,
        client: ClientId,
        inbound: Arc<str>,
        protocol: &'static str,
        target: crate::outbound::TargetAddr,
        backend: Arc<str>,
    ) -> ActiveConnectionGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let conn = Arc::new(ActiveConnection {
            id,
            client,
            inbound,
            protocol,
            target,
            backend,
            started_instant: std::time::Instant::now(),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            cancel: tokio_util::sync::CancellationToken::new(),
        });
        self.map.insert(id, Arc::clone(&conn));
        ActiveConnectionGuard {
            id,
            map: Arc::clone(&self.map),
            conn,
        }
    }

    pub fn list(&self) -> Vec<ActiveConnectionView> {
        // Snapshot Arc handles first so DashMap shard read locks are released
        // before formatting Strings and sorting.
        let snapshot: Vec<Arc<ActiveConnection>> =
            self.map.iter().map(|entry| Arc::clone(entry.value())).collect();

        let now_instant = std::time::Instant::now();
        let now_utc = chrono::Utc::now();
        let mut views: Vec<ActiveConnectionView> = snapshot
            .into_iter()
            .map(|c| {
                let elapsed = now_instant.saturating_duration_since(c.started_instant);
                let started_at = now_utc
                    - chrono::Duration::from_std(elapsed).unwrap_or_else(|_| chrono::Duration::zero());
                ActiveConnectionView {
                    id: c.id,
                    client: c.client.to_string(),
                    inbound: c.inbound.to_string(),
                    protocol: c.protocol,
                    target: c.target.to_string(),
                    backend: c.backend.to_string(),
                    started_at,
                    duration_secs: elapsed.as_secs(),
                    bytes_up: c.bytes_up.load(Ordering::Relaxed),
                    bytes_down: c.bytes_down.load(Ordering::Relaxed),
                }
            })
            .collect();
        views.sort_unstable_by_key(|v| std::cmp::Reverse(v.bytes_up + v.bytes_down));
        views
    }

    pub fn kill(&self, id: u64) -> bool {
        let token = self.map.get(&id).map(|entry| entry.value().cancel.clone());
        if let Some(cancel) = token {
            cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn kill_all(&self) -> usize {
        let tokens: Vec<tokio_util::sync::CancellationToken> = self
            .map
            .iter()
            .map(|entry| entry.value().cancel.clone())
            .collect();
        let count = tokens.len();
        for cancel in tokens {
            cancel.cancel();
        }
        count
    }
}

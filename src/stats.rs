use dashmap::DashMap;
use rustc_hash::FxHashMap;
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

static NEXT_MANAGER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_WORKER_SLOT: AtomicUsize = AtomicUsize::new(0);

const CONN_SHARD_COUNT: usize = 64;
const CONN_SHARD_MASK: usize = CONN_SHARD_COUNT - 1;
const L1_CACHE_SLOTS: usize = 8;

thread_local! {
    /// Unique slot per OS thread; low 6 bits select the thread's exclusive
    /// `ActiveConnectionManager` shard (eliminating cross-core contention).
    static THREAD_SLOT: usize = NEXT_WORKER_SLOT.fetch_add(1, Ordering::Relaxed);
    /// Thread-local monotonically increasing sequence for connection IDs (zero global atomic bounce).
    static LOCAL_CONN_SEQ: Cell<u64> = const { Cell::new(1) };

    /// 8-slot thread-local L1 cache for hot client IP stats (keyed by manager id + prune epoch).
    static CLIENT_L1_CACHE: RefCell<[(u64, u64, ClientId, Option<Arc<ClientStats>>); L1_CACHE_SLOTS]> =
        const { RefCell::new([const { (0, 0, ClientId::Unix, None) }; L1_CACHE_SLOTS]) };
    static CLIENT_L1_NEXT: Cell<usize> = const { Cell::new(0) };

    /// 8-slot thread-local L1 cache for hot parent-domain stats (keyed by manager id + prune epoch).
    static DOMAIN_L1_CACHE: RefCell<[(u64, u64, Option<Arc<str>>, Option<Arc<DomainStats>>); L1_CACHE_SLOTS]> =
        const { RefCell::new([const { (0, 0, None, None) }; L1_CACHE_SLOTS]) };
    static DOMAIN_L1_NEXT: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn next_thread_local_conn_id() -> (u64, usize) {
    let slot = THREAD_SLOT.with(|s| *s);
    let seq = LOCAL_CONN_SEQ.with(|c| {
        let v = c.get();
        c.set(v.wrapping_add(1).max(1));
        v
    });
    let id = (seq << 16) | ((slot as u64) & 0xFFFF);
    let shard = slot & CONN_SHARD_MASK;
    (id, shard)
}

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
    mgr_id: u64,
    map: Arc<DashMap<ClientId, Arc<ClientStats>, FastBuildHasher>>,
    approx_len: Arc<AtomicUsize>,
    prune_epoch: Arc<AtomicU64>,
    is_pruning: Arc<AtomicBool>,
    /// Lock-free dedicated fast-path slot for all Unix domain socket connections.
    unix_stats: Arc<ClientStats>,
    /// Control-plane runtime handle used for background pruning so pruning never runs on worker cores.
    ancillary_handle: Option<tokio::runtime::Handle>,
}

impl ClientStatsManager {
    pub fn new() -> Self {
        Self::with_ancillary_handle(None)
    }

    pub fn with_ancillary_handle(ancillary_handle: Option<tokio::runtime::Handle>) -> Self {
        Self {
            mgr_id: NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            map: Arc::new(DashMap::with_hasher(FastBuildHasher::default())),
            approx_len: Arc::new(AtomicUsize::new(0)),
            prune_epoch: Arc::new(AtomicU64::new(1)),
            is_pruning: Arc::new(AtomicBool::new(false)),
            unix_stats: Arc::new(ClientStats::default()),
            ancillary_handle,
        }
    }

    #[inline]
    pub fn get_or_create(&self, id: &ClientId) -> Arc<ClientStats> {
        if matches!(id, ClientId::Unix) {
            return Arc::clone(&self.unix_stats);
        }

        // Fast path: thread-local L1 cache (0 DashMap locks on repeat client IPs).
        let epoch = self.prune_epoch.load(Ordering::Relaxed);
        let mgr_id = self.mgr_id;
        if let Some(hit) = CLIENT_L1_CACHE.with(|cache| {
            let entries = cache.borrow();
            for (m, ep, cached_id, stats) in entries.iter() {
                if *m == mgr_id && *ep == epoch && cached_id == id {
                    return stats.as_ref().map(Arc::clone);
                }
            }
            None
        }) {
            return hit;
        }

        let res = if let Some(stats) = self.map.get(id) {
            stats.clone()
        } else {
            if self.approx_len.load(Ordering::Relaxed) >= CLIENT_STATS_HIGH_WATERMARK
                && !self.is_pruning.swap(true, Ordering::Acquire)
            {
                let this = self.clone();
                let job = move || {
                    let _guard = PruningResetGuard(this.is_pruning.clone());
                    this.prune_to(CLIENT_STATS_PRUNE_TARGET);
                };
                if let Some(ref handle) = self.ancillary_handle {
                    handle.spawn_blocking(job);
                } else {
                    std::thread::spawn(job);
                }
            }
            let mut inserted = false;
            let res = self
                .map
                .entry(*id)
                .or_insert_with(|| {
                    inserted = true;
                    Arc::new(ClientStats::default())
                })
                .clone();
            if inserted {
                self.approx_len.fetch_add(1, Ordering::Relaxed);
            }
            res
        };

        CLIENT_L1_CACHE.with(|cache| {
            let idx = CLIENT_L1_NEXT.with(|n| {
                let i = n.get();
                n.set((i + 1) % L1_CACHE_SLOTS);
                i
            });
            cache.borrow_mut()[idx] = (mgr_id, epoch, *id, Some(Arc::clone(&res)));
        });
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
                (*entry.key(), score)
            })
            .collect();
        entries.sort_unstable_by_key(|(_, score)| std::cmp::Reverse(*score));
        for (client_id, _) in entries.into_iter().skip(limit) {
            self.map.remove(&client_id);
        }
        self.prune_epoch.fetch_add(1, Ordering::Release);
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
    mgr_id: u64,
    map: Arc<DashMap<Arc<str>, Arc<DomainStats>, FastBuildHasher>>,
    approx_len: Arc<AtomicUsize>,
    prune_epoch: Arc<AtomicU64>,
    is_pruning: Arc<AtomicBool>,
    /// Control-plane runtime handle used for background pruning so pruning never runs on worker cores.
    ancillary_handle: Option<tokio::runtime::Handle>,
}

impl DomainStatsManager {
    pub fn new() -> Self {
        Self::with_ancillary_handle(None)
    }

    pub fn with_ancillary_handle(ancillary_handle: Option<tokio::runtime::Handle>) -> Self {
        Self {
            mgr_id: NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            map: Arc::new(DashMap::with_capacity_and_hasher(
                DOMAIN_STATS_HIGH_WATERMARK,
                FastBuildHasher::default(),
            )),
            approx_len: Arc::new(AtomicUsize::new(0)),
            prune_epoch: Arc::new(AtomicU64::new(1)),
            is_pruning: Arc::new(AtomicBool::new(false)),
            ancillary_handle,
        }
    }

    pub fn get_or_create(&self, domain: &str) -> Arc<DomainStats> {
        // Fast path: thread-local L1 cache (0 DashMap locks on repeat parent domains).
        let epoch = self.prune_epoch.load(Ordering::Relaxed);
        let mgr_id = self.mgr_id;
        if let Some(hit) = DOMAIN_L1_CACHE.with(|cache| {
            let entries = cache.borrow();
            for (m, ep, cached_dom, stats) in entries.iter() {
                if *m == mgr_id && *ep == epoch {
                    if let Some(d) = cached_dom {
                        if d.as_ref() == domain {
                            return stats.as_ref().map(Arc::clone);
                        }
                    }
                }
            }
            None
        }) {
            return hit;
        }

        let (key_arc, res) = if let Some(entry) = self.map.get(domain) {
            (Arc::clone(entry.key()), Arc::clone(entry.value()))
        } else {
            if self.approx_len.load(Ordering::Relaxed) >= DOMAIN_STATS_HIGH_WATERMARK
                && !self.is_pruning.swap(true, Ordering::Acquire)
            {
                let this = self.clone();
                let job = move || {
                    let _guard = PruningResetGuard(this.is_pruning.clone());
                    this.prune_to(DOMAIN_STATS_PRUNE_TARGET);
                };
                if let Some(ref handle) = self.ancillary_handle {
                    handle.spawn_blocking(job);
                } else {
                    std::thread::spawn(job);
                }
            }

            let mut inserted = false;
            let key_arc: Arc<str> = Arc::from(domain);
            let res = self
                .map
                .entry(Arc::clone(&key_arc))
                .or_insert_with(|| {
                    inserted = true;
                    Arc::new(DomainStats::default())
                })
                .clone();
            if inserted {
                self.approx_len.fetch_add(1, Ordering::Relaxed);
            }
            (key_arc, res)
        };

        DOMAIN_L1_CACHE.with(|cache| {
            let idx = DOMAIN_L1_NEXT.with(|n| {
                let i = n.get();
                n.set((i + 1) % L1_CACHE_SLOTS);
                i
            });
            cache.borrow_mut()[idx] = (mgr_id, epoch, Some(key_arc), Some(Arc::clone(&res)));
        });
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
                (Arc::clone(entry.key()), score)
            })
            .collect();

        // Sort descending by score
        entries.sort_unstable_by_key(|(_, score)| std::cmp::Reverse(*score));

        // Remove elements that fall outside the top 'limit'
        for (domain, _) in entries.into_iter().skip(limit) {
            self.map.remove(&domain);
        }
        self.prune_epoch.fetch_add(1, Ordering::Release);
        self.approx_len.store(self.map.len(), Ordering::Relaxed);
    }

    pub fn increment_block(&self, domain: &str) {
        let stats = self.get_or_create(domain);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get_views(&self) -> Vec<DomainStatsView> {
        // Snapshot (Arc<str>, Arc<DomainStats>) quickly so shard read locks are released
        // before String conversions and sorting.
        let snapshot: Vec<(Arc<str>, Arc<DomainStats>)> = self
            .map
            .iter()
            .map(|entry| (Arc::clone(entry.key()), Arc::clone(entry.value())))
            .collect();

        let mut views: Vec<_> = snapshot
            .into_iter()
            .map(|(domain, stats)| DomainStatsView {
                domain: domain.to_string(),
                total_connections: stats.total_connections.load(Ordering::Relaxed),
                tx_bytes: stats.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: stats.rx_bytes.load(Ordering::Relaxed),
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

#[repr(align(64))]
struct ConnShard {
    map: parking_lot::Mutex<FxHashMap<u64, Arc<ActiveConnection>>>,
}

/// RAII guard that automatically removes an active connection entry from its
/// worker-local shard when the relay exits.
pub struct ActiveConnectionGuard {
    id: u64,
    shard: usize,
    shards: Arc<Vec<ConnShard>>,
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
        self.shards[self.shard].map.lock().remove(&self.id);
    }
}

/// Per-worker-sharded registry of live active connections supporting inspection and
/// kill-switch cancellation with zero cross-worker lock contention and zero global ID atomics.
#[derive(Clone)]
pub struct ActiveConnectionManager {
    shards: Arc<Vec<ConnShard>>,
}

impl ActiveConnectionManager {
    pub fn new() -> Self {
        let shards = (0..CONN_SHARD_COUNT)
            .map(|_| ConnShard {
                map: parking_lot::Mutex::new(FxHashMap::default()),
            })
            .collect();
        Self {
            shards: Arc::new(shards),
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
        let (id, shard) = next_thread_local_conn_id();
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
        self.shards[shard].map.lock().insert(id, Arc::clone(&conn));
        ActiveConnectionGuard {
            id,
            shard,
            shards: Arc::clone(&self.shards),
            conn,
        }
    }

    pub fn list(&self) -> Vec<ActiveConnectionView> {
        // Snapshot Arc handles per shard quickly so each shard lock is held only
        // for lightweight pointer clones, releasing before String formatting and sorting.
        let mut snapshot = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.map.lock();
            if !guard.is_empty() {
                snapshot.reserve(guard.len());
                for conn in guard.values() {
                    snapshot.push(Arc::clone(conn));
                }
            }
        }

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
        let shard = (id as usize) & CONN_SHARD_MASK;
        let token = self.shards[shard]
            .map
            .lock()
            .get(&id)
            .map(|c| c.cancel.clone());
        if let Some(cancel) = token {
            cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn kill_all(&self) -> usize {
        let mut tokens = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.map.lock();
            if !guard.is_empty() {
                tokens.reserve(guard.len());
                for conn in guard.values() {
                    tokens.push(conn.cancel.clone());
                }
            }
        }
        let count = tokens.len();
        for cancel in tokens {
            cancel.cancel();
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_l1_cache_hit_and_prune_epoch_invalidation() {
        let cm = ClientStatsManager::new();
        let ip1 = ClientId::Ip("10.0.0.1".parse().unwrap());
        let s1 = cm.get_or_create(&ip1);
        let s2 = cm.get_or_create(&ip1);
        assert!(Arc::ptr_eq(&s1, &s2));

        // Force prune to 0 entries and verify L1 cache invalidates via prune_epoch
        cm.prune_to(0);
        let s3 = cm.get_or_create(&ip1);
        assert!(!Arc::ptr_eq(&s1, &s3));

        let dm = DomainStatsManager::new();
        let d1 = dm.get_or_create("example.com");
        let d2 = dm.get_or_create("example.com");
        assert!(Arc::ptr_eq(&d1, &d2));

        dm.prune_to(0);
        let d3 = dm.get_or_create("example.com");
        assert!(!Arc::ptr_eq(&d1, &d3));
    }

    #[test]
    fn test_active_connection_manager_cross_thread_sharding() {
        let mgr = ActiveConnectionManager::new();
        let mgr_t1 = mgr.clone();
        let mgr_t2 = mgr.clone();

        let (tx1, rx1) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let t1 = std::thread::spawn(move || {
            let g = mgr_t1.register(
                ClientId::Ip("10.0.0.1".parse().unwrap()),
                Arc::from("socks5"),
                "SOCKS5",
                crate::outbound::TargetAddr::Domain("a.com".to_string(), 443),
                Arc::from("b1"),
            );
            tx1.send(g.conn.id).unwrap();
            let _ = done_rx.recv();
            assert!(g.cancel().is_cancelled());
        });

        let id1 = rx1.recv().unwrap();
        let g2 = mgr_t2.register(
            ClientId::Ip("10.0.0.2".parse().unwrap()),
            Arc::from("http"),
            "HTTP",
            crate::outbound::TargetAddr::Domain("b.com".to_string(), 80),
            Arc::from("b2"),
        );
        assert_ne!(id1, g2.conn.id);
        assert_eq!(mgr.list().len(), 2);

        assert!(mgr.kill(id1));
        assert!(!g2.cancel().is_cancelled());
        done_tx.send(()).unwrap();
        t1.join().unwrap();

        assert_eq!(mgr.list().len(), 1);
        drop(g2);
        assert_eq!(mgr.list().len(), 0);
    }
}

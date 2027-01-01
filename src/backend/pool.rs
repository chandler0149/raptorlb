//! Backend pool management with health state tracking.
//!
//! Maintains an ordered list of SOCKS5h backends, their health status,
//! a ring-buffer of recent health check results, and cumulative traffic
//! counters updated atomically by the relay tasks.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use chrono::Utc;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::config::{BackendConfig, GroupConfig};
use crate::outbound::BackendStream;
use crate::scheduler::*;
use std::collections::HashMap;

use super::refill::refill_pool_task;
use crate::backend::{health_status::*, info::*, stats::*};

pub(super) struct BackendPoolInner {
    pub(super) entries: Vec<BackendEntry>,
    pub(super) groups: Vec<Group>,
    pub(super) failover_order: Vec<Target>,
}

/// A single backend entry: info + status + traffic counters.
#[derive(Debug)]
pub struct BackendEntry {
    pub info: Arc<BackendInfo>,
    pub status: Arc<parking_lot::Mutex<BackendStatus>>,
    pub circuit: Arc<AtomicCircuitState>,
    pub traffic: Arc<TrafficCounters>,
    /// Pre-authenticated connection pool.
    /// `flume::Receiver` is Clone + Send + Sync, so no Mutex is needed.
    pub pool_rx: flume::Receiver<BackendStream>,
    /// Wakes `refill_pool_task` when a pooled connection is consumed.
    pub refill_notify: Arc<tokio::sync::Notify>,
    /// Cancels this entry's `refill_pool_task` when the backend is removed.
    pub cancel: CancellationToken,
    pub rt_chg_signal: tokio::sync::watch::Receiver<u64>,
}

/// Result of a single pool acquisition attempt.
///
/// Returned by `BackendPool::get_pooled_connection` in a single RwLock read,
/// so callers never need a separate `get_traffic_counters` call.
pub struct PooledConn {
    /// A pre-authenticated stream, or `None` if the pool was empty.
    pub stream: Option<BackendStream>,
    /// Traffic counters for this backend — cheap to clone (Arc).
    pub traffic: Arc<TrafficCounters>,
}

#[derive(Debug)]
pub struct BackendHotPath {
    pub pool_rx: flume::Receiver<BackendStream>,
    pub refill_notify: Arc<tokio::sync::Notify>,
    pub traffic: Arc<TrafficCounters>,
    pub status: Arc<parking_lot::Mutex<BackendStatus>>,
    pub circuit: Arc<AtomicCircuitState>,
    pub info_name: Arc<str>,
    pub force_healthy: bool,
    pub unhealthy_threshold: u32,
    pub recover_threshold: u32,
    pub hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    pub hooks: Arc<Vec<String>>,
}

/// Thread-safe backend pool.

#[derive(Clone)]
pub struct BackendPool {
    pub(super) inner: Arc<RwLock<BackendPoolInner>>,
    cached: Arc<ArcSwap<CachedCandidates>>,
    route_map: Arc<ArcSwap<HashMap<String, usize>>>,
    route_caches: Arc<ArcSwap<Vec<Arc<CachedCandidates>>>>,
    pub hot_paths: Arc<ArcSwap<Vec<BackendHotPath>>>,
    pub inbound_stats: Arc<parking_lot::Mutex<Vec<Arc<InboundStats>>>>,
    pub frpc_status: Arc<parking_lot::Mutex<Vec<FrpcServerStatusView>>>,
    pub rt_chg_signal: tokio::sync::watch::Receiver<u64>,
    pub filter_manager: Arc<crate::filter::FilterManager>,
    pub ancillary_handle: tokio::runtime::Handle,
    pub client_manager: crate::stats::ClientStatsManager,
    pub domain_manager: crate::stats::DomainStatsManager,
    pub conn_manager: crate::stats::ActiveConnectionManager,
    pub db_path: Option<String>,
}

impl BackendPool {
    /// Create a new backend pool from config.
    pub fn new(
        configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
        rt_chg_signal: tokio::sync::watch::Receiver<u64>,
        filter_config: &crate::config::FilterConfig,
        ancillary_handle: tokio::runtime::Handle,
        active_routes: std::collections::HashSet<String>,
        db_path: Option<String>,
        hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    ) -> anyhow::Result<Self> {
        let mut persisted_states = std::collections::HashMap::new();
        let mut group_states = std::collections::HashMap::new();
        let mut group_orders: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut persisted_failover_order: Option<Vec<String>> = None;

        let mut db_conn = None;
        if let Some(ref path) = db_path {
            if let Some(parent) = std::path::Path::new(path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            db_conn = rusqlite::Connection::open(path).ok();
        }

        if let Some(conn) = db_conn {
            let _ = conn.execute(
                "CREATE TABLE IF NOT EXISTS backend_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                [],
            );
            if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM backend_state") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                }) {
                    for row in rows.flatten() {
                        persisted_states.insert(row.0, row.1);
                    }
                }
            }
            let _ = conn.execute(
                "CREATE TABLE IF NOT EXISTS group_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                [],
            );
            if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM group_state") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                }) {
                    for row in rows.flatten() {
                        group_states.insert(row.0, row.1);
                    }
                }
            }
            let (loaded_group_orders, loaded_failover_order) = load_persisted_orders(&conn);
            group_orders = loaded_group_orders;
            persisted_failover_order = loaded_failover_order;
        } else if db_path.is_some() {
            tracing::warn!(
                "Failed to open {} for reading backend states",
                db_path.as_ref().unwrap()
            );
        }

        let mut route_map_inner = HashMap::new();
        for route in active_routes {
            let next_idx = route_map_inner.len();
            route_map_inner.entry(route).or_insert(next_idx);
        }
        for cfg in configs {
            if let Some(ref via_name) = cfg.via {
                let next_idx = route_map_inner.len();
                route_map_inner.entry(via_name.clone()).or_insert(next_idx);
            }
        }

        let mut entries = Vec::with_capacity(configs.len());
        let mut pending_refills = Vec::with_capacity(configs.len());
        for (i, cfg) in configs.iter().enumerate() {
            let mut info = BackendInfo::from_config(cfg, i, global_bind_interface)?;
            if let Some(ref via_name) = info.via {
                info.via_route_idx = route_map_inner.get(via_name).copied();
            }
            let info_arc = Arc::new(info);
            let cancel = CancellationToken::new();
            let (tx, rx) = flume::bounded(info_arc.pool_size.max(1));
            let refill_notify = Arc::new(tokio::sync::Notify::new());
            let initial_enabled = persisted_states
                .get(&info_arc.name)
                .copied()
                .unwrap_or_else(|| info_arc.enabled.unwrap_or(true));

            let mut status = BackendStatus::default();
            status.enabled = initial_enabled;

            let traffic = Arc::new(TrafficCounters::default());
            let entry = BackendEntry {
                info: Arc::clone(&info_arc),
                status: Arc::new(parking_lot::Mutex::new(status)),
                circuit: Arc::new(AtomicCircuitState::default()),
                traffic: traffic.clone(),
                pool_rx: rx.clone(),
                refill_notify: refill_notify.clone(),
                cancel: cancel.clone(),
                rt_chg_signal: rt_chg_signal.clone(),
            };
            entries.push(entry);
            pending_refills.push(((*info_arc).clone(), tx, rx, refill_notify, cancel));
        }

        let mut dynamic_group_configs = group_configs.to_vec();
        for gc in &mut dynamic_group_configs {
            if let Some(&enabled) = group_states.get(&gc.name) {
                gc.enabled = enabled;
            }
        }

        let (mut groups, mut failover_order) =
            build_groups_and_failover_order(&entries, &dynamic_group_configs, failover_order_cfg);

        apply_persisted_orders(
            &mut groups,
            &mut failover_order,
            &entries,
            &group_orders,
            persisted_failover_order.as_deref(),
        );

        let (cached_subgroups, cached_unhealthy) =
            calculate_candidates(&entries, &groups, &failover_order);

        let cached = Arc::new(ArcSwap::from_pointee(CachedCandidates {
            subgroups: cached_subgroups,
            unhealthy: cached_unhealthy,
        }));

        let hot_paths = entries
            .iter()
            .map(|e| BackendHotPath {
                pool_rx: e.pool_rx.clone(),
                refill_notify: e.refill_notify.clone(),
                traffic: Arc::clone(&e.traffic),
                status: Arc::clone(&e.status),
                circuit: Arc::clone(&e.circuit),
                info_name: Arc::from(e.info.name.as_str()),
                force_healthy: e.info.force_healthy,
                unhealthy_threshold: e.info.unhealthy_threshold,
                recover_threshold: e.info.recover_threshold,
                hook_tx: hook_tx.clone(),
                hooks: Arc::new(e.info.hooks.clone()),
            })
            .collect::<Vec<_>>();
        let hot_paths = Arc::new(ArcSwap::from_pointee(hot_paths));

        let filter_config = filter_config.clone();

        let mut initial_route_caches = vec![
            Arc::new(CachedCandidates {
                subgroups: Vec::new(),
                unhealthy: vec![]
            });
            route_map_inner.len()
        ];
        for (name, &idx) in &route_map_inner {
            let (subgroups, gu) = calculate_route_candidates(name, &entries, &groups);
            initial_route_caches[idx] = Arc::new(CachedCandidates {
                subgroups,
                unhealthy: gu,
            });
        }
        let route_map = Arc::new(ArcSwap::from_pointee(route_map_inner));
        let route_caches = Arc::new(ArcSwap::from_pointee(initial_route_caches));

        let pool = Self {
            inner: Arc::new(RwLock::new(BackendPoolInner {
                entries,
                groups,
                failover_order,
            })),
            cached,
            route_map,
            route_caches,
            hot_paths,
            inbound_stats: Arc::new(parking_lot::Mutex::new(Vec::new())),
            frpc_status: Arc::new(parking_lot::Mutex::new(Vec::new())),
            rt_chg_signal: rt_chg_signal.clone(),
            filter_manager: Arc::new(crate::filter::FilterManager::new(
                &filter_config,
                db_path.as_deref(),
            )),
            ancillary_handle: ancillary_handle.clone(),
            client_manager: crate::stats::ClientStatsManager::with_ancillary_handle(Some(
                ancillary_handle.clone(),
            )),
            domain_manager: crate::stats::DomainStatsManager::with_ancillary_handle(Some(
                ancillary_handle.clone(),
            )),
            conn_manager: crate::stats::ActiveConnectionManager::new(),
            db_path,
        };

        // Spawn refill tasks after BackendPool is fully constructed so `via` backends
        // can pre-warm pooled connections through their configured backend/group.
        for (info, tx, rx, notify, cancel) in pending_refills {
            ancillary_handle.spawn(refill_pool_task(
                info,
                tx,
                rx,
                notify,
                cancel,
                rt_chg_signal.clone(),
                pool.clone(),
            ));
        }

        Ok(pool)
    }

    /// Register a new inbound listener dynamically or return existing stats if already registered.
    pub fn register_inbound(
        &self,
        name: String,
        listen: String,
        inbound_type: String,
    ) -> Arc<InboundStats> {
        let mut stats_list = self.inbound_stats.lock();
        if let Some(existing) = stats_list.iter().find(|s| s.listen == listen) {
            return Arc::clone(existing);
        }
        let stats = Arc::new(InboundStats {
            name: Arc::from(name),
            listen,
            inbound_type,
            forwards: arc_swap::ArcSwap::from_pointee(Vec::new()),
            total_connections: AtomicU64::new(0),
            active_connections: AtomicI64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        });
        stats_list.push(Arc::clone(&stats));
        stats
    }

    /// Set the configured remote frpc forwards on an inbound listener.
    pub fn set_inbound_forwards(&self, listen: &str, forwards: Vec<InboundForwardView>) {
        let stats_list = self.inbound_stats.lock();
        if let Some(existing) = stats_list.iter().find(|s| s.listen == listen) {
            existing.forwards.store(Arc::new(forwards));
        }
    }

    /// Hot-reload the backend list from new configs.
    ///
    /// - Backends whose endpoint + name match an existing entry keep their
    ///   `Arc<TrafficCounters>` and pool channel (warm pool, preserved history).
    /// - New backends are cold-started with fresh counters and a new pool.
    /// - Removed backends have their `CancellationToken` cancelled, which causes
    ///   `refill_pool_task` to exit cleanly after its current iteration.
    ///
    /// Returns `(added, removed, kept)` counts for logging.
    pub async fn reload(
        &self,
        new_configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
        hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    ) -> anyhow::Result<(usize, usize, usize)> {
        let mut persisted_states = std::collections::HashMap::new();
        let mut group_states = std::collections::HashMap::new();
        let mut group_orders: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut persisted_failover_order: Option<Vec<String>> = None;
        if let Some(ref path) = self.db_path {
            if let Ok(conn) = rusqlite::Connection::open(path) {
                if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM backend_state") {
                    if let Ok(rows) = stmt.query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                    }) {
                        for row in rows.flatten() {
                            persisted_states.insert(row.0, row.1);
                        }
                    }
                }
                if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM group_state") {
                    if let Ok(rows) = stmt.query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                    }) {
                        for row in rows.flatten() {
                            group_states.insert(row.0, row.1);
                        }
                    }
                }
                let (loaded_group_orders, loaded_failover_order) = load_persisted_orders(&conn);
                group_orders = loaded_group_orders;
                persisted_failover_order = loaded_failover_order;
            }
        }

        let mut updated_route_map = (**self.route_map.load()).clone();
        for cfg in new_configs {
            if let Some(ref via_name) = cfg.via {
                let next_idx = updated_route_map.len();
                updated_route_map.entry(via_name.clone()).or_insert(next_idx);
            }
        }

        // Parse and validate ALL BackendInfo objects (including TLS connector setup
        // and Shadowsocks key derivation) BEFORE acquiring `self.inner.write()` so
        // control-plane readers aren't stalled during heavy config parsing.
        let mut parsed_new_infos = Vec::with_capacity(new_configs.len());
        for (i, cfg) in new_configs.iter().enumerate() {
            let mut new_info = BackendInfo::from_config(cfg, i, global_bind_interface)?;
            if let Some(ref via_name) = new_info.via {
                new_info.via_route_idx = updated_route_map.get(via_name).copied();
            }
            parsed_new_infos.push(Arc::new(new_info));
        }

        let mut guard = self.inner.write().await;

        let mut new_entries: Vec<BackendEntry> = Vec::with_capacity(parsed_new_infos.len());
        let mut pending_refills = Vec::new();
        let mut added = 0usize;
        let mut kept = 0usize;

        for new_info_arc in parsed_new_infos {
            // Look for a matching existing entry (same endpoint + name).
            let existing_pos = guard.entries.iter().position(|e| {
                e.info.name == new_info_arc.name
                    && e.info.endpoint.display() == new_info_arc.endpoint.display()
            });

            if let Some(pos) = existing_pos {
                // Reuse the existing entry — just update pool_size on the info.
                // We swap it out of the vec to move it into new_entries.
                let mut entry = guard.entries.swap_remove(pos);

                let transport_or_pool_changed = entry.info.username != new_info_arc.username
                    || entry.info.password != new_info_arc.password
                    || entry.info.pool_size != new_info_arc.pool_size
                    || entry.info.via != new_info_arc.via
                    || entry.info.bind_interface != new_info_arc.bind_interface
                    || entry.info.server_name != new_info_arc.server_name
                    || entry.info.tls_connector.is_some() != new_info_arc.tls_connector.is_some()
                    || entry.info.tcp_congestion != new_info_arc.tcp_congestion
                    || entry.info.is_shadowsocks() != new_info_arc.is_shadowsocks()
                    || entry.info.is_anytls() != new_info_arc.is_anytls()
                    || entry.info.is_direct() != new_info_arc.is_direct();

                if let Some(new_enabled) = new_info_arc.enabled {
                    entry.status.lock().enabled = new_enabled;
                }

                entry.info = Arc::clone(&new_info_arc);

                if transport_or_pool_changed {
                    // Cancel old refill task
                    entry.cancel.cancel();

                    // Create fresh cancel token, notify, and channel
                    let new_cancel = CancellationToken::new();
                    let (tx, rx) = flume::bounded(new_info_arc.pool_size.max(1));
                    let new_notify = Arc::new(tokio::sync::Notify::new());

                    entry.pool_rx = rx.clone();
                    entry.refill_notify = new_notify.clone();
                    entry.cancel = new_cancel.clone();

                    pending_refills.push((
                        (*new_info_arc).clone(),
                        tx,
                        rx,
                        new_notify,
                        new_cancel,
                        entry.rt_chg_signal.clone(),
                    ));
                }

                new_entries.push(entry);
                kept += 1;
            } else {
                // Brand-new backend.
                let cancel = CancellationToken::new();
                let (tx, rx) = flume::bounded(new_info_arc.pool_size.max(1));
                let refill_notify = Arc::new(tokio::sync::Notify::new());

                let initial_enabled = persisted_states
                    .get(&new_info_arc.name)
                    .copied()
                    .unwrap_or_else(|| new_info_arc.enabled.unwrap_or(true));

                let mut status = BackendStatus::default();
                status.enabled = initial_enabled;

                let traffic = Arc::new(TrafficCounters::default());
                let entry = BackendEntry {
                    info: Arc::clone(&new_info_arc),
                    status: Arc::new(parking_lot::Mutex::new(status)),
                    circuit: Arc::new(AtomicCircuitState::default()),
                    traffic: traffic.clone(),
                    pool_rx: rx.clone(),
                    refill_notify: refill_notify.clone(),
                    cancel: cancel.clone(),
                    rt_chg_signal: self.rt_chg_signal.clone(),
                };
                new_entries.push(entry);
                pending_refills.push((
                    (*new_info_arc).clone(),
                    tx,
                    rx,
                    refill_notify,
                    cancel,
                    self.rt_chg_signal.clone(),
                ));
                added += 1;
            }
        }

        // Whatever remains in `guard.entries` was not matched — cancel their refill tasks.
        let removed = guard.entries.len();
        for old_entry in guard.entries.drain(..) {
            old_entry.cancel.cancel();
        }

        let mut dynamic_group_configs = group_configs.to_vec();
        for gc in &mut dynamic_group_configs {
            if let Some(&enabled) = group_states.get(&gc.name) {
                gc.enabled = enabled;
            }
        }

        let (mut groups, mut failover_order) =
            build_groups_and_failover_order(&new_entries, &dynamic_group_configs, failover_order_cfg);

        apply_persisted_orders(
            &mut groups,
            &mut failover_order,
            &new_entries,
            &group_orders,
            persisted_failover_order.as_deref(),
        );

        let (cached_subgroups, cached_unhealthy) =
            calculate_candidates(&new_entries, &groups, &failover_order);

        self.cached.store(Arc::new(CachedCandidates {
            subgroups: cached_subgroups,
            unhealthy: cached_unhealthy,
        }));

        let hot_paths_vec = new_entries
            .iter()
            .map(|e| BackendHotPath {
                pool_rx: e.pool_rx.clone(),
                refill_notify: e.refill_notify.clone(),
                traffic: Arc::clone(&e.traffic),
                status: Arc::clone(&e.status),
                circuit: Arc::clone(&e.circuit),
                info_name: Arc::from(e.info.name.as_str()),
                force_healthy: e.info.force_healthy,
                unhealthy_threshold: e.info.unhealthy_threshold,
                recover_threshold: e.info.recover_threshold,
                hook_tx: hook_tx.clone(),
                hooks: Arc::new(e.info.hooks.clone()),
            })
            .collect::<Vec<_>>();
        self.hot_paths.store(Arc::new(hot_paths_vec));

        let mut new_route_caches = vec![
            Arc::new(CachedCandidates {
                subgroups: Vec::new(),
                unhealthy: vec![]
            });
            updated_route_map.len()
        ];
        for (name, &idx) in &updated_route_map {
            let (subgroups, gu) = calculate_route_candidates(name, &new_entries, &groups);
            new_route_caches[idx] = Arc::new(CachedCandidates {
                subgroups,
                unhealthy: gu,
            });
        }
        self.route_map.store(Arc::new(updated_route_map));
        self.route_caches.store(Arc::new(new_route_caches));

        guard.entries = new_entries;
        guard.groups = groups;
        guard.failover_order = failover_order;

        // Spawn refill tasks after route_map, route_caches, and hot_paths are updated.
        for (info, tx, rx, notify, cancel, rt_sig) in pending_refills {
            self.ancillary_handle.spawn(refill_pool_task(
                info,
                tx,
                rx,
                notify,
                cancel,
                rt_sig,
                self.clone(),
            ));
        }

        Ok((added, removed, kept))
    }

    /// Try to acquire a connection from the pre-authenticated pool.
    ///
    /// Returns a [`PooledConn`] containing:
    /// - `stream`: the pooled `BackendStream` if one was available, or `None` if the pool was empty.
    /// - `traffic`: an `Arc` to the backend's counters, obtained in the **same** lock acquisition.
    ///
    /// Callers must not call `get_traffic_counters` separately; use the returned `Arc` directly.
    /// Returns `None` only if `index` is out of bounds (never happens in practice).
    pub fn get_pooled_connection(&self, index: usize) -> Option<PooledConn> {
        let hot_paths = self.hot_paths.load();
        hot_paths.get(index).map(|hp| {
            let stream = hp.pool_rx.try_recv().ok();
            if stream.is_some() {
                hp.refill_notify.notify_one();
            }
            PooledConn {
                stream,
                traffic: Arc::clone(&hp.traffic),
            }
        })
    }

    /// Return a clone of the `Arc<TrafficCounters>` for the given backend index.
    ///
    /// Callers hold this `Arc` across the relay lifetime and update it directly
    /// without taking the pool lock again.
    pub fn get_traffic_counters(&self, index: usize) -> Option<Arc<TrafficCounters>> {
        let hot_paths = self.hot_paths.load();
        hot_paths.get(index).map(|hp| Arc::clone(&hp.traffic))
    }

    /// Get the info of all backends with their index, current health, and enabled state.
    /// Returns (index, BackendInfo, is_healthy, is_enabled) for each backend in priority order.
    pub async fn get_backends_in_order(&self) -> Vec<(usize, Arc<BackendInfo>, bool, bool)> {
        let guard = self.inner.read().await;
        guard
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let status = e.status.lock();
                (i, e.info.clone(), status.healthy, status.enabled)
            })
            .collect()
    }

    #[allow(dead_code)]
    pub async fn get_candidates(
        &self,
    ) -> (
        Vec<(usize, u32, Arc<BackendInfo>)>,
        Vec<(usize, u32, Arc<BackendInfo>)>,
    ) {
        let guard = self.cached.load();
        let h: Vec<_> = guard
            .subgroups
            .iter()
            .flat_map(|sg| sg.healthy.clone())
            .collect();
        (h, guard.unhealthy.clone())
    }

    /// Get the array index for a given route name to use in O(1) lookups.
    pub fn get_route_index(&self, route: &str) -> Option<usize> {
        self.route_map.load().get(route).copied()
    }

    /// Get a lock-free guard to cached candidates for a specific route index.
    /// Falls back to global candidates if no route index is provided.
    pub fn get_route_candidates(&self, route_idx: Option<usize>) -> Arc<CachedCandidates> {
        if let Some(idx) = route_idx {
            let caches = self.route_caches.load();
            if let Some(cached) = caches.get(idx) {
                return cached.clone();
            }
        }
        self.cached.load_full()
    }

    /// Returns `true` if the passive circuit breaker for `index` is currently open.
    ///
    /// Completely lock-free on the datapath hot path (single atomic load when closed).
    #[inline]
    pub fn is_circuit_open(&self, index: usize) -> bool {
        let hot_paths = self.hot_paths.load();
        hot_paths
            .get(index)
            .is_some_and(|hp| !hp.force_healthy && hp.circuit.is_open())
    }

    /// Record a real-traffic connection success for passive circuit-breaker tracking.
    ///
    /// Completely lock-free on the happy path; only acquires `hp.status` when closing
    /// a previously-open circuit breaker.
    #[inline]
    pub fn record_connect_success(&self, index: usize) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            hp.circuit
                .passive_successes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if hp
                .circuit
                .circuit_open_until_ms
                .load(std::sync::atomic::Ordering::Relaxed)
                != 0
            {
                hp.circuit.close();
                let mut status = hp.status.lock();
                status.circuit_open_until = None;
                status.circuit_trip_count = 0;
            }
        }
    }

    /// Record a real-traffic connection failure for passive circuit-breaker tracking.
    /// Trips the circuit breaker open (with exponential backoff) on high failure rate
    /// and updates unhealthy threshold/history/hooks in a single lock acquisition.
    pub fn record_connect_failure(&self, index: usize, error: &str) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            if hp.force_healthy {
                return;
            }
            let recent_successes = hp
                .circuit
                .passive_successes
                .swap(0, std::sync::atomic::Ordering::Relaxed);
            let mut status = hp.status.lock();
            if let Some(backoff) = status.record_passive_failure_with_successes(recent_successes) {
                hp.circuit.set_open_for(backoff);
                tracing::warn!(
                    backend = %hp.info_name,
                    backoff_secs = backoff.as_secs(),
                    error = %error,
                    "passive circuit breaker tripped open"
                );
            }
            apply_unhealthy_locked(&mut status, hp, error);
        }
    }

    /// Mark a backend as healthy only if `index` still refers to `expected_name` (prevents stale reload indices).
    pub fn mark_healthy_checked(
        &self,
        index: usize,
        expected_name: &str,
        latency: Duration,
        handshake_latency: Option<Duration>,
    ) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            if hp.info_name.as_ref() != expected_name {
                return;
            }
        } else {
            return;
        }
        self.mark_healthy(index, latency, handshake_latency);
    }

    /// Mark a backend as unhealthy only if `index` still refers to `expected_name` (prevents stale reload indices).
    pub fn mark_unhealthy_checked(&self, index: usize, expected_name: &str, error: &str) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            if hp.info_name.as_ref() != expected_name {
                return;
            }
        } else {
            return;
        }
        self.mark_unhealthy(index, error);
    }

    /// Mark a backend as healthy with measured latency.
    ///
    /// Lock-free: accesses status via the `hot_paths` ArcSwap, avoiding the async RwLock.
    pub fn mark_healthy(
        &self,
        index: usize,
        latency: Duration,
        handshake_latency: Option<Duration>,
    ) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            let mut status = hp.status.lock();
            let was_unhealthy = !status.healthy;
            status.last_check = Some(Instant::now());
            status.last_latency = Some(latency);
            status.update_ewma(latency);
            if handshake_latency.is_some() {
                status.last_handshake_latency = handshake_latency;
            }
            status.consecutive_successes += 1;
            status.total_checks += 1;
            status.successful_checks += 1;
            if status.consecutive_successes >= hp.recover_threshold {
                if was_unhealthy {
                    if let Some(tx) = &hp.hook_tx {
                        let ts = chrono::Utc::now().timestamp();
                        let _ = tx.send(crate::hook::HookEvent::BackendRecovered(hp.info_name.to_string(), hp.hooks.as_ref().clone(), ts));
                    }
                }
                status.healthy = true;
                status.circuit_open_until = None;
                status.circuit_trip_count = 0;
                hp.circuit.close();
            }
            status.consecutive_failures = 0;

            let result = HealthCheckResult {
                timestamp: Utc::now(),
                success: true,
                latency_ms: Some(latency.as_millis() as u64),
                handshake_latency_ms: handshake_latency.map(|d| d.as_millis() as u64),
                error: None,
            };
            push_history(&mut status.history, result);

            if was_unhealthy {
                tracing::info!(
                    backend = %hp.info_name,
                    latency_ms = latency.as_millis() as u64,
                    "backend recovered"
                );
            }
        }
    }

    /// Mark a backend as unhealthy with an error message.
    ///
    /// Lock-free: accesses status via the `hot_paths` ArcSwap, avoiding the async RwLock.
    pub fn mark_unhealthy(&self, index: usize, error: &str) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            if hp.force_healthy {
                return;
            }
            let mut status = hp.status.lock();
            apply_unhealthy_locked(&mut status, hp, error);
        }
    }

    /// Dynamically enable or disable a backend by name.
    /// Returns `Ok(true)` if found, `Ok(false)` if not found.
    pub async fn set_backend_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<bool> {
        let guard = self.inner.read().await;
        let mut found = false;
        let mut changed = false;
        for entry in &guard.entries {
            if entry.info.name == name {
                found = true;

                // Idempotent: skip if already in the desired state.
                let current = entry.status.lock().enabled;
                if current == enabled {
                    break;
                }

                // Update the status for the health/candidate selection
                let mut status = entry.status.lock();
                status.enabled = enabled;

                changed = true;

                let name_clone = name.to_string();
                let db_path_clone = self.db_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some(path) = db_path_clone {
                        if let Ok(conn) = rusqlite::Connection::open(&path) {
                            let _ = conn.execute(
                                "CREATE TABLE IF NOT EXISTS backend_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                                [],
                            );
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO backend_state (name, enabled) VALUES (?1, ?2)",
                                rusqlite::params![name_clone, if enabled { 1 } else { 0 }],
                            ) {
                                tracing::error!("Failed to save backend state for {}: {}", name_clone, e);
                            }
                        }
                    }
                });

                break;
            }
        }

        if changed {
            drop(guard);
            self.recalculate_candidates().await;
        }

        Ok(found)
    }

    pub async fn set_group_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<bool> {
        let mut guard = self.inner.write().await;
        let mut found = false;
        let mut changed = false;
        
        for group in &mut guard.groups {
            if group.name == name {
                found = true;
                if group.enabled == enabled {
                    break;
                }
                
                group.enabled = enabled;
                changed = true;
                
                let name_clone = name.to_string();
                let db_path_clone = self.db_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some(path) = db_path_clone {
                        if let Ok(conn) = rusqlite::Connection::open(&path) {
                            let _ = conn.execute(
                                "CREATE TABLE IF NOT EXISTS group_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                                [],
                            );
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO group_state (name, enabled) VALUES (?1, ?2)",
                                rusqlite::params![name_clone, if enabled { 1 } else { 0 }],
                            ) {
                                tracing::error!("Failed to save group state for {}: {}", name_clone, e);
                            }
                        }
                    }
                });
                break;
            }
        }

        if changed {
            drop(guard);
            self.recalculate_candidates().await;
        }

        Ok(found)
    }

    /// Reorder the members of a group according to `desired_order` (by member name).
    /// Any existing members not listed in `desired_order` remain appended in their previous order.
    /// Returns `Ok(Some(canonical_order))` if the group exists, or `Ok(None)` if not found.
    pub async fn reorder_group_members(
        &self,
        name: &str,
        desired_order: &[String],
    ) -> anyhow::Result<Option<Vec<String>>> {
        let mut guard = self.inner.write().await;
        let Some(pos) = guard.groups.iter().position(|g| g.name == name) else {
            return Ok(None);
        };

        let group_names: Vec<String> = guard.groups.iter().map(|g| g.name.clone()).collect();
        let entry_names: Vec<String> = guard.entries.iter().map(|e| e.info.name.clone()).collect();

        let canonical_order = apply_group_member_order(
            &mut guard.groups[pos],
            desired_order,
            &entry_names,
            &group_names,
        );

        let name_clone = name.to_string();
        let order_clone = canonical_order.clone();
        let db_path_clone = self.db_path.clone();
        if db_path_clone.is_some() {
            tokio::task::spawn_blocking(move || {
                if let Some(path) = db_path_clone {
                    if let Ok(conn) = rusqlite::Connection::open(&path) {
                        let _ = conn.execute(
                            "CREATE TABLE IF NOT EXISTS group_order (name TEXT PRIMARY KEY, order_json TEXT)",
                            [],
                        );
                        if let Ok(json) = serde_json::to_string(&order_clone) {
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO group_order (name, order_json) VALUES (?1, ?2)",
                                rusqlite::params![name_clone, json],
                            ) {
                                tracing::error!("Failed to save group order for {}: {}", name_clone, e);
                            }
                        }
                    }
                }
            });
        }

        drop(guard);
        self.recalculate_candidates().await;
        Ok(Some(canonical_order))
    }

    /// Reorder the global default failover order according to `desired_order` (by group or backend name).
    /// Any existing targets not listed in `desired_order` remain appended in their previous order.
    pub async fn reorder_failover_order(
        &self,
        desired_order: &[String],
    ) -> anyhow::Result<Vec<String>> {
        let mut guard = self.inner.write().await;
        let group_names: Vec<String> = guard.groups.iter().map(|g| g.name.clone()).collect();
        let entry_names: Vec<String> = guard.entries.iter().map(|e| e.info.name.clone()).collect();

        let canonical_order = apply_failover_target_order(
            &mut guard.failover_order,
            desired_order,
            &entry_names,
            &group_names,
        );

        let order_clone = canonical_order.clone();
        let db_path_clone = self.db_path.clone();
        if db_path_clone.is_some() {
            tokio::task::spawn_blocking(move || {
                if let Some(path) = db_path_clone {
                    if let Ok(conn) = rusqlite::Connection::open(&path) {
                        let _ = conn.execute(
                            "CREATE TABLE IF NOT EXISTS failover_order_state (id INTEGER PRIMARY KEY CHECK (id = 1), order_json TEXT)",
                            [],
                        );
                        if let Ok(json) = serde_json::to_string(&order_clone) {
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO failover_order_state (id, order_json) VALUES (1, ?1)",
                                rusqlite::params![json],
                            ) {
                                tracing::error!("Failed to save global failover order: {}", e);
                            }
                        }
                    }
                }
            });
        }

        drop(guard);
        self.recalculate_candidates().await;
        Ok(canonical_order)
    }

    pub async fn recalculate_candidates(&self) {
        let guard = self.inner.read().await;
        let (subgroups, cu) =
            calculate_candidates(&guard.entries, &guard.groups, &guard.failover_order);
        self.cached.store(Arc::new(CachedCandidates {
            subgroups,
            unhealthy: cu,
        }));

        let route_map = self.route_map.load();
        let mut new_route_caches = vec![
            Arc::new(CachedCandidates {
                subgroups: Vec::new(),
                unhealthy: vec![]
            });
            route_map.len()
        ];
        for (name, &idx) in route_map.iter() {
            let (subgroups, gu) = calculate_route_candidates(name, &guard.entries, &guard.groups);

            new_route_caches[idx] = Arc::new(CachedCandidates {
                subgroups,
                unhealthy: gu,
            });
        }
        self.route_caches.store(Arc::new(new_route_caches));
    }
}

fn apply_unhealthy_locked(status: &mut BackendStatus, hp: &BackendHotPath, error: &str) {
    let was_healthy = status.healthy;
    // status.healthy will be set to false only if unhealthy_threshold is reached
    status.last_check = Some(Instant::now());
    status.consecutive_failures += 1;
    status.total_checks += 1;
    if status.consecutive_failures >= hp.unhealthy_threshold {
        if was_healthy {
            if let Some(tx) = &hp.hook_tx {
                let ts = chrono::Utc::now().timestamp();
                let _ = tx.send(crate::hook::HookEvent::BackendFailed(
                    hp.info_name.to_string(),
                    hp.hooks.as_ref().clone(),
                    ts,
                ));
            }
        }
        status.healthy = false;
    }
    status.consecutive_successes = 0;

    let result = HealthCheckResult {
        timestamp: Utc::now(),
        success: false,
        latency_ms: None,
        handshake_latency_ms: None,
        error: Some(error.to_string()),
    };
    push_history(&mut status.history, result);

    if was_healthy && !status.healthy {
        tracing::warn!(
            backend = %hp.info_name,
            error = %error,
            "backend became unhealthy"
        );
    }
}

fn push_history(history: &mut VecDeque<HealthCheckResult>, result: HealthCheckResult) {
    if history.len() >= MAX_HISTORY {
        history.pop_front();
    }
    history.push_back(result);
}

fn load_persisted_orders(
    conn: &rusqlite::Connection,
) -> (HashMap<String, Vec<String>>, Option<Vec<String>>) {
    let mut group_orders = HashMap::new();
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS group_order (name TEXT PRIMARY KEY, order_json TEXT)",
        [],
    );
    if let Ok(mut stmt) = conn.prepare("SELECT name, order_json FROM group_order") {
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        }) {
            for (name, json) in rows.flatten() {
                if let Ok(order) = serde_json::from_str::<Vec<String>>(&json) {
                    group_orders.insert(name, order);
                }
            }
        }
    }

    let mut failover_order = None;
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS failover_order_state (id INTEGER PRIMARY KEY CHECK (id = 1), order_json TEXT)",
        [],
    );
    if let Ok(mut stmt) = conn.prepare("SELECT order_json FROM failover_order_state WHERE id = 1") {
        if let Ok(mut rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            if let Some(Ok(json)) = rows.next() {
                if let Ok(order) = serde_json::from_str::<Vec<String>>(&json) {
                    failover_order = Some(order);
                }
            }
        }
    }

    (group_orders, failover_order)
}

fn apply_group_member_order(
    group: &mut Group,
    desired_order: &[String],
    entry_names: &[String],
    group_names: &[String],
) -> Vec<String> {
    let mut remaining: Vec<(String, GroupMember)> = group
        .members
        .iter()
        .cloned()
        .filter_map(|m| {
            let member_name = match &m {
                GroupMember::Backend(idx, _) => entry_names.get(*idx)?.clone(),
                GroupMember::Group(g_idx, _) => group_names.get(*g_idx)?.clone(),
            };
            Some((member_name, m))
        })
        .collect();

    let mut reordered = Vec::with_capacity(remaining.len());
    let mut canonical = Vec::with_capacity(remaining.len());

    for desired_name in desired_order {
        if let Some(pos) = remaining.iter().position(|(n, _)| n == desired_name) {
            let (n, m) = remaining.remove(pos);
            canonical.push(n);
            reordered.push(m);
        }
    }
    for (n, m) in remaining {
        canonical.push(n);
        reordered.push(m);
    }

    group.members = reordered;
    canonical
}

fn apply_failover_target_order(
    failover_order: &mut Vec<Target>,
    desired_order: &[String],
    entry_names: &[String],
    group_names: &[String],
) -> Vec<String> {
    let mut remaining: Vec<(String, Target)> = failover_order
        .iter()
        .copied()
        .filter_map(|t| {
            let target_name = match t {
                Target::Backend(idx) => entry_names.get(idx)?.clone(),
                Target::Group(g_idx) => group_names.get(g_idx)?.clone(),
            };
            Some((target_name, t))
        })
        .collect();

    let mut reordered = Vec::with_capacity(remaining.len());
    let mut canonical = Vec::with_capacity(remaining.len());

    for desired_name in desired_order {
        if let Some(pos) = remaining.iter().position(|(n, _)| n == desired_name) {
            let (n, t) = remaining.remove(pos);
            canonical.push(n);
            reordered.push(t);
        }
    }
    for (n, t) in remaining {
        canonical.push(n);
        reordered.push(t);
    }

    *failover_order = reordered;
    canonical
}

fn apply_persisted_orders(
    groups: &mut [Group],
    failover_order: &mut Vec<Target>,
    entries: &[BackendEntry],
    group_orders: &HashMap<String, Vec<String>>,
    persisted_failover_order: Option<&[String]>,
) {
    if group_orders.is_empty() && persisted_failover_order.is_none() {
        return;
    }
    let entry_names: Vec<String> = entries.iter().map(|e| e.info.name.clone()).collect();
    let group_names: Vec<String> = groups.iter().map(|g| g.name.clone()).collect();

    for group in groups.iter_mut() {
        if let Some(desired) = group_orders.get(&group.name) {
            apply_group_member_order(group, desired, &entry_names, &group_names);
        }
    }

    if let Some(desired_global) = persisted_failover_order {
        apply_failover_target_order(failover_order, desired_global, &entry_names, &group_names);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use crate::backend::pool::*;
    use crate::config::GroupStrategy;

    fn make_cfg(addr: &str, name: &str) -> BackendConfig {
        BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some(addr.to_string()),
            username: None,
            password: None,
            name: Some(name.to_string()),
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        }
    }

    fn new_test_pool(
        configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
    ) -> anyhow::Result<BackendPool> {
        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        BackendPool::new(
            configs,
            group_configs,
            failover_order_cfg,
            global_bind_interface,
            rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
    }

    #[tokio::test]
    async fn test_urltest_and_failover_strategy() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");
        let b3 = make_cfg("127.0.0.1:8083", "b3");

        // Group 1 uses urltest
        let g1 = GroupConfig {
            name: "group-urltest".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::UrlTest,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        // Group 2 uses failover
        let g2 = GroupConfig {
            name: "group-failover".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![
                crate::config::GroupMemberConfig::String("b2".to_string()),
                crate::config::GroupMemberConfig::String("b3".to_string()),
            ],
        };

        let pool = new_test_pool(
            &[b1, b2, b3],
            &[g1, g2],
            Some(&vec![
                "group-urltest".to_string(),
                "group-failover".to_string(),
            ]),
            None,
        )
        .unwrap();

        // 1. Initially all backends are healthy by default on startup.
        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 3);
        assert!(unhealthy.is_empty());
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
        assert_eq!(healthy[2].2.name, "b3");

        // Explicitly mark b3 unhealthy to test both passes.
        pool.mark_unhealthy(2, "connection error");
        pool.recalculate_candidates().await;

        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(unhealthy.len(), 1);
        assert_eq!(unhealthy[0].2.name, "b3");

        // 2. Mark b1 healthy with 50ms latency, and b2 healthy with 20ms latency.
        // Since group-urltest contains [b1, b2], and is urltest strategy,
        // it should select b2 first (20ms) then b1 (50ms).
        pool.mark_healthy(0, Duration::from_millis(50), None);
        pool.mark_healthy(1, Duration::from_millis(20), None);
        pool.recalculate_candidates().await;

        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b2"); // b2 first because lower latency!
        assert_eq!(healthy[1].2.name, "b1");

        // b3 is still unhealthy.
        assert_eq!(unhealthy.len(), 1);
        assert_eq!(unhealthy[0].2.name, "b3");

        // 3. Mark b3 healthy too. Group 2 uses failover strategy.
        // Let's test failover order with a different pool where group-failover is first.
        let pool_fo = new_test_pool(
            &[
                make_cfg("127.0.0.1:8081", "b1"),
                make_cfg("127.0.0.1:8082", "b2"),
            ],
            &[GroupConfig {
                name: "group-fo".to_string(),
                enabled: true,
                unhealthy_ratio: 1.0,
                hooks: vec![],
                strategy: GroupStrategy::Failover,
                members: vec![
                    crate::config::GroupMemberConfig::String("b2".to_string()),
                    crate::config::GroupMemberConfig::String("b1".to_string()),
                ],
            }],
            Some(&vec!["group-fo".to_string()]),
            None,
        )
        .unwrap();

        pool_fo.mark_healthy(0, Duration::from_millis(10), None); // b1: 10ms
        pool_fo.mark_healthy(1, Duration::from_millis(100), None); // b2: 100ms
        pool_fo.recalculate_candidates().await;

        // Since strategy is failover, it should keep configured order [b2, b1] regardless of latency!
        let (healthy, _) = pool_fo.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");
    }

    #[tokio::test]
    async fn test_loadbalance_strategy() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let g = GroupConfig {
            name: "group-lb".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::LoadBalance,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        let pool =
            new_test_pool(&[b1, b2], &[g], Some(&vec!["group-lb".to_string()]), None).unwrap();

        // Simulate b1 has more historical connections (total_connections = 10) than b2 (total_connections = 5)
        {
            let guard = pool.inner.read().await;
            guard.entries[0]
                .traffic
                .total_connections
                .store(10, Ordering::Relaxed);
            guard.entries[1]
                .traffic
                .total_connections
                .store(5, Ordering::Relaxed);
        }

        // Recalculate candidates (which runs `calculate_candidates` and caches results)
        pool.recalculate_candidates().await;

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        // b2 should be first because it has fewer historical connections (5 < 10)
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");

        // Now simulate b2 also getting up to 10 connections, but b1 having fewer active connections
        {
            let guard = pool.inner.read().await;
            guard.entries[1]
                .traffic
                .total_connections
                .store(10, Ordering::Relaxed);
            // b1 active connections = 1, b2 active connections = 2
            guard.entries[0]
                .traffic
                .active_connections
                .store(1, Ordering::Relaxed);
            guard.entries[1]
                .traffic
                .active_connections
                .store(2, Ordering::Relaxed);
        }

        pool.recalculate_candidates().await;
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        // b1 should be first because active connections 1 < 2 (since total_connections are equal)
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
    }

    #[tokio::test]
    async fn test_default_global_failover_order() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");
        let b3 = make_cfg("127.0.0.1:8083", "b3");

        // g1 is loadbalance (dynamic)
        let g1 = GroupConfig {
            name: "g-lb".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::LoadBalance,
            members: vec![crate::config::GroupMemberConfig::String("b1".to_string())],
        };

        // g2 is failover (static)
        let g2 = GroupConfig {
            name: "g-fo".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![crate::config::GroupMemberConfig::String("b2".to_string())],
        };

        // b3 is standalone (not in any group)

        // When we build the pool WITHOUT failover_order, the default failover order must be:
        // g-fo (Failover group) first, then g-lb (LoadBalance group) and b3 (standalone)
        let pool = new_test_pool(
            &[b1, b2, b3],
            &[g1, g2],
            None, // No explicit failover order
            None,
        )
        .unwrap();

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 3);
        // Order of healthy backends should be: b2 (from g-fo), b1 (from g-lb), b3 (standalone)
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");
        assert_eq!(healthy[2].2.name, "b3");
    }

    #[tokio::test]
    async fn test_reload_adds_backend_to_group() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let g1 = GroupConfig {
            name: "group-1".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![crate::config::GroupMemberConfig::String("b1".to_string())],
        };

        let pool = new_test_pool(
            &[b1.clone()],
            &[g1.clone()],
            Some(&vec!["group-1".to_string()]),
            None,
        )
        .unwrap();

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].2.name, "b1");

        // Reload with b2 added and b2 added to group-1
        let g1_new = GroupConfig {
            name: "group-1".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        let (added, removed, kept) = pool
            .reload(
                &[b1, b2],
                &[g1_new],
                Some(&vec!["group-1".to_string()]),
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(added, 1);
        assert_eq!(removed, 0);
        assert_eq!(kept, 1);

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
    }

    #[tokio::test]
    async fn test_reload_restarts_refill_task_on_config_change() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");

        let pool = new_test_pool(&[b1.clone()], &[], None, None).unwrap();

        let original_cancel = {
            let guard = pool.inner.read().await;
            assert_eq!(guard.entries[0].info.pool_size, 1);
            assert_eq!(guard.entries[0].info.username, None);
            guard.entries[0].cancel.clone()
        };

        // Reload with b1 having updated pool_size and credentials
        let b1_updated = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("127.0.0.1:8081".to_string()),
            username: Some("new-user".to_string()),
            password: Some("new-pass".to_string()),
            name: Some("b1".to_string()),
            pool_size: 3,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        };

        let (added, removed, kept) = pool
            .reload(&[b1_updated], &[], None, None, None)
            .await
            .unwrap();

        assert_eq!(added, 0);
        assert_eq!(removed, 0);
        assert_eq!(kept, 1);

        let guard = pool.inner.read().await;
        assert_eq!(guard.entries[0].info.pool_size, 3);
        assert_eq!(guard.entries[0].info.username.as_deref(), Some("new-user"));
        assert_eq!(guard.entries[0].info.password.as_deref(), Some("new-pass"));

        let new_cancel = guard.entries[0].cancel.clone();

        // Assert the old refill task cancellation token is cancelled
        assert!(original_cancel.is_cancelled());
        // Assert the new refill task cancellation token is NOT cancelled
        assert!(!new_cancel.is_cancelled());
    }

    #[tokio::test]
    async fn test_bind_interface_fallback() {
        let mut b1 = make_cfg("127.0.0.1:8081", "b1");
        b1.bind_interface = None;

        let mut b2 = make_cfg("127.0.0.1:8082", "b2");
        b2.bind_interface = Some("eno1".to_string());

        // Pool constructed with a global bind interface "eno0"
        let pool = new_test_pool(&[b1, b2], &[], None, Some("eno0")).unwrap();

        let guard = pool.inner.read().await;
        // b1 should resolve to the global bind interface "eno0"
        assert_eq!(
            guard.entries[0].info.bind_interface.as_deref(),
            Some("eno0")
        );
        // b2 should resolve to the backend-specific bind interface "eno1" (override)
        assert_eq!(
            guard.entries[1].info.bind_interface.as_deref(),
            Some("eno1")
        );
    }

    #[tokio::test]
    async fn test_dynamic_enable_disable() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let pool = new_test_pool(&[b1, b2], &[], None, None).unwrap();

        // 1. Initially, both should be enabled and in candidates list.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");

        // 2. Disable b1
        let found = pool.set_backend_enabled("b1", false).await.unwrap();
        assert!(found);

        // b1 should be removed from candidates immediately.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].2.name, "b2");

        // 3. Enable b1 again
        let found = pool.set_backend_enabled("b1", true).await.unwrap();
        assert!(found);

        // b1 should return immediately.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");

        // 4. Try enabling/disabling a non-existent backend
        let found = pool
            .set_backend_enabled("nonexistent", false)
            .await
            .unwrap();
        assert!(!found);
    }

    #[test]
    fn test_uds_backend_endpoint_resolution() {
        // Test UDS resolution for socks5
        let cfg_s5 = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("unix:///tmp/s5.sock".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        };
        let info = BackendInfo::from_config(&cfg_s5, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/s5.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test UDS resolution for shadowsocks (ss)
        let cfg_ss = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "ss".to_string(),
            address: Some("unix:///tmp/ss.sock".to_string()),
            username: Some("chacha20-ietf-poly1305".to_string()),
            password: Some("pass".to_string()),
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        };
        let info = BackendInfo::from_config(&cfg_ss, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/ss.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test legacy uds type
        let cfg_legacy = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "uds".to_string(),
            address: Some("/tmp/legacy.sock".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        };
        let info = BackendInfo::from_config(&cfg_legacy, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/legacy.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test TCP resolution
        let cfg_tcp = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("127.0.0.1:1080".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
            via: None,
            health_check: None,
        };
        let info = BackendInfo::from_config(&cfg_tcp, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Tcp {
                host,
                port,
                resolved_addr,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(*port, 1080);
                assert_eq!(
                    *resolved_addr,
                    Some("127.0.0.1:1080".parse::<std::net::SocketAddr>().unwrap())
                );
            }
            _ => panic!("Expected TCP endpoint"),
        }
    }

    #[tokio::test]
    async fn test_backend_via_chained_socks5_end_to_end() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        /// Minimal mock no-auth SOCKS5 server that increments `hits` and forwards CONNECT.
        async fn spawn_mock_socks5(hits: Arc<AtomicUsize>) -> std::net::SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut client, _)) = listener.accept().await else {
                        break;
                    };
                    let hits = hits.clone();
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        if client.read_exact(&mut greet).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; greet[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        let _ = client.write_all(&[0x05, 0x00]).await;

                        let mut req = [0u8; 4];
                        if client.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let dst: std::net::SocketAddr = match req[3] {
                            0x01 => {
                                let mut b = [0u8; 6];
                                if client.read_exact(&mut b).await.is_err() {
                                    return;
                                }
                                let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                                let port = u16::from_be_bytes([b[4], b[5]]);
                                std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, port))
                            }
                            _ => return,
                        };
                        hits.fetch_add(1, Ordering::SeqCst);
                        let Ok(mut upstream) = TcpStream::connect(dst).await else {
                            return;
                        };
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            });
            addr
        }

        // 1. Target echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. Trampoline proxy B and Exit proxy A
        let hop_b_hits = Arc::new(AtomicUsize::new(0));
        let hop_a_hits = Arc::new(AtomicUsize::new(0));
        let addr_b = spawn_mock_socks5(hop_b_hits.clone()).await;
        let addr_a = spawn_mock_socks5(hop_a_hits.clone()).await;

        let mut cfg_b = make_cfg(&addr_b.to_string(), "via-b");
        cfg_b.pool_size = 2;
        let mut cfg_a = make_cfg(&addr_a.to_string(), "exit-a");
        cfg_a.pool_size = 2;
        cfg_a.via = Some("via-group".to_string());

        let via_group = GroupConfig {
            name: "via-group".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![crate::config::GroupMemberConfig::String("via-b".to_string())],
        };

        // Keep `_route_tx` alive so `refill_pool_task` does not exit on dropped watch sender.
        let (_route_tx, route_rx) = tokio::sync::watch::channel(0u64);
        let pool = BackendPool::new(
            &[cfg_b, cfg_a],
            &[via_group],
            None,
            None,
            route_rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
        .unwrap();

        // Verify resolved via group route index on exit-a and that pooling is preserved (`pool_size == 2`)
        {
            let guard = pool.inner.read().await;
            assert_eq!(guard.entries[1].info.name, "exit-a");
            assert_eq!(guard.entries[1].info.pool_size, 2);
            assert_eq!(guard.entries[1].info.via.as_deref(), Some("via-group"));
            assert!(guard.entries[1].info.via_route_idx.is_some());
        }

        // Wait briefly for refill_pool_task to pre-warm exit-a through via-group (via-b)
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Route directly to exit-a via route_and_connect and confirm pooled connection hit!
        let exit_route = pool
            .get_route_index("exit-a")
            .unwrap_or_else(|| {
                // Use global failover order where exit-a is index 1; or test get_pooled_connection directly
                usize::MAX
            });
        let _ = exit_route;
        let pc = pool.get_pooled_connection(1).unwrap();
        let pooled_stream = pc.stream.expect("exit-a should have a pre-warmed pooled chained connection");
        let exit_info = {
            let guard = pool.inner.read().await;
            Arc::clone(&guard.entries[1].info)
        };

        // Connect through pooled chained stream (exit-a -> via-group (via-b) -> echo_addr)
        let target = crate::outbound::TargetAddr::Ip(echo_addr);
        let mut stream = exit_info
            .connect_target_pooled(pooled_stream, &target)
            .await
            .unwrap();
        stream.write_all(b"hello-trampoline").await.unwrap();
        let mut resp = [0u8; 16];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-trampoline");

        // Both trampoline-b and exit-a MUST have been traversed!
        assert!(hop_b_hits.load(Ordering::SeqCst) >= 1);
        assert!(hop_a_hits.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn test_backend_health_rate_calculation() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let pool = new_test_pool(&[b1], &[], None, None).unwrap();

        // Initially 0 checks -> health_rate is None
        let views = pool.status_views().await;
        assert_eq!(views[0].total_checks, 0);
        assert_eq!(views[0].successful_checks, 0);
        assert_eq!(views[0].health_rate, None);

        // 3 successes + 1 failure => 3 / 4 = 0.75
        pool.mark_healthy(0, Duration::from_millis(25), None);
        pool.mark_healthy(0, Duration::from_millis(30), None);
        pool.mark_unhealthy(0, "timeout");
        pool.mark_healthy(0, Duration::from_millis(20), None);

        let views = pool.status_views().await;
        assert_eq!(views[0].total_checks, 4);
        assert_eq!(views[0].successful_checks, 3);
        assert!((views[0].health_rate.unwrap() - 0.75).abs() < 1e-9);
    }

    #[tokio::test]
    async fn test_ewma_urltest_prefers_stable_node_over_flaky_node() {
        let mut b_flaky = make_cfg("127.0.0.1:8081", "flaky");
        b_flaky.unhealthy_threshold = 5;
        let b_stable = make_cfg("127.0.0.1:8082", "stable");

        let g = GroupConfig {
            name: "g-ewma".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::UrlTest,
            members: vec![
                crate::config::GroupMemberConfig::String("flaky".to_string()),
                crate::config::GroupMemberConfig::String("stable".to_string()),
            ],
        };

        let pool = new_test_pool(&[b_flaky, b_stable], &[g], Some(&vec!["g-ewma".to_string()]), None).unwrap();

        // flaky: 35ms raw latency, but 50% health rate (2 ok, 2 fail) -> penalized score ~70ms
        pool.mark_healthy(0, Duration::from_millis(35), None);
        pool.mark_unhealthy(0, "err1");
        pool.mark_unhealthy(0, "err2");
        pool.mark_healthy(0, Duration::from_millis(35), None);

        // stable: 45ms latency, 100% health rate (4 ok) -> score 45ms
        for _ in 0..4 {
            pool.mark_healthy(1, Duration::from_millis(45), None);
        }

        pool.recalculate_candidates().await;
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "stable");
        assert_eq!(healthy[1].2.name, "flaky");
    }

    #[tokio::test]
    async fn test_passive_circuit_breaker_trip_and_recover() {
        let mut b1 = make_cfg("127.0.0.1:8081", "cb-node");
        b1.unhealthy_threshold = 10; // High active threshold so only passive CB trips
        let pool = new_test_pool(&[b1], &[], None, None).unwrap();

        assert!(!pool.is_circuit_open(0));
        // 3 consecutive real-traffic failures trip passive circuit breaker open
        pool.record_connect_failure(0, "e1");
        pool.record_connect_failure(0, "e2");
        assert!(!pool.is_circuit_open(0));
        pool.record_connect_failure(0, "e3");
        assert!(pool.is_circuit_open(0));

        // Passive success closes circuit breaker immediately
        pool.record_connect_success(0);
        assert!(!pool.is_circuit_open(0));
    }

    #[test]
    fn test_active_connection_manager_and_kill_switch() {
        let mgr = crate::stats::ActiveConnectionManager::new();
        let g1 = mgr.register(
            crate::stats::ClientId::Ip("10.0.0.1".parse().unwrap()),
            Arc::from("SOCKS5 (:1081)"),
            "SOCKS5",
            crate::outbound::TargetAddr::Domain("example.com".to_string(), 443),
            Arc::from("us-east-1"),
        );
        let g2 = mgr.register(
            crate::stats::ClientId::Ip("10.0.0.2".parse().unwrap()),
            Arc::from("HTTP (:8081)"),
            "HTTP",
            crate::outbound::TargetAddr::Domain("google.com".to_string(), 443),
            Arc::from("eu-west-1"),
        );

        assert_eq!(mgr.list().len(), 2);
        assert!(!g1.cancel().is_cancelled());
        assert!(mgr.kill(g1.conn.id));
        assert!(g1.cancel().is_cancelled());
        assert!(!g2.cancel().is_cancelled());

        let killed = mgr.kill_all();
        assert_eq!(killed, 2);
        assert!(g2.cancel().is_cancelled());

        // RAII drop removes entries automatically
        drop(g1);
        assert_eq!(mgr.list().len(), 1);
        drop(g2);
        assert_eq!(mgr.list().len(), 0);
    }

    #[tokio::test]
    async fn test_reorder_group_and_global_failover_order_with_persistence() {
        let db_file = std::env::temp_dir().join(format!(
            "raptorlb_reorder_test_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_file);
        let db_path_str = db_file.to_string_lossy().to_string();

        let configs = vec![
            make_cfg("127.0.0.1:11001", "b1"),
            make_cfg("127.0.0.1:11002", "b2"),
            make_cfg("127.0.0.1:11003", "b3"),
            make_cfg("127.0.0.1:11004", "standalone"),
        ];
        let groups = vec![GroupConfig {
            name: "fo-group".to_string(),
            enabled: true,
            strategy: GroupStrategy::Failover,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
                crate::config::GroupMemberConfig::String("b3".to_string()),
            ],
            unhealthy_ratio: 1.0,
            hooks: vec![],
        }];

        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        let pool = BackendPool::new(
            &configs,
            &groups,
            None,
            None,
            rx.clone(),
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            Some(db_path_str.clone()),
            None,
        )
        .unwrap();

        // Initial order: fo-group (b1, b2, b3), then standalone
        let (h, _) = pool.get_candidates().await;
        let names: Vec<String> = h.iter().map(|(_, _, info)| info.name.clone()).collect();
        assert_eq!(names, vec!["b1", "b2", "b3", "standalone"]);

        // Reorder group members (partial list: b3 first -> remaining b1, b2 preserved in order)
        let new_group_order = pool
            .reorder_group_members("fo-group", &["b3".to_string()])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new_group_order, vec!["b3", "b1", "b2"]);

        // Unknown group returns None
        assert!(
            pool.reorder_group_members("does-not-exist", &["b1".to_string()])
                .await
                .unwrap()
                .is_none()
        );

        // Reorder global default failover order: standalone before fo-group
        let new_global_order = pool
            .reorder_failover_order(&["standalone".to_string(), "fo-group".to_string()])
            .await
            .unwrap();
        assert_eq!(new_global_order, vec!["standalone", "fo-group"]);

        let (h2, _) = pool.get_candidates().await;
        let names2: Vec<String> = h2.iter().map(|(_, _, info)| info.name.clone()).collect();
        assert_eq!(names2, vec!["standalone", "b3", "b1", "b2"]);

        // Allow async SQLite persistence tasks to flush
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Reconstruct pool from same DB and verify both orders persisted
        let pool2 = BackendPool::new(
            &configs,
            &groups,
            None,
            None,
            rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            Some(db_path_str),
            None,
        )
        .unwrap();

        let (h3, _) = pool2.get_candidates().await;
        let names3: Vec<String> = h3.iter().map(|(_, _, info)| info.name.clone()).collect();
        assert_eq!(names3, vec!["standalone", "b3", "b1", "b2"]);

        let _ = std::fs::remove_file(&db_file);
    }
}

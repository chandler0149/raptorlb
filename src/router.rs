use crate::outbound::TargetAddr;
use std::sync::Arc;

thread_local! {
    pub(crate) static LOCAL_WRR_COUNTER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Consolidates high-performance routing and load-balanced/failover backend connection establishment.
///
/// When `route` is `Some`, uses route-specific candidates (bound to a group or backend).
/// When `route` is `None`, uses the global failover order.

/// Extract the parent domain (e.g. "example.com" from "sub.example.com") without allocation.
/// Returns a `&str` slice into the input — zero heap allocation.
pub fn extract_parent_domain_str(host: &str) -> &str {
    let bytes = host.as_bytes();
    let mut dot_count = 0u8;
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'.' {
            dot_count += 1;
            if dot_count == 2 {
                return &host[i + 1..];
            }
        }
    }
    host // single-label or two-label domain — return as-is
}

/// Hash the routing key for consistent-hashing without heap allocation.
fn hash_target_for_ch(target: &TargetAddr) -> u64 {
    use std::hash::{Hash, Hasher};
    #[cfg(feature = "fast-hash")]
    let mut hasher = rustc_hash::FxHasher::default();
    #[cfg(not(feature = "fast-hash"))]
    let mut hasher = std::collections::hash_map::DefaultHasher::new();

    match target {
        TargetAddr::Ip(addr) => addr.ip().hash(&mut hasher),
        TargetAddr::Domain(host, _) => extract_parent_domain_str(host).hash(&mut hasher),
    }
    hasher.finish()
}

/// Compute the rotation start position for a subgroup (0 = no rotation).
fn compute_start(sg: &crate::scheduler::SubGroupCache, target: &TargetAddr) -> usize {
    let len = sg.healthy.len();
    if len == 0 {
        return 0;
    }

    match sg.strategy {
        crate::config::GroupStrategy::ConsistentHashing if !sg.hash_ring.is_empty() => {
            let h = hash_target_for_ch(target);
            let idx = match sg.hash_ring.binary_search_by_key(&h, |(k, _)| *k) {
                Ok(i) => i,
                Err(i) => {
                    if i == sg.hash_ring.len() {
                        0
                    } else {
                        i
                    }
                }
            };
            sg.hash_ring[idx].1 % len
        }
        crate::config::GroupStrategy::WeightedRoundRobin if !sg.wrr_choices.is_empty() => {
            let count = LOCAL_WRR_COUNTER.with(|c| {
                let v = c.get();
                c.set(v.wrapping_add(1));
                v
            });
            sg.wrr_choices[count % sg.wrr_choices.len()]
        }
        _ => 0,
    }
}

/// Zero-allocation lazy iterator over candidates. Borrows from `CachedCandidates`
/// and computes each subgroup's start offset lazily only if previous subgroups fail.
pub struct CandidateIter<'a> {
    subgroups: &'a [crate::scheduler::SubGroupCache],
    target: &'a TargetAddr,
    sg_idx: usize,
    offset: usize,
    current_start: usize,
}

impl<'a> CandidateIter<'a> {
    pub fn new(candidates: &'a crate::scheduler::CachedCandidates, target: &'a TargetAddr) -> Self {
        CandidateIter {
            subgroups: &candidates.subgroups,
            target,
            sg_idx: 0,
            offset: 0,
            current_start: 0,
        }
    }
}

impl<'a> Iterator for CandidateIter<'a> {
    type Item = &'a (usize, u32, Arc<crate::backend::BackendInfo>);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.sg_idx >= self.subgroups.len() {
                return None;
            }
            let sg = &self.subgroups[self.sg_idx];
            let len = sg.healthy.len();
            if len == 0 || self.offset >= len {
                self.sg_idx += 1;
                self.offset = 0;
                continue;
            }
            if self.offset == 0 {
                self.current_start = compute_start(sg, self.target);
            }
            let pos = (self.current_start + self.offset) % len;
            self.offset += 1;
            return Some(&sg.healthy[pos]);
        }
    }
}

pub async fn route_and_connect(
    pool: &crate::backend::BackendPool,
    target: &TargetAddr,
    route_idx: Option<usize>,
) -> Result<
    (
        crate::outbound::BackendStream,
        Arc<crate::backend::TrafficCounters>,
        Arc<str>,
    ),
    anyhow::Error,
> {
    use crate::outbound::BackendStream;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let backend_timeout = Duration::from_secs(10);

    // Use route-specific candidates if a route is bound, otherwise global.
    let candidates = pool.get_route_candidates(route_idx);
    let unhealthy = &candidates.unhealthy;
    // Single lock-free ArcSwap load shared across circuit check, pool checkout,
    // traffic counter, backend name, and passive success recording.
    let hot_paths = pool.hot_paths.load();

    let mut backend_stream: Option<crate::outbound::BackendStream> = None;
    let mut chosen_traffic: Option<Arc<crate::backend::TrafficCounters>> = None;
    let mut chosen_name: Option<Arc<str>> = None;

    let iter = CandidateIter::new(&candidates, target);

    // First pass: try healthy backends whose passive circuit breaker is closed.
    for (index, _, info) in iter {
        let hp = hot_paths.get(*index);
        if let Some(hp) = hp {
            if !hp.force_healthy && hp.circuit.is_open() {
                tracing::debug!(backend = %info.name, "skipping backend with open passive circuit breaker");
                continue;
            }
        }

        let pool_stream = hp.and_then(|hp| {
            let s = hp.pool_rx.try_recv().ok();
            if s.is_some() {
                hp.refill_notify.notify_one();
            }
            s
        });
        let traffic_ref = hp.map(|hp| &hp.traffic);

        let mut try_fresh = true;
        let mut conn_res: std::io::Result<BackendStream> =
            Err(std::io::Error::new(std::io::ErrorKind::Other, "no pool"));

        if let Some(stream) = pool_stream {
            // Fast path: Shadowsocks pooled connect is synchronous (0-RTT) — skip
            // registering/cancelling a tokio::time::timeout timer wheel entry.
            let pooled_res = if info.is_shadowsocks() {
                let ss_cfg = info.ss_config.as_ref().unwrap();
                let ss_ctx = info.ss_context.as_ref().unwrap().clone();
                Ok(crate::outbound::ss_connect_pooled(
                    stream, ss_cfg, ss_ctx, target,
                ))
            } else {
                tokio::time::timeout(backend_timeout, info.connect_target_pooled(stream, target))
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "pooled connect timed out",
                        ))
                    })
            };
            match pooled_res {
                Ok(s) => {
                    tracing::debug!(backend = %info.name, "using pooled connection");
                    if let Some(tc) = traffic_ref {
                        tc.pool_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    try_fresh = false;
                    conn_res = Ok(s);
                }
                Err(e) => {
                    tracing::debug!(
                        backend = %info.name,
                        error = %e,
                        "pooled connection was stale, retrying with fresh connection"
                    );
                    if let Some(tc) = traffic_ref {
                        tc.pool_stale.fetch_add(1, Ordering::Relaxed);
                    }
                    // try_fresh remains true
                }
            }
        } else if !info.is_direct() && info.pool_size > 0 {
            if let Some(tc) = traffic_ref {
                tc.pool_misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        if try_fresh {
            conn_res = tokio::time::timeout(
                backend_timeout,
                info.connect_target_fresh(target, backend_timeout, Some(pool)),
            )
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backend connect timed out",
                ))
            });
        }

        match conn_res {
            Ok(stream) => {
                tracing::debug!(backend = %info.name, target = %target, "connected through backend");
                if let Some(hp) = hp {
                    hp.circuit.passive_successes.fetch_add(1, Ordering::Relaxed);
                    if hp.circuit.circuit_open_until_ms.load(Ordering::Relaxed) != 0 {
                        hp.circuit.close();
                        let mut status = hp.status.lock();
                        status.circuit_open_until = None;
                        status.circuit_trip_count = 0;
                    }
                    chosen_traffic = Some(Arc::clone(&hp.traffic));
                    chosen_name = Some(Arc::clone(&hp.info_name));
                }
                backend_stream = Some(stream);
                break;
            }
            Err(e) => {
                tracing::debug!(backend = %info.name, error = %e, "backend connect failed, trying next");
                pool.record_connect_failure(*index, &format!("connect failed: {}", e));
            }
        }
    }

    // Second pass: try unhealthy / half-open backends as last resort.
    if backend_stream.is_none() {
        for (index, _, info) in unhealthy {
            let result = info
                .connect_target_fresh(target, backend_timeout, Some(pool))
                .await;

            if let Ok(stream) = result {
                tracing::debug!(backend = %info.name, target = %target, "connected through unhealthy backend (fallback)");
                pool.record_connect_success(*index);
                if let Some(hp) = hot_paths.get(*index) {
                    chosen_traffic = Some(Arc::clone(&hp.traffic));
                    chosen_name = Some(Arc::clone(&hp.info_name));
                } else {
                    chosen_traffic = pool.get_traffic_counters(*index);
                    chosen_name = Some(Arc::from(info.name.as_str()));
                }
                backend_stream = Some(stream);
                break;
            }
        }
    }

    if let (Some(stream), Some(traffic), Some(name)) = (backend_stream, chosen_traffic, chosen_name)
    {
        Ok((stream, traffic, name))
    } else {
        anyhow::bail!("all backends failed for {}", target)
    }
}

pub async fn route_and_connect_udp(
    pool: &crate::backend::BackendPool,
    target: &TargetAddr,
    route_idx: Option<usize>,
) -> Result<
    (
        crate::udp::UdpBackendSession,
        std::sync::Arc<crate::backend::TrafficCounters>,
    ),
    anyhow::Error,
> {
    use std::time::Duration;

    let backend_timeout = Duration::from_secs(10);
    let candidates = pool.get_route_candidates(route_idx);
    let iter = CandidateIter::new(&candidates, target);

    for (index, _, info) in iter {
        if !info.udp_enabled {
            continue;
        }

        let traffic = pool.get_traffic_counters(*index).unwrap_or_default();

        if info.is_direct() {
            if let Ok(socket) = crate::udp::create_tuned_udp_socket() {
                return Ok((crate::udp::UdpBackendSession::Direct { socket }, traffic));
            }
        } else if info.is_shadowsocks() {
            let ss_cfg = info.ss_config.as_ref().unwrap();
            let ss_ctx = info.ss_context.as_ref().unwrap().clone();
            // Resolve the real Shadowsocks server endpoint (handles domain-named SS backends
            // where ss_cfg.addr() holds a placeholder 0.0.0.0 address).
            let server_addr = match &info.endpoint {
                crate::backend::BackendEndpoint::Tcp {
                    resolved_addr: Some(sa),
                    ..
                } => *sa,
                crate::backend::BackendEndpoint::Tcp { host, port, .. } => {
                    if let Ok(mut addrs) = tokio::net::lookup_host((host.as_str(), *port)).await {
                        if let Some(addr) = addrs.next() {
                            addr
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            if let Ok(socket) =
                ::shadowsocks::relay::udprelay::ProxySocket::connect(ss_ctx, ss_cfg.as_ref()).await
            {
                return Ok((
                    crate::udp::UdpBackendSession::Shadowsocks {
                        socket,
                        server_addr,
                    },
                    traffic,
                ));
            }
        } else if info.is_anytls() {
            // AnyTLS does not support UDP associate
            continue;
        } else {
            // SOCKS5
            if let Ok(tcp_stream) =
                crate::outbound::connect_endpoint(info, backend_timeout, Some(pool)).await
            {
                let peer_ip = tcp_stream.peer_ip();
                if let Ok(tcp_stream) =
                    crate::outbound::socks5::socks5h_authenticate(tcp_stream, info).await
                {
                    if let Ok((tcp_stream, mut backend_relay_addr)) =
                        crate::outbound::socks5::socks5h_udp_associate(tcp_stream).await
                    {
                        // RFC 1928: if BND.ADDR is unspecified (0.0.0.0 / ::), use the backend's TCP peer IP.
                        if backend_relay_addr.ip().is_unspecified() {
                            if let Some(ip) = peer_ip {
                                backend_relay_addr.set_ip(ip);
                            }
                        }
                        if let Ok(socket) = crate::udp::create_tuned_udp_socket() {
                            return Ok((
                                crate::udp::UdpBackendSession::Socks5 {
                                    socket,
                                    backend_relay_addr,
                                    _tcp: parking_lot::Mutex::new(tcp_stream),
                                    recv_scratch: tokio::sync::Mutex::new(Vec::new()),
                                },
                                traffic,
                            ));
                        }
                    }
                }
            }
        }
    }

    anyhow::bail!("all UDP backends failed for {}", target)
}

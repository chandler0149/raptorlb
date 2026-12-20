//! Periodic health checker for SOCKS5h backends.
//!
//! Spawns a background task that probes each backend at a configurable interval
//! by performing a full SOCKS5 CONNECT to a known target (e.g. www.google.com:80).
//! Measures round-trip latency and updates the backend pool health state.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::backend::BackendPool;
use crate::config::{BackendHealthCheckConfig, HealthCheckConfig};
use crate::outbound::TargetAddr;

/// Target for the health check probe.
#[derive(Clone)]
struct ProbeTarget {
    addr: TargetAddr,
    host: String,
    path: String,
    is_https: bool,
}

/// Resolved effective health check policy for a single backend
/// (per-backend overrides merged over the global `health_check` policy).
#[derive(Debug, Clone, PartialEq, Eq)]
struct EffectiveHealthPolicy {
    interval: Duration,
    timeout: Duration,
    check_target: String,
    use_pool: bool,
}

fn resolve_policy(
    global: &HealthCheckConfig,
    override_cfg: Option<&BackendHealthCheckConfig>,
) -> EffectiveHealthPolicy {
    let interval_secs = override_cfg
        .and_then(|o| o.interval_secs)
        .unwrap_or(global.interval_secs)
        .max(1);
    let timeout_secs = override_cfg
        .and_then(|o| o.timeout_secs)
        .unwrap_or(global.timeout_secs)
        .max(1);
    let check_target = override_cfg
        .and_then(|o| o.check_target.as_ref())
        .cloned()
        .unwrap_or_else(|| global.check_target.clone());
    let use_pool = override_cfg
        .and_then(|o| o.use_pool)
        .unwrap_or(global.use_pool);

    EffectiveHealthPolicy {
        interval: Duration::from_secs(interval_secs),
        timeout: Duration::from_secs(timeout_secs),
        check_target,
        use_pool,
    }
}

struct InFlightGuard {
    in_flight: Arc<parking_lot::Mutex<HashSet<String>>>,
    name: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.lock().remove(&self.name);
    }
}

fn get_or_build_tls_config(slot: &mut Option<Arc<ClientConfig>>) -> Arc<ClientConfig> {
    if let Some(cfg) = slot {
        return Arc::clone(cfg);
    }
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    *slot = Some(Arc::clone(&cfg));
    cfg
}

fn get_or_parse_target(
    cache: &mut HashMap<String, ProbeTarget>,
    url_str: &str,
) -> ProbeTarget {
    if let Some(t) = cache.get(url_str) {
        return t.clone();
    }
    let parsed = match parse_check_target(url_str) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(
                target = %url_str,
                error = %e,
                "failed to parse health check target; using default"
            );
            parse_check_target("http://www.gstatic.com/generate_204").unwrap()
        }
    };
    cache.insert(url_str.to_string(), parsed.clone());
    parsed
}

/// Start the health checker background task.
///
/// Runs until `cancel` is cancelled (hot reload) or the process exits.
/// Each backend uses its own `health_check` override if configured, falling back
/// to the global `config` for any omitted fields.
pub async fn run_health_checker(
    pool: BackendPool,
    config: HealthCheckConfig,
    cancel: CancellationToken,
    mut route_rx: tokio::sync::watch::Receiver<u64>,
) {
    tracing::info!(
        interval_secs = config.interval_secs,
        timeout_secs = config.timeout_secs,
        target = %config.check_target,
        use_pool = config.use_pool,
        "health checker started"
    );

    let mut target_cache: HashMap<String, ProbeTarget> = HashMap::new();
    let mut shared_tls_config: Option<Arc<ClientConfig>> = None;
    let mut last_checked: HashMap<String, Instant> = HashMap::new();
    let in_flight: Arc<parking_lot::Mutex<HashSet<String>>> =
        Arc::new(parking_lot::Mutex::new(HashSet::new()));

    // 1-second scheduler tick so backends with independent `interval_secs`
    // are each probed on their own cadence without spawning extra timer tasks.
    let mut ticker = time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut last_route_check: Option<Instant> = None;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::debug!("health checker cancelled");
                return;
            }
            res = route_rx.changed() => {
                if res.is_err() {
                    return;
                }
                // Debounce/Throttle: run at most once every 2 seconds
                let now = Instant::now();
                let should_run = last_route_check
                    .map(|lc| now.duration_since(lc) >= Duration::from_secs(2))
                    .unwrap_or(true);
                if should_run {
                    tracing::info!("Triggering immediate health check due to default route/network change");
                    schedule_due_backends(
                        &pool,
                        &config,
                        &mut target_cache,
                        &mut shared_tls_config,
                        &mut last_checked,
                        &in_flight,
                        &cancel,
                        true,
                    )
                    .await;
                    last_route_check = Some(Instant::now());
                } else {
                    tracing::debug!("Throttling route change health check trigger");
                }
            }
            _ = ticker.tick() => {
                schedule_due_backends(
                    &pool,
                    &config,
                    &mut target_cache,
                    &mut shared_tls_config,
                    &mut last_checked,
                    &in_flight,
                    &cancel,
                    false,
                )
                .await;
            }
        }
    }
}

/// Spawn health probes for all backends that are due (or all backends when `force` is true).
#[allow(clippy::too_many_arguments)]
async fn schedule_due_backends(
    pool: &BackendPool,
    global_config: &HealthCheckConfig,
    target_cache: &mut HashMap<String, ProbeTarget>,
    shared_tls_config: &mut Option<Arc<ClientConfig>>,
    last_checked: &mut HashMap<String, Instant>,
    in_flight: &Arc<parking_lot::Mutex<HashSet<String>>>,
    cancel: &CancellationToken,
    force: bool,
) {
    let backends = pool.get_backends_in_order().await;
    let now = Instant::now();

    // Prune stale entries for backends removed during hot reload.
    if last_checked.len() > backends.len() {
        let active_names: HashSet<&str> = backends
            .iter()
            .map(|(_, info, _, _)| info.name.as_str())
            .collect();
        last_checked.retain(|name, _| active_names.contains(name.as_str()));
    }

    for (index, info, _healthy, enabled) in backends {
        if !enabled || info.force_healthy {
            continue;
        }

        let policy = resolve_policy(global_config, info.health_check.as_ref());
        let is_due = force
            || last_checked
                .get(&info.name)
                .map(|prev| now.duration_since(*prev) >= policy.interval)
                .unwrap_or(true);
        if !is_due {
            continue;
        }

        {
            let mut active = in_flight.lock();
            if active.contains(&info.name) {
                continue;
            }
            active.insert(info.name.clone());
        }
        last_checked.insert(info.name.clone(), now);

        let target = get_or_parse_target(target_cache, &policy.check_target);
        let tls_config = if target.is_https {
            Some(get_or_build_tls_config(shared_tls_config))
        } else {
            None
        };

        let guard = InFlightGuard {
            in_flight: Arc::clone(in_flight),
            name: info.name.clone(),
        };
        let pool = pool.clone();
        let cancel_c = cancel.clone();

        tokio::spawn(async move {
            let _guard = guard;
            check_single_backend(
                pool,
                index,
                info,
                target,
                policy.timeout,
                policy.use_pool,
                tls_config,
                cancel_c,
            )
            .await;
        });
    }
}

async fn probe_stream(
    stream: crate::outbound::BackendStream,
    target: &ProbeTarget,
    tls_config: &Option<Arc<ClientConfig>>,
) -> std::io::Result<()> {
    if let Some(config) = tls_config {
        let connector = TlsConnector::from(config.clone());
        let domain = ServerName::try_from(target.host.clone()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid DNS name")
        })?;
        let mut tls_stream = connector.connect(domain, stream).await?;
        perform_http_get(&mut tls_stream, target).await?;
    } else {
        let mut stream = stream;
        perform_http_get(&mut stream, target).await?;
    }
    Ok(())
}

async fn probe_pooled(
    info: &crate::backend::BackendInfo,
    pooled_stream: crate::outbound::BackendStream,
    target: &ProbeTarget,
    tls_config: &Option<Arc<ClientConfig>>,
) -> std::io::Result<Duration> {
    let base_latency = pooled_stream.base_latency;
    let attempt_start = Instant::now();
    let stream = info
        .connect_target_pooled(pooled_stream, &target.addr)
        .await?;
    let handshake_latency = base_latency + attempt_start.elapsed();
    probe_stream(stream, target, tls_config).await?;
    Ok(handshake_latency)
}

async fn probe_fresh(
    pool: &BackendPool,
    info: &crate::backend::BackendInfo,
    target: &ProbeTarget,
    timeout: Duration,
    tls_config: &Option<Arc<ClientConfig>>,
) -> std::io::Result<Duration> {
    let attempt_start = Instant::now();
    let stream = info
        .connect_target_fresh(&target.addr, timeout, Some(pool))
        .await?;
    let handshake_latency = attempt_start.elapsed();
    probe_stream(stream, target, tls_config).await?;
    Ok(handshake_latency)
}

#[allow(clippy::too_many_arguments)]
async fn check_single_backend(
    pool: BackendPool,
    index: usize,
    info: Arc<crate::backend::BackendInfo>,
    target: ProbeTarget,
    timeout: Duration,
    use_pool: bool,
    tls_config: Option<Arc<ClientConfig>>,
    cancel: CancellationToken,
) {
    let start = Instant::now();

    let result = async {
        // Prefer a pooled connection when `use_pool` is enabled so health checks
        // rotate/refresh idle pooled sockets and exercise the same path as live traffic
        // (without modifying data-plane pool_hits/pool_misses counters).
        if use_pool {
            let pooled_stream = pool.get_pooled_connection(index).and_then(|pc| pc.stream);
            if let Some(stream) = pooled_stream {
                match probe_pooled(&info, stream, &target, &tls_config).await {
                    Ok(hl) => return Ok(hl),
                    Err(e) => {
                        tracing::debug!(
                            backend = %info.name,
                            error = %e,
                            "pooled connection failed during health check; retrying with fresh connection"
                        );
                        return probe_fresh(&pool, &info, &target, timeout, &tls_config).await;
                    }
                }
            }
        }

        // No pooled connection available (e.g. pool_size == 0 or empty pool):
        // probe fresh, with one retry on transient EOF/reset.
        match probe_fresh(&pool, &info, &target, timeout, &tls_config).await {
            Ok(hl) => Ok(hl),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                tracing::debug!(
                    backend = %info.name,
                    error = %e,
                    "transient EOF/reset during health check; retrying once"
                );
                probe_fresh(&pool, &info, &target, timeout, &tls_config).await
            }
            Err(e) => Err(e),
        }
    };

    let outcome = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(timeout, result) => res,
    };

    if cancel.is_cancelled() {
        return;
    }

    match outcome {
        Ok(Ok(handshake_latency)) => {
            let latency = start.elapsed();
            tracing::debug!(
                backend = %info.name,
                latency_ms = latency.as_millis() as u64,
                "health check passed"
            );
            pool.mark_healthy_checked(index, &info.name, latency, Some(handshake_latency));
        }
        Ok(Err(e)) => {
            tracing::debug!(
                backend = %info.name,
                error = %e,
                "health check failed"
            );
            pool.mark_unhealthy_checked(index, &info.name, &e.to_string());
        }
        Err(_) => {
            tracing::debug!(
                backend = %info.name,
                "health check timed out"
            );
            pool.mark_unhealthy_checked(index, &info.name, "health check timed out");
        }
    }
}

/// Perform a minimal HTTP/1.1 GET request on the stream.
async fn perform_http_get<S>(stream: &mut S, target: &ProbeTarget) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let request = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: curl/8.7.1\r\n\
         Accept: */*\r\n\
         Connection: close\r\n\r\n",
        target.path, target.host
    );

    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = [0u8; 12];
    stream.read_exact(&mut buf).await?;

    if buf.starts_with(b"HTTP/1.1 ") || buf.starts_with(b"HTTP/1.0 ") {
        let status_str = std::str::from_utf8(&buf[9..12]).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP status code")
        })?;
        let status: u16 = status_str.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP status code")
        })?;

        if (200..400).contains(&status) {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("HTTP check failed with status: {}", status),
            ))
        }
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid HTTP response",
        ))
    }
}

/// Parse a URL or "host:port" string into a ProbeTarget.
fn parse_check_target(target_str: &str) -> anyhow::Result<ProbeTarget> {
    let url = if target_str.contains("://") {
        Url::parse(target_str)?
    } else {
        Url::parse(&format!("http://{}", target_str))?
    };

    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing host in target URL"))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let is_https = url.scheme() == "https";

    let mut path = url.path().to_string();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }

    Ok(ProbeTarget {
        addr: TargetAddr::Domain(host.clone(), port),
        host,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            path
        },
        is_https,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_health_check_retries_once_on_transient_early_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let attempt = Arc::new(AtomicUsize::new(0));
        let attempt_c = attempt.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let n = attempt_c.fetch_add(1, AtomicOrdering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    if n == 0 {
                        // First probe hits early EOF (peer closes immediately)
                        drop(s);
                    } else {
                        // Retry succeeds
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let direct_cfg = crate::config::BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "direct".to_string(),
            address: None,
            username: None,
            password: None,
            name: Some("direct-hc".to_string()),
            pool_size: 0,
            bind_interface: None,
            tls: None,
            enabled: Some(true),
            force_healthy: false,
            via: None,
            health_check: None,
        };
        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        let pool = BackendPool::new(
            &[direct_cfg],
            &[],
            None,
            None,
            rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
        .unwrap();

        let info = pool.get_backends_in_order().await[0].1.clone();
        let target = ProbeTarget {
            addr: TargetAddr::Ip(target_addr),
            host: target_addr.ip().to_string(),
            path: "/generate_204".to_string(),
            is_https: false,
        };

        check_single_backend(
            pool.clone(),
            0,
            info,
            target,
            Duration::from_secs(5),
            true,
            None,
            CancellationToken::new(),
        )
        .await;

        assert_eq!(attempt.load(AtomicOrdering::SeqCst), 2);
        let views = pool.status_views().await;
        assert!(views[0].healthy);
        assert_eq!(views[0].successful_checks, 1);
        assert_eq!(views[0].total_checks, 1);
    }

    #[test]
    fn test_resolve_policy_falls_back_to_global_and_applies_overrides() {
        let global = HealthCheckConfig {
            interval_secs: 15,
            timeout_secs: 6,
            check_target: "http://www.gstatic.com/generate_204".to_string(),
            use_pool: true,
        };

        // None -> inherits entire global policy
        let p_default = resolve_policy(&global, None);
        assert_eq!(p_default.interval, Duration::from_secs(15));
        assert_eq!(p_default.timeout, Duration::from_secs(6));
        assert_eq!(p_default.check_target, "http://www.gstatic.com/generate_204");
        assert!(p_default.use_pool);

        // Partial override -> merges with global policy
        let partial = BackendHealthCheckConfig {
            interval_secs: Some(30),
            timeout_secs: None,
            check_target: None,
            use_pool: Some(false),
        };
        let p_partial = resolve_policy(&global, Some(&partial));
        assert_eq!(p_partial.interval, Duration::from_secs(30));
        assert_eq!(p_partial.timeout, Duration::from_secs(6));
        assert_eq!(p_partial.check_target, "http://www.gstatic.com/generate_204");
        assert!(!p_partial.use_pool);

        // Full override
        let full = BackendHealthCheckConfig {
            interval_secs: Some(60),
            timeout_secs: Some(12),
            check_target: Some("https://cp.cloudflare.com/generate_204".to_string()),
            use_pool: Some(false),
        };
        let p_full = resolve_policy(&global, Some(&full));
        assert_eq!(p_full.interval, Duration::from_secs(60));
        assert_eq!(p_full.timeout, Duration::from_secs(12));
        assert_eq!(
            p_full.check_target,
            "https://cp.cloudflare.com/generate_204"
        );
        assert!(!p_full.use_pool);
    }
}

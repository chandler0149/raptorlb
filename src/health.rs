//! Periodic health checker for SOCKS5h backends.
//!
//! Spawns a background task that probes each backend at a configurable interval
//! by performing a full SOCKS5 CONNECT to a known target (e.g. www.google.com:80).
//! Measures round-trip latency and updates the backend pool health state.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::backend::BackendPool;
use crate::config::HealthCheckConfig;
use crate::outbound::TargetAddr;

/// Target for the health check probe.
#[derive(Clone)]
struct ProbeTarget {
    addr: TargetAddr,
    host: String,
    path: String,
    is_https: bool,
}

/// Start the health checker background task.
///
/// Runs until `cancel` is cancelled (hot reload) or the process exits.
pub async fn run_health_checker(
    pool: BackendPool,
    config: HealthCheckConfig,
    cancel: CancellationToken,
    mut route_rx: tokio::sync::watch::Receiver<u64>,
) {
    let interval = Duration::from_secs(config.interval_secs);
    let timeout = Duration::from_secs(config.timeout_secs);

    // Parse the check target into a ProbeTarget.
    let check_target = match parse_check_target(&config.check_target) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(target = %config.check_target, error = %e, "failed to parse health check target; using default");
            parse_check_target("http://www.gstatic.com/generate_204").unwrap()
        }
    };

    tracing::info!(
        interval_secs = config.interval_secs,
        timeout_secs = config.timeout_secs,
        target = %config.check_target,
        "health checker started"
    );

    // Build TLS ClientConfig once instead of cloning ~140 root certs on every check cycle.
    let tls_config = if check_target.is_https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Some(Arc::new(config))
    } else {
        None
    };

    let mut ticker = time::interval(interval);
    let mut last_check: Option<Instant> = None;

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
                let should_run = last_check
                    .map(|lc| now.duration_since(lc) >= Duration::from_secs(2))
                    .unwrap_or(true);
                if should_run {
                    tracing::info!("Triggering immediate health check due to default route/network change");
                    check_all_backends(&pool, &check_target, timeout, &tls_config, &cancel).await;
                    last_check = Some(Instant::now());
                } else {
                    tracing::debug!("Throttling route change health check trigger");
                }
            }
            _ = ticker.tick() => {
                check_all_backends(&pool, &check_target, timeout, &tls_config, &cancel).await;
                last_check = Some(Instant::now());
            }
        }
    }
}

/// Probe all backends concurrently.
async fn check_all_backends(
    pool: &BackendPool,
    target: &ProbeTarget,
    timeout: Duration,
    tls_config: &Option<Arc<ClientConfig>>,
    cancel: &CancellationToken,
) {
    let backends = pool.get_backends_in_order().await;
    let mut handles = Vec::with_capacity(backends.len());

    for (index, info, _healthy, enabled) in backends {
        if !enabled || info.force_healthy {
            continue;
        }
        let pool = pool.clone();
        let target = target.clone();
        let info = info.clone();
        let tls_config = tls_config.clone();
        let cancel_c = cancel.clone();

        handles.push(tokio::spawn(check_single_backend(
            pool, index, info, target, timeout, tls_config, cancel_c,
        )));
    }

    // Wait for all checks to complete (or exit promptly on cancellation).
    for handle in handles {
        let _ = handle.await;
    }
}

async fn probe_once(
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
    Ok(handshake_latency)
}

async fn check_single_backend(
    pool: BackendPool,
    index: usize,
    info: Arc<crate::backend::BackendInfo>,
    target: ProbeTarget,
    timeout: Duration,
    tls_config: Option<Arc<ClientConfig>>,
    cancel: CancellationToken,
) {
    let start = Instant::now();

    let result = async {
        // Probe with a fresh connection so health checks verify end-to-end
        // reachability without stealing pre-warmed connections or polluting
        // data-plane pool_hits / pool_misses / pool_stale counters.
        // Retry once on transient EOF/reset (e.g., Shadowsocks/CDN dropping a single probe).
        match probe_once(&pool, &info, &target, timeout, &tls_config).await {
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
                probe_once(&pool, &info, &target, timeout, &tls_config).await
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
}

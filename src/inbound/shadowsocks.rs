//! Shadowsocks inbound listener.
//!
//! Accepts Shadowsocks AEAD encrypted connections using the `shadowsocks` crate,
//! decrypts the stream, extracts the target address, connects through a healthy
//! SOCKS5h backend, and relays data bidirectionally.

use std::net::SocketAddr;
use std::sync::Arc;

use shadowsocks::config::ServerConfig as SsServerConfig;
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::proxy_stream::server::ProxyServerStream;

use crate::backend::BackendPool;
use crate::outbound::TargetAddr;
use crate::relay::AsRawStreamRef;
use crate::tls::MaybeTlsStream;

pub(super) async fn run_shadowsocks_udp(
    listen_addr: String,
    password: String,
    method: CipherKind,
    pool: BackendPool,
    local_filter_manager: Option<Arc<crate::filter::FilterManager>>,
    route_idx: Option<usize>,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let listen_socket: SocketAddr = listen_addr.parse().map_err(|_| {
        anyhow::anyhow!(
            "Shadowsocks UDP listener must be an IP address: {}",
            listen_addr
        )
    })?;
    let ss_config = SsServerConfig::new(listen_socket, &password, method)?;
    let context =
        shadowsocks::context::Context::new_shared(shadowsocks::config::ServerType::Server);

    let udp_listener =
        Arc::new(shadowsocks::relay::udprelay::ProxySocket::bind(context, &ss_config).await?);
    tracing::info!(listen = %listen_addr, "Shadowsocks UDP inbound listener started");

    use dashmap::{DashMap, DashSet};
    // Map from (ClientAddr, TargetAddr) -> UdpBackendSession
    let backend_map: Arc<DashMap<(SocketAddr, TargetAddr), Arc<crate::udp::UdpBackendSession>>> =
        Arc::new(DashMap::new());
    // Track in-flight session dials so concurrent packets for a new destination
    // do not spawn duplicate route_and_connect_udp tasks.
    let connecting: Arc<DashSet<(SocketAddr, TargetAddr)>> = Arc::new(DashSet::new());

    const UDP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
    let mut buf = crate::relay::PooledBuf::acquire();
    loop {
        let (len, client_addr, target_addr, _) = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::debug!(listen = %listen_addr, "Shadowsocks UDP inbound listener stopped");
                backend_map.clear();
                return Ok(());
            }
            res = udp_listener.recv_from(&mut buf) => match res {
                Ok(res) => res,
                Err(e) => {
                    tracing::debug!("Shadowsocks UDP recv error: {}", e);
                    continue;
                }
            }
        };

        let target = match target_addr {
            shadowsocks::relay::socks5::Address::SocketAddress(sa) => TargetAddr::Ip(sa),
            shadowsocks::relay::socks5::Address::DomainNameAddress(host, port) => {
                TargetAddr::Domain(host, port)
            }
        };

        let is_blocked = if let Some(ref m) = local_filter_manager {
            m.is_blocked(&target)
        } else {
            pool.filter_manager.is_blocked(&target)
        };
        if is_blocked {
            tracing::debug!(target = %target, "Shadowsocks UDP packet blocked by filter");
            continue;
        }

        let key = (client_addr, target.clone());
        if let Some(session) = backend_map.get(&key) {
            let session = session.clone();
            let _ = session.send_to(&buf[..len], &target).await;
            continue;
        }

        // Dial new UDP backend sessions off the recv_from loop so slow DNS or
        // SOCKS5 UDP handshakes never head-of-line block other UDP clients.
        if !connecting.insert(key.clone()) {
            continue;
        }

        let first_pkt = buf[..len].to_vec();
        let pool_c = pool.clone();
        let map_c = backend_map.clone();
        let connecting_c = connecting.clone();
        let inbound_c = udp_listener.clone();
        let reader_cancel = cancel.clone();

        tokio::spawn(async move {
            let dial_res = crate::router::route_and_connect_udp(&pool_c, &target, route_idx).await;
            connecting_c.remove(&key);

            let (session, _traffic) = match dial_res {
                Ok(res) => res,
                Err(e) => {
                    tracing::error!("Shadowsocks UDP route failed for {}: {}", target, e);
                    return;
                }
            };

            let session = Arc::new(session);
            map_c.insert(key.clone(), session.clone());
            let _ = session.send_to(&first_pkt, &target).await;

            let mut back_buf = crate::relay::PooledBuf::acquire();
            let ss_addr = match &target {
                TargetAddr::Ip(sa) => shadowsocks::relay::socks5::Address::SocketAddress(*sa),
                TargetAddr::Domain(host, port) => {
                    shadowsocks::relay::socks5::Address::DomainNameAddress(host.clone(), *port)
                }
            };
            loop {
                tokio::select! {
                    biased;
                    _ = reader_cancel.cancelled() => break,
                    recv_res = tokio::time::timeout(
                        UDP_IDLE_TIMEOUT,
                        session.recv_from(&mut back_buf),
                    ) => match recv_res {
                        Ok(Ok((n, _))) => {
                            let _ = inbound_c
                                .send_to(client_addr, &ss_addr, &back_buf[..n])
                                .await;
                        }
                        _ => break,
                    }
                }
            }
            map_c.remove(&key);
        });
    }
}

/// Pre-derived Shadowsocks state so key derivation and context allocation happen only once.
#[derive(Clone)]
pub struct PrebuiltSsState {
    pub context: SharedContext,
    pub method: CipherKind,
    pub key: Arc<[u8]>,
    pub password: Arc<String>,
}

impl PrebuiltSsState {
    pub fn new(password: &str, method_str: &str) -> anyhow::Result<Self> {
        let method: CipherKind = method_str
            .parse()
            .map_err(|_| anyhow::anyhow!("unsupported cipher: {}", method_str))?;
        let dummy_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let ss_config = SsServerConfig::new(dummy_addr, password, method)
            .map_err(|e| anyhow::anyhow!("shadowsocks config error: {}", e))?;
        let key: Arc<[u8]> = ss_config.key().into();
        let context: SharedContext = Context::new_shared(shadowsocks::config::ServerType::Server);
        Ok(Self {
            context,
            method,
            key,
            password: Arc::new(password.to_string()),
        })
    }
}

/// Handle a single Shadowsocks stream directly using pre-derived state.
pub async fn serve_ss_stream_prebuilt<S>(
    stream: S,
    client_id: crate::stats::ClientId,
    state: &PrebuiltSsState,
    pool: BackendPool,
    stats: Arc<crate::backend::InboundStats>,
    local_filter_manager: Option<Arc<crate::filter::FilterManager>>,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    route_idx: Option<usize>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + AsRawStreamRef + 'static,
{
    handle_ss_connection(
        stream,
        client_id,
        state.context.clone(),
        state.method,
        &state.key,
        pool,
        stats,
        local_filter_manager,
        tls_acceptor,
        route_idx,
    )
    .await
}

/// Handle a single Shadowsocks connection.
async fn handle_ss_connection<S>(
    stream: S,
    client_id: crate::stats::ClientId,
    context: SharedContext,
    method: CipherKind,
    key: &[u8],
    pool: BackendPool,
    stats: Arc<crate::backend::InboundStats>,
    local_filter_manager: Option<Arc<crate::filter::FilterManager>>,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    route_idx: Option<usize>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + AsRawStreamRef + 'static,
{
    let stream = if let Some(ref acceptor) = tls_acceptor {
        let tls_stream = acceptor.accept(stream).await?;
        MaybeTlsStream::Tls(tls_stream)
    } else {
        MaybeTlsStream::Plain(stream)
    };

    // Wrap the raw stream in the Shadowsocks decryption layer.
    let mut ss_stream = ProxyServerStream::from_stream(context, stream, method, key);

    // Handshake: decrypt the first chunk and extract the target address.
    let address = ss_stream
        .handshake()
        .await
        .map_err(|e| anyhow::anyhow!("SS handshake error: {}", e))?;

    let target = convert_ss_address(&address);

    tracing::debug!(
        client = %client_id,
        target = %target,
        "Shadowsocks CONNECT request"
    );

    let is_blocked = if let Some(ref m) = local_filter_manager {
        m.is_blocked(&target)
    } else {
        pool.filter_manager.is_blocked(&target)
    };

    if is_blocked {
        tracing::debug!(target = %target, "Shadowsocks connection blocked by filter");
        return Err(anyhow::anyhow!("connection blocked by filter rules"));
    }

    // Try backends in order with fallback.
    let (backend_stream, chosen_traffic, backend_name) =
        match crate::router::route_and_connect(&pool, &target, route_idx).await {
            Ok((s, t, n)) => (s, t, n),
            Err(e) => {
                tracing::warn!(
                    client = %client_id,
                    target = %target,
                    error = %e,
                    "all backends failed"
                );
                return Err(anyhow::anyhow!("all backends unavailable"));
            }
        };

    crate::inbound::relay_and_track(
        ss_stream,
        backend_stream,
        chosen_traffic,
        backend_name,
        Some(stats),
        client_id,
        &target,
        "Shadowsocks",
        &pool,
    )
    .await
}

/// Convert a shadowsocks `Address` to our `TargetAddr`.
fn convert_ss_address(addr: &Address) -> TargetAddr {
    match addr {
        Address::SocketAddress(socket_addr) => TargetAddr::Ip(*socket_addr),
        Address::DomainNameAddress(host, port) => TargetAddr::Domain(host.clone(), *port),
    }
}

#[cfg(target_os = "linux")]
impl<S> crate::relay::AsRawStreamRef
    for shadowsocks::relay::tcprelay::proxy_stream::server::ProxyServerStream<S>
{
    fn as_raw_stream_ref(&self) -> Option<crate::relay::RawStreamRef<'_>> {
        None
    }
}

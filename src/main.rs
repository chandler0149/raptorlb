//! RaptorLB — A high-performance SOCKS5 proxy load balancer.
//!
//! Accepts SOCKS5 and Shadowsocks inbound connections, forwards them through
//! an ordered list of SOCKS5h backends with health checking and failover.

mod backend;
pub mod config;
pub mod filter;
pub mod frpc;
pub mod health;
pub mod hook;
pub mod inbound;
mod outbound;
mod relay;
mod route_watcher;
pub mod router;
mod scheduler;
pub mod stats;
pub mod tls;
pub mod udp;
mod web;

#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use std::path::PathBuf;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// RaptorLB — SOCKS5 Proxy Load Balancer with Shadowsocks support.
#[derive(Parser, Debug)]
#[command(name = "raptorlb", version = concat!(env!("CARGO_PKG_VERSION"), "-", env!("GIT_HASH")), about)]
struct Args {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,

    /// Log level (e.g. "info", "debug", "trace", "raptorlb=debug").
    #[arg(short, long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug, PartialEq)]
enum Command {
    /// Run the proxy (default)
    Run,
    /// Check the configuration format and routing groups for errors
    Check,
}

fn main() -> anyhow::Result<()> {
    web::init_process_start();
    let args = Args::parse();

    // Load config first to read CPU affinity settings and validate.
    let config = config::Config::load(&args.config)?;

    if args.command == Some(Command::Check) {
        println!("Configuration is valid.");
        return Ok(());
    }

    // Store zero-copy flag.
    #[cfg(target_os = "linux")]
    crate::relay::ZERO_COPY_ENABLED.store(
        config.advanced.zero_copy,
        std::sync::atomic::Ordering::Relaxed,
    );

    // Extract and resolve disjoint CPU sets for data plane (`worker_cores`)
    // and control plane (`ancillary_cores`).
    let cfg_worker_cores = config
        .cpu_affinity
        .as_ref()
        .and_then(|a| a.worker_cores.clone())
        .filter(|v| !v.is_empty());
    let cfg_ancillary_cores = config
        .cpu_affinity
        .as_ref()
        .and_then(|a| a.ancillary_cores.clone())
        .filter(|v| !v.is_empty());

    let available_cores: Vec<usize> = core_affinity::get_core_ids()
        .map(|ids| ids.into_iter().map(|c| c.id).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![0]);

    let (worker_cores, ancillary_cores) =
        resolve_cpu_sets(cfg_worker_cores, cfg_ancillary_cores, &available_cores);

    // Pin the main thread to the control-plane CPU set BEFORE spawning any
    // control-plane threads (tracing, fd-closer, ancillary tokio runtime,
    // spawn_blocking pool, route_watcher) so they all inherit the control-plane
    // CPU mask from the OS and never preempt data-plane worker cores.
    let main_pinned = pin_current_thread_to_cpu_set(&ancillary_cores);

    // Initialize async (non-blocking) tracing with background thread pinned to ancillary core.
    let ancillary_cores_opt = Some(ancillary_cores.clone());
    let _log_guard = if args.log_level.eq_ignore_ascii_case("off") {
        None
    } else {
        Some(init_tracing(&args.log_level, &ancillary_cores_opt))
    };

    tracing::info!("RaptorLB starting...");
    tracing::info!(
        data_plane_cores = ?worker_cores,
        control_plane_cores = ?ancillary_cores,
        main_thread_pinned = main_pinned,
        backends = config.backends.len(),
        "configuration loaded and CPU sets partitioned"
    );

    #[cfg(unix)]
    maximize_fd_limit();

    // Launch the fd-closer thread before the worker runtime so it is ready
    // as soon as the first connection closes.  Pin it to the first ancillary
    // core so it stays strictly off the forwarding cores.
    let closer_core = ancillary_cores.first().copied();
    crate::relay::init_deferred_dropper(closer_core);

    // Builder for control-plane (ancillary) runtime.
    let mut ancillary_builder = tokio::runtime::Builder::new_multi_thread();
    ancillary_builder
        .enable_all()
        .worker_threads(ancillary_cores.len().max(1))
        .thread_name("raptorlb-ancillary");
    {
        let cores = ancillary_cores.clone();
        ancillary_builder.on_thread_start(move || {
            let thread = std::thread::current();
            let name = thread.name().unwrap_or("");
            if pin_current_thread_to_cpu_set(&cores) {
                tracing::debug!(
                    thread = name,
                    control_plane_cores = ?cores,
                    "Bound control-plane thread to control-plane CPU set"
                );
            } else {
                tracing::warn!(
                    thread = name,
                    control_plane_cores = ?cores,
                    "Failed to bind control-plane thread to control-plane CPU set"
                );
            }
        });
    }
    let ancillary_runtime = ancillary_builder.build()?;
    let ancillary_handle = ancillary_runtime.handle().clone();

    if let Err(e) =
        ancillary_runtime.block_on(main_async(config, args, worker_cores, ancillary_handle))
    {
        tracing::error!("main_async failed: {:?}", e);
        return Err(e);
    }

    tracing::info!("waiting for ancillary tasks to finish...");
    ancillary_runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    Ok(())
}

#[cfg(unix)]
fn maximize_fd_limit() {
    unsafe {
        let mut lim = std::mem::zeroed::<libc::rlimit>();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            let old_limit = lim.rlim_cur;
            let mut target = lim.rlim_max;

            // On macOS, rlim_max can sometimes be RLIM_INFINITY or artificially restricted by launchd.
            // Attempt to set to rlim_max, and if that fails, fall back to 10240, then 4096.
            if target == libc::RLIM_INFINITY {
                target = 65536;
            }

            lim.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                tracing::info!("Raised open file limit from {} to {}", old_limit, target);
            } else {
                lim.rlim_cur = 10240.min(target);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                    tracing::info!("Raised open file limit from {} to {}", old_limit, 10240);
                } else {
                    lim.rlim_cur = 4096.min(target);
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                        tracing::info!("Raised open file limit from {} to {}", old_limit, 4096);
                    } else {
                        tracing::warn!("Failed to raise open file limit (current: {})", old_limit);
                    }
                }
            }
        }
    }
}

async fn main_async(
    config: config::Config,
    args: Args,
    worker_cores: Vec<usize>,
    ancillary_handle: tokio::runtime::Handle,
) -> anyhow::Result<()> {
    // Initialize route change monitoring.
    let (route_tx, route_rx) = tokio::sync::watch::channel(0u64);
    route_watcher::start_route_watcher(&ancillary_handle, route_tx);

    // Compute all active routes used by inbounds
    let mut active_routes = std::collections::HashSet::new();
    for item in config.all_inbounds() {
        let route = match item {
            config::InboundItemConfig::Socks5 { route, .. } => route,
            config::InboundItemConfig::Shadowsocks { route, .. } => route,
            config::InboundItemConfig::Http { route, .. } => route,
            config::InboundItemConfig::Mtproto { route, .. } => route,
        };
        if let Some(r) = route {
            active_routes.insert(r.clone());
        }
    }

    let db_path = config
        .run_dir
        .as_deref()
        .unwrap_or("/var/lib")
        .trim_end_matches('/')
        .to_string()
        + "/raptorlb.db";

    let (hook_tx, hook_rx) = tokio::sync::mpsc::unbounded_channel();

    // Initialize backend pool.
    let pool = backend::BackendPool::new(
        &config.backends,
        &config.groups,
        config.failover_order.as_ref(),
        config.bind_interface.as_deref(),
        route_rx.clone(),
        &config.filter,
        ancillary_handle.clone(),
        active_routes,
        Some(db_path),
        Some(hook_tx.clone()),
    )?;

    let hook_manager = crate::hook::HookManager::new(&config.hooks, hook_rx, pool.clone());
    ancillary_handle.spawn(hook_manager.run());

    let mut ancillary_handles = Vec::new();
    // Spawn filter background manager task if enabled (respecting persisted SQLite state)
    let mut adblock_cancel = CancellationToken::new();
    let local_filter_cancel = CancellationToken::new();
    if config.filter.enabled || pool.filter_manager.is_enabled() {
        let adblock_pool = pool.clone();
        let adblock_config = config.filter.clone();
        let token = adblock_cancel.clone();
        let adblock_manager = pool.filter_manager.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            crate::filter::start_filter_manager(
                adblock_manager,
                adblock_pool,
                adblock_config,
                token,
            )
            .await;
        }));
    }

    // Spawn health checker and candidate selector background tasks with a shared cancellation token.
    let mut health_cancel = CancellationToken::new();
    {
        let health_pool = pool.clone();
        let health_config = config.health_check.clone();
        let token = health_cancel.clone();
        let route_rx_clone = route_rx.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            health::run_health_checker(health_pool, health_config, token, route_rx_clone).await;
        }));

        let selector_pool = pool.clone();
        let token = health_cancel.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            backend::run_candidate_selector(selector_pool, token).await;
        }));
    }

    // Spawn web dashboard.
    if config.web.enabled {
        let web_pool = pool.clone();
        let web_listen = config.web.listen.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            if let Err(e) = web::run_web_server(web_listen, web_pool).await {
                tracing::error!(error = %e, "web server failed");
            }
        }));
    }

    // Spawn independent OS threads for each data-plane worker core.
    // (`worker_cores` is already resolved and disjoint from `ancillary_cores`.)

    // Pre-bind all UDS listeners so they can be cloned across multiple threads.
    // This allows the Linux kernel to natively load-balance incoming UDS
    // connections across all worker thread epoll instances (thundering herd).
    let mut uds_listeners: std::collections::HashMap<String, std::os::unix::net::UnixListener> =
        std::collections::HashMap::new();
    for inbound_item in config.all_inbounds() {
        let listen = match &inbound_item {
            crate::config::InboundItemConfig::Socks5 { listen, .. } => listen,
            crate::config::InboundItemConfig::Shadowsocks { listen, .. } => listen,
            crate::config::InboundItemConfig::Http { listen, .. } => listen,
            crate::config::InboundItemConfig::Mtproto { listen, .. } => listen,
        };
        if let Some(path) = listen.strip_prefix("unix://") {
            if !uds_listeners.contains_key(listen) {
                if let Some(parent) = std::path::Path::new(path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::metadata(path).is_ok() {
                    let _ = std::fs::remove_file(path);
                }
                match std::os::unix::net::UnixListener::bind(path) {
                    Ok(l) => {
                        uds_listeners.insert(listen.clone(), l);
                    }
                    Err(e) => {
                        tracing::error!("Failed to pre-bind UDS socket {}: {}", path, e);
                    }
                }
            }
        }
    }

    // Build shared pre-compiled inbound handlers once (instead of per-worker-thread),
    // and start each inbound's local FilterManager once on the ancillary runtime.
    let mut prebuilt_inbounds: Vec<(
        config::InboundItemConfig,
        std::sync::Arc<crate::inbound::PrebuiltInboundHandler>,
    )> = Vec::new();
    for inbound_item in config.all_inbounds() {
        let listen = inbound_item.listen().to_string();
        match crate::inbound::PrebuiltInboundHandler::from_config(&inbound_item, &pool) {
            Ok(handler) => {
                let handler = std::sync::Arc::new(handler);
                let filter_cfg = match &inbound_item {
                    config::InboundItemConfig::Socks5 { filter, .. }
                    | config::InboundItemConfig::Shadowsocks { filter, .. }
                    | config::InboundItemConfig::Http { filter, .. }
                    | config::InboundItemConfig::Mtproto { filter, .. } => filter.clone(),
                };
                if let (Some(f_cfg), Some(mgr)) = (filter_cfg, handler.local_filter()) {
                    let mgr_clone = mgr.clone();
                    let pool_clone = pool.clone();
                    let token = local_filter_cancel.clone();
                    ancillary_handles.push(ancillary_handle.spawn(async move {
                        crate::filter::start_filter_manager(
                            mgr_clone,
                            pool_clone,
                            f_cfg,
                            token,
                        )
                        .await;
                    }));
                }
                prebuilt_inbounds.push((inbound_item, handler));
            }
            Err(e) => {
                tracing::error!(listen = %listen, error = %e, "failed to prebuild inbound handler");
            }
        }
    }
    let prebuilt_inbounds = std::sync::Arc::new(prebuilt_inbounds);

    let inbound_cancel = CancellationToken::new();
    let mut worker_threads = Vec::new();
    let mut worker_handle_rxs = Vec::with_capacity(worker_cores.len());

    for (i, &core_num) in worker_cores.iter().enumerate() {
        let pool = pool.clone();
        let prebuilt_for_worker = prebuilt_inbounds.clone();
        let cancel = inbound_cancel.clone();
        let (rt_tx, rt_rx) = tokio::sync::oneshot::channel::<tokio::runtime::Handle>();
        worker_handle_rxs.push(rt_rx);

        let mut local_uds_listeners = std::collections::HashMap::new();
        for (k, v) in &uds_listeners {
            if let Ok(cloned) = v.try_clone() {
                local_uds_listeners.insert(k.clone(), cloned);
            }
        }

        let thread = std::thread::Builder::new()
            .name(format!("raptorlb-worker-{}", i))
            .spawn(move || {
                if pin_current_thread_to_cpu_set(&[core_num]) {
                    tracing::info!(
                        worker = i,
                        core = core_num,
                        "Bound data-plane worker thread to CPU core"
                    );
                } else {
                    tracing::warn!(
                        worker = i,
                        core = core_num,
                        "Failed to bind data-plane worker thread to CPU core"
                    );
                }

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _ = rt_tx.send(rt.handle().clone());

                let local = tokio::task::LocalSet::new();
                rt.block_on(local.run_until(async move {
                    let mut handles = Vec::with_capacity(prebuilt_for_worker.len());

                    for (inbound_item, handler) in prebuilt_for_worker.iter() {
                        let listen_addr = inbound_item.listen().to_string();
                        let prebound_uds = local_uds_listeners.remove(&listen_addr);
                        let inbound_pool = pool.clone();
                        let cancel_clone = cancel.clone();
                        let handler_clone = handler.clone();
                        let label = handler_clone.label();

                        handles.push(tokio::task::spawn_local(async move {
                            if let Err(e) = crate::inbound::run_prebuilt_inbound(
                                handler_clone,
                                listen_addr,
                                inbound_pool,
                                cancel_clone,
                                prebound_uds,
                            )
                            .await
                            {
                                tracing::error!(kind = label, error = %e, "inbound listener failed");
                            }
                        }));
                    }

                    // Wait until main_async cancels inbound_cancel on SIGINT/SIGTERM
                    cancel.cancelled().await;

                    for h in handles {
                        let _ = h.await;
                    }
                }));
            })
            .unwrap();
        worker_threads.push(thread);
    }

    // Collect runtime handles from all worker threads so frpc work connections
    // are dispatched round-robin onto the dedicated worker cores.
    let mut collected_worker_handles = Vec::with_capacity(worker_handle_rxs.len());
    for rx in worker_handle_rxs {
        if let Ok(h) = rx.await {
            collected_worker_handles.push(h);
        }
    }
    let worker_handles = std::sync::Arc::new(collected_worker_handles);

    // Spawn frpc remote forwarding clients if configured.
    let mut frpc_cancel = CancellationToken::new();
    frpc::start_frpc_clients(
        &config,
        pool.clone(),
        &prebuilt_inbounds,
        frpc_cancel.clone(),
        &ancillary_handle,
        worker_handles.clone(),
        Some(hook_tx.clone()),
    );

    // Keep a snapshot of the initial inbound config to detect unsupported
    // listener-address changes on reload (those require a restart).
    let initial_inbounds = config.all_inbounds();

    tracing::info!("RaptorLB is running. Send SIGHUP to reload config, Ctrl+C to stop.");

    // Set up SIGHUP and SIGTERM listeners (Unix-only).
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    // Main event loop: wait for SIGHUP (reload) or SIGINT/SIGTERM (shutdown).
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("SIGINT received — shutting down...");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received — shutting down...");
                break;
            }
            _ = sighup.recv() => {
                tracing::info!("SIGHUP received — hot reload triggered");
                perform_hot_reload(
                    &args.config,
                    &pool,
                    &mut health_cancel,
                    &mut adblock_cancel,
                    &mut frpc_cancel,
                    &initial_inbounds,
                    &prebuilt_inbounds,
                    &ancillary_handle,
                    &worker_handles,
                    Some(hook_tx.clone()),
                )
                .await;
            }
        }
    }

    // Stop frpc sessions before shutting down worker threads so no new work
    // connections are dispatched onto exiting runtimes.
    frpc_cancel.cancel();

    // Cancel all inbound accept loops and wait for them to exit.
    inbound_cancel.cancel();
    // Wait for all worker OS threads to finish
    tokio::task::spawn_blocking(move || {
        for handle in worker_threads {
            let _ = handle.join();
        }
    })
    .await?;

    adblock_cancel.cancel();
    local_filter_cancel.cancel();
    health_cancel.cancel();

    for handle in ancillary_handles {
        handle.abort();
    }

    tracing::info!("RaptorLB stopped.");
    Ok(())
}

/// Reload the config file and apply live changes to the running pool.
async fn perform_hot_reload(
    config_path: &PathBuf,
    pool: &backend::BackendPool,
    health_cancel: &mut CancellationToken,
    adblock_cancel: &mut CancellationToken,
    frpc_cancel: &mut CancellationToken,
    initial_inbounds: &[config::InboundItemConfig],
    prebuilt_inbounds: &[(
        config::InboundItemConfig,
        std::sync::Arc<crate::inbound::PrebuiltInboundHandler>,
    )],
    ancillary_handle: &tokio::runtime::Handle,
    worker_handles: &std::sync::Arc<Vec<tokio::runtime::Handle>>,
    hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
) {
    let new_config = match config::Config::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "hot reload failed: could not parse config file");
            return;
        }
    };

    // Warn about inbound listener changes that require a restart.
    warn_if_inbounds_changed(initial_inbounds, &new_config.all_inbounds());

    // Restart frpc clients with updated configuration.
    frpc_cancel.cancel();
    *frpc_cancel = CancellationToken::new();
    frpc::start_frpc_clients(
        &new_config,
        pool.clone(),
        prebuilt_inbounds,
        frpc_cancel.clone(),
        ancillary_handle,
        worker_handles.clone(),
        hook_tx.clone(),
    );

    // Update filter enabled state.
    pool.filter_manager.set_enabled(new_config.filter.enabled);

    // Cancel old filter task and spawn a new one if enabled.
    adblock_cancel.cancel();
    *adblock_cancel = CancellationToken::new();
    if new_config.filter.enabled {
        let filter_pool = pool.clone();
        let filter_config = new_config.filter.clone();
        let token = adblock_cancel.clone();
        let filter_manager = pool.filter_manager.clone();
        ancillary_handle.spawn(async move {
            crate::filter::start_filter_manager(filter_manager, filter_pool, filter_config, token)
                .await;
        });
    }

    // Stop the health checker BEFORE swapping the pool so it cannot race
    // mark_healthy / mark_unhealthy against indices that are mid-rewrite.
    health_cancel.cancel();

    // Swap the backend pool.
    match pool
        .reload(
            &new_config.backends,
            &new_config.groups,
            new_config.failover_order.as_ref(),
            new_config.bind_interface.as_deref(),
            hook_tx,
        )
        .await
    {
        Ok((added, removed, kept)) => {
            tracing::info!(
                added,
                removed,
                kept,
                total = added + kept,
                "hot reload complete"
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "hot reload failed: could not apply new backend config");
            // Even on failure the old checker is already gone — restart both tasks
            // the old pool state so health checking and candidate selection continue.
            *health_cancel = CancellationToken::new();
            let health_pool = pool.clone();
            let health_config = new_config.health_check.clone();
            let token = health_cancel.clone();
            let route_rx = pool.rt_chg_signal.clone();
            ancillary_handle.spawn(async move {
                health::run_health_checker(health_pool, health_config, token, route_rx).await;
            });
            let selector_pool = pool.clone();
            let token = health_cancel.clone();
            ancillary_handle.spawn(async move {
                backend::run_candidate_selector(selector_pool, token).await;
            });
            return;
        }
    }

    // Start a fresh health checker and candidate selector against the now-consistent pool.
    *health_cancel = CancellationToken::new();
    {
        let health_pool = pool.clone();
        let health_config = new_config.health_check.clone();
        let token = health_cancel.clone();
        let route_rx = pool.rt_chg_signal.clone();
        ancillary_handle.spawn(async move {
            health::run_health_checker(health_pool, health_config, token, route_rx).await;
        });

        let selector_pool = pool.clone();
        let token = health_cancel.clone();
        ancillary_handle.spawn(async move {
            backend::run_candidate_selector(selector_pool, token).await;
        });
    }
}

/// Emit warnings for inbound config changes that can't be applied without a restart.
fn warn_if_inbounds_changed(old: &[config::InboundItemConfig], new: &[config::InboundItemConfig]) {
    if old != new {
        tracing::warn!(
            "hot reload: inbound listener configuration changed \
             — restart required for this change to take effect"
        );
    }
}

struct AffinityWriter<W: std::io::Write> {
    inner: W,
    cores: Option<Vec<usize>>,
    pinned: std::sync::atomic::AtomicBool,
}

impl<W: std::io::Write> std::io::Write for AffinityWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.pinned.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(ref cores) = self.cores {
                if !cores.is_empty() {
                    let _ = pin_current_thread_to_cpu_set(cores);
                }
            }
            self.pinned
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Initialise a non-blocking tracing subscriber that writes to stderr.
///
/// A dedicated background thread performs all I/O so that log calls on the
/// hot proxy path are reduced to a single lock-free channel send.
///
/// The returned [`WorkerGuard`] **must** be stored in a binding that lives for
/// the entire duration of `main`; dropping it earlier shuts down the I/O
/// thread and may lose buffered log lines.
/// Pin the current OS thread to the given CPU set.
///
/// On Linux, sets the full `cpu_set_t` affinity mask via `sched_setaffinity` so
/// control-plane threads can schedule across all control-plane cores while being
/// strictly excluded from data-plane cores (and vice versa for 1:1 worker pinning).
fn pin_current_thread_to_cpu_set(cores: &[usize]) -> bool {
    if cores.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            let mut added = false;
            for &core in cores {
                if core < libc::CPU_SETSIZE as usize {
                    libc::CPU_SET(core, &mut set);
                    added = true;
                }
            }
            if !added {
                return false;
            }
            libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(core_num) = cores.first() {
            if let Some(core_ids) = core_affinity::get_core_ids() {
                if let Some(core_id) = core_ids.into_iter().find(|c| c.id == *core_num) {
                    return core_affinity::set_for_current(core_id);
                }
            }
        }
        false
    }
}

/// Resolve disjoint `(worker_cores, ancillary_cores)` CPU sets from optional user config
/// and the host's available logical CPU IDs.
///
/// On hosts with 2+ logical CPUs, data plane (`worker_cores`) and control plane
/// (`ancillary_cores`) are guaranteed to receive disjoint CPU sets even when
/// `cpu_affinity` is omitted or only partially configured.
fn resolve_cpu_sets(
    configured_workers: Option<Vec<usize>>,
    configured_ancillary: Option<Vec<usize>>,
    available_cores: &[usize],
) -> (Vec<usize>, Vec<usize>) {
    fn dedup_preserve(input: Vec<usize>) -> Vec<usize> {
        let mut seen = std::collections::HashSet::new();
        input.into_iter().filter(|c| seen.insert(*c)).collect()
    }

    let avail = if available_cores.is_empty() {
        vec![0]
    } else {
        dedup_preserve(available_cores.to_vec())
    };

    match (configured_workers, configured_ancillary) {
        (Some(w), Some(a)) => {
            let workers = dedup_preserve(w);
            let worker_set: std::collections::HashSet<usize> = workers.iter().copied().collect();
            let mut ancillary: Vec<usize> = dedup_preserve(a)
                .into_iter()
                .filter(|c| !worker_set.contains(c))
                .collect();
            if ancillary.is_empty() {
                ancillary = avail
                    .iter()
                    .copied()
                    .filter(|c| !worker_set.contains(c))
                    .collect();
            }
            if ancillary.is_empty() {
                ancillary.push(*workers.last().unwrap_or(&0));
            }
            (workers, ancillary)
        }
        (Some(w), None) => {
            let mut workers = dedup_preserve(w);
            let worker_set: std::collections::HashSet<usize> = workers.iter().copied().collect();
            let mut ancillary: Vec<usize> = avail
                .iter()
                .copied()
                .filter(|c| !worker_set.contains(c))
                .collect();
            if ancillary.is_empty() {
                if workers.len() > 1 {
                    ancillary.push(workers.pop().unwrap());
                } else {
                    ancillary.push(*workers.first().unwrap_or(&0));
                }
            }
            (workers, ancillary)
        }
        (None, Some(a)) => {
            let mut ancillary = dedup_preserve(a);
            let anc_set: std::collections::HashSet<usize> = ancillary.iter().copied().collect();
            let mut workers: Vec<usize> = avail
                .iter()
                .copied()
                .filter(|c| !anc_set.contains(c))
                .collect();
            if workers.is_empty() {
                if ancillary.len() > 1 {
                    workers.push(ancillary.pop().unwrap());
                } else {
                    workers.push(*ancillary.first().unwrap_or(&0));
                }
            }
            (workers, ancillary)
        }
        (None, None) => {
            if avail.len() >= 2 {
                let mut workers = avail;
                let ctrl = workers.pop().unwrap();
                (workers, vec![ctrl])
            } else {
                (avail.clone(), avail)
            }
        }
    }
}

fn init_tracing(
    log_level: &str,
    ancillary_cores: &Option<Vec<usize>>,
) -> tracing_appender::non_blocking::WorkerGuard {
    let writer = AffinityWriter {
        inner: std::io::stderr(),
        cores: ancillary_cores.clone(),
        pinned: std::sync::atomic::AtomicBool::new(false),
    };
    let (non_blocking, guard) = tracing_appender::non_blocking(writer);

    tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)),
        )
        .with_target(false)
        .with_timer(tracing_subscriber::fmt::time::time())
        .init();

    guard
}

#[cfg(test)]
mod tests {
    use super::resolve_cpu_sets;

    #[test]
    fn test_resolve_cpu_sets_disjoint_partitioning() {
        let avail = vec![0, 1, 2, 3];

        // 1. Default (neither configured): last core reserved for control plane
        let (w, a) = resolve_cpu_sets(None, None, &avail);
        assert_eq!(w, vec![0, 1, 2]);
        assert_eq!(a, vec![3]);

        // 2. Only worker_cores configured: remaining cores assigned to control plane
        let (w, a) = resolve_cpu_sets(Some(vec![0, 1]), None, &avail);
        assert_eq!(w, vec![0, 1]);
        assert_eq!(a, vec![2, 3]);

        // 3. Only ancillary_cores configured: remaining cores assigned to data plane
        let (w, a) = resolve_cpu_sets(None, Some(vec![3]), &avail);
        assert_eq!(w, vec![0, 1, 2]);
        assert_eq!(a, vec![3]);

        // 4. All cores given to worker_cores without ancillary_cores: reserves last core for control plane
        let (w, a) = resolve_cpu_sets(Some(vec![0, 1, 2, 3]), None, &avail);
        assert_eq!(w, vec![0, 1, 2]);
        assert_eq!(a, vec![3]);

        // 5. Both explicitly configured and disjoint
        let (w, a) = resolve_cpu_sets(Some(vec![0, 2]), Some(vec![1, 3]), &avail);
        assert_eq!(w, vec![0, 2]);
        assert_eq!(a, vec![1, 3]);

        // 6. Single-core host gracefully shares core 0
        let (w, a) = resolve_cpu_sets(None, None, &[0]);
        assert_eq!(w, vec![0]);
        assert_eq!(a, vec![0]);
    }
}

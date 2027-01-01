//! Backend pool management with health state tracking.
//!
//! Maintains an ordered list of SOCKS5h backends, their health status,
//! a ring-buffer of recent health check results, and cumulative traffic
//! counters updated atomically by the relay tasks.

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;

static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Monotonic milliseconds since process start (+1 so `0` is reserved as unset/closed).
#[inline]
pub fn mono_now_ms() -> u64 {
    let epoch = MONO_EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_millis() as u64 + 1
}

/// Cache-line-aligned lock-free circuit-breaker fast-path state shared between
/// datapath workers (`route_and_connect`) and control-plane health checks.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct AtomicCircuitState {
    /// Monotonic ms timestamp (from `mono_now_ms`) until which the circuit is open, or `0` if closed.
    pub circuit_open_until_ms: AtomicU64,
    /// Lock-free count of passive connect successes accumulated since the last failure/window drain.
    pub passive_successes: AtomicU32,
}

impl AtomicCircuitState {
    #[inline]
    pub fn is_open(&self) -> bool {
        let until = self.circuit_open_until_ms.load(Ordering::Relaxed);
        until != 0 && mono_now_ms() < until
    }

    #[inline]
    pub fn close(&self) {
        self.circuit_open_until_ms.store(0, Ordering::Release);
    }

    #[inline]
    pub fn set_open_for(&self, backoff: Duration) {
        let until = mono_now_ms().saturating_add(backoff.as_millis() as u64);
        self.circuit_open_until_ms.store(until, Ordering::Release);
    }
}

/// Maximum number of health check history entries per backend.
pub const MAX_HISTORY: usize = 10;

/// A single health check result.
#[derive(Debug, Clone, Serialize)]
pub struct HealthCheckResult {
    pub timestamp: DateTime<Utc>,
    pub success: bool,
    pub latency_ms: Option<u64>,
    pub handshake_latency_ms: Option<u64>,
    pub error: Option<String>,
}

/// Current status of a backend.
#[derive(Debug, Clone)]
pub struct BackendStatus {
    pub healthy: bool,
    pub enabled: bool,
    pub last_check: Option<Instant>,
    pub last_latency: Option<Duration>,
    /// Exponentially weighted moving average latency in milliseconds (alpha = 0.3).
    pub ewma_latency_ms: Option<f64>,
    pub last_handshake_latency: Option<Duration>,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub total_checks: u64,
    pub successful_checks: u64,
    // Passive circuit-breaker sliding window (10s)
    pub passive_window_start: Option<Instant>,
    pub passive_successes: u32,
    pub passive_failures: u32,
    /// When set and in the future, the passive circuit breaker is OPEN (fast-failover).
    pub circuit_open_until: Option<Instant>,
    pub circuit_trip_count: u32,
    pub history: VecDeque<HealthCheckResult>,
}

const EWMA_ALPHA: f64 = 0.3;
const PASSIVE_WINDOW: Duration = Duration::from_secs(10);

impl BackendStatus {
    /// Compute cumulative health rate (`successful_checks / total_checks`), or `None` if no checks have run.
    pub fn health_rate(&self) -> Option<f64> {
        if self.total_checks == 0 {
            None
        } else {
            Some(self.successful_checks as f64 / self.total_checks as f64)
        }
    }

    /// Update the EWMA latency with a newly measured latency sample.
    pub fn update_ewma(&mut self, latency: Duration) {
        let sample_ms = latency.as_secs_f64() * 1000.0;
        self.ewma_latency_ms = Some(match self.ewma_latency_ms {
            Some(prev) => EWMA_ALPHA * sample_ms + (1.0 - EWMA_ALPHA) * prev,
            None => sample_ms,
        });
    }

    /// Compute the effective `urltest` score (lower is better):
    /// EWMA latency penalized by failure rate (`1 + (1 - health_rate) * 2`) once >= 3 checks have run.
    pub fn urltest_score_ms(&self) -> f64 {
        let base_ms = match self.ewma_latency_ms {
            Some(v) => v,
            None => match self.last_latency {
                Some(d) => d.as_secs_f64() * 1000.0,
                None => return f64::INFINITY,
            },
        };
        if self.total_checks >= 3 {
            let hr = self.health_rate().unwrap_or(1.0).clamp(0.0, 1.0);
            base_ms * (1.0 + (1.0 - hr) * 2.0)
        } else {
            base_ms
        }
    }

    /// Returns `true` if the passive circuit breaker is currently open.
    pub fn is_circuit_open(&self) -> bool {
        self.circuit_open_until
            .is_some_and(|until| Instant::now() < until)
    }

    fn rotate_passive_window(&mut self, now: Instant) {
        if self
            .passive_window_start
            .map(|s| now.duration_since(s) >= PASSIVE_WINDOW)
            .unwrap_or(true)
        {
            self.passive_window_start = Some(now);
            self.passive_successes = 0;
            self.passive_failures = 0;
        }
    }

    /// Record a real-traffic connection success; closes any half-open/expired circuit breaker.
    pub fn record_passive_success(&mut self) {
        let now = Instant::now();
        self.rotate_passive_window(now);
        self.passive_successes = self.passive_successes.saturating_add(1);
        if self.circuit_open_until.is_some() {
            self.circuit_open_until = None;
            self.circuit_trip_count = 0;
        }
    }

    /// Record a real-traffic connection failure, incorporating any lock-free
    /// `recent_successes` accumulated since the last drain. Returns `Some(backoff)`
    /// if the passive circuit breaker just tripped open.
    pub fn record_passive_failure_with_successes(
        &mut self,
        recent_successes: u32,
    ) -> Option<Duration> {
        let now = Instant::now();
        self.rotate_passive_window(now);
        self.passive_successes = self.passive_successes.saturating_add(recent_successes);
        self.passive_failures = self.passive_failures.saturating_add(1);

        let total = self.passive_successes.saturating_add(self.passive_failures);
        let should_trip = (total >= 4 && self.passive_failures * 2 > total)
            || (self.passive_failures >= 3 && self.passive_successes == 0);

        if should_trip && !self.is_circuit_open() {
            let backoff_secs = (5u64 << self.circuit_trip_count.min(4)).min(60);
            let backoff = Duration::from_secs(backoff_secs);
            self.circuit_open_until = Some(now + backoff);
            self.circuit_trip_count = self.circuit_trip_count.saturating_add(1);
            // Reset window so half-open probes start fresh after cooldown.
            self.passive_window_start = Some(now);
            self.passive_successes = 0;
            self.passive_failures = 0;
            Some(backoff)
        } else {
            None
        }
    }
}

impl Default for BackendStatus {
    fn default() -> Self {
        Self {
            // Assume healthy initially — the first health check will confirm.
            healthy: true,
            enabled: true,
            last_check: None,
            last_latency: None,
            ewma_latency_ms: None,
            last_handshake_latency: None,
            consecutive_failures: 0,
            consecutive_successes: 0,
            total_checks: 0,
            successful_checks: 0,
            passive_window_start: None,
            passive_successes: 0,
            passive_failures: 0,
            circuit_open_until: None,
            circuit_trip_count: 0,
            history: VecDeque::with_capacity(MAX_HISTORY),
        }
    }
}

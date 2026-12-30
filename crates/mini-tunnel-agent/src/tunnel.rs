//! Bidirectional bridge between a validated L3 packet device and an authenticated peer channel.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;

use crate::{IdentityError, PeerChannel, tun_device::TunError};

static MESH_DROPPED_PACKETS: AtomicU64 = AtomicU64::new(0);
const MESH_EVENT_QUEUE_PER_PEER: usize = 8;
// At the maximum 9000-byte packet size, this caps queued payloads at about 8.8 MiB.
const MAX_MESH_EVENT_QUEUE_CAPACITY: usize = 1024;
// At most 8 queued packets per peer, with a global budget of 1024 packets (~8.8 MiB at MTU 9000).
const MESH_OUTBOUND_QUEUE_PER_PEER: usize = 8;
const MESH_OUTBOUND_QUEUE_GLOBAL: usize = 1024;
const MESH_OUTBOUND_PACKET_TTL: Duration = Duration::from_secs(5);
const EARLY_FALLBACK_MISSES: u64 = 1;
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_millis(400);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DIRECT_PROBE_HANDOFF_GRACE: Duration = Duration::from_secs(2);
const DIRECT_PROBE_RENDEZVOUS_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(15);

fn mesh_event_queue_capacity(peer_count: usize) -> usize {
    peer_count
        .saturating_mul(MESH_EVENT_QUEUE_PER_PEER)
        .clamp(MESH_EVENT_QUEUE_PER_PEER, MAX_MESH_EVENT_QUEUE_CAPACITY)
}

/// Total mesh packets dropped because a global or per-peer bounded queue was full.
#[must_use]
pub fn mesh_dropped_packets_total() -> u64 {
    MESH_DROPPED_PACKETS.load(Ordering::Relaxed)
}

struct MeshEvent {
    address: Ipv4Addr,
    result: Result<Vec<u8>, IdentityError>,
    pending: Option<Arc<AtomicUsize>>,
}

#[derive(Debug, PartialEq, Eq)]
enum MeshPacketDelivery {
    Queued,
    Dropped,
    ReceiverClosed,
}

fn try_deliver_mesh_packet(
    sender: &tokio::sync::mpsc::Sender<MeshEvent>,
    address: Ipv4Addr,
    packet: Vec<u8>,
    pending: &Arc<AtomicUsize>,
) -> MeshPacketDelivery {
    let reserved = loop {
        let current = pending.load(Ordering::Relaxed);
        if current >= MESH_EVENT_QUEUE_PER_PEER {
            break false;
        }
        if pending
            .compare_exchange_weak(current, current + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            break true;
        }
    };
    if !reserved {
        MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
        crate::status::record_packet(&address.to_string(), crate::status::PacketCounter::Dropped);
        tracing::debug!(peer_address = %address, "dropping inbound mesh packet because the peer event quota is full");
        return MeshPacketDelivery::Dropped;
    }
    let event = MeshEvent {
        address,
        result: Ok(packet),
        pending: Some(Arc::clone(pending)),
    };
    match sender.try_send(event) {
        Ok(()) => MeshPacketDelivery::Queued,
        Err(tokio::sync::mpsc::error::TrySendError::Full(event)) => {
            if let Some(pending) = event.pending {
                pending.fetch_sub(1, Ordering::Relaxed);
            }
            MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
            crate::status::record_packet(
                &address.to_string(),
                crate::status::PacketCounter::Dropped,
            );
            tracing::debug!(peer_address = %address, "dropping inbound mesh packet because the TUN event queue is full");
            MeshPacketDelivery::Dropped
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(event)) => {
            if let Some(pending) = event.pending {
                pending.fetch_sub(1, Ordering::Relaxed);
            }
            MeshPacketDelivery::ReceiverClosed
        }
    }
}

fn release_mesh_event_quota(event: &MeshEvent) {
    if let Some(pending) = &event.pending {
        pending.fetch_sub(1, Ordering::Relaxed);
    }
}

fn try_queue_mesh_packet(
    sender: &tokio::sync::mpsc::Sender<QueuedMeshPacket>,
    address: Ipv4Addr,
    packet: Vec<u8>,
    budget: &Arc<tokio::sync::Semaphore>,
) -> MeshPacketDelivery {
    let permit = match Arc::clone(budget).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
            crate::status::record_packet(
                &address.to_string(),
                crate::status::PacketCounter::Dropped,
            );
            tracing::debug!(peer_address = %address, "dropping outbound mesh packet because the global packet budget is full");
            return MeshPacketDelivery::Dropped;
        }
    };
    match sender.try_send(QueuedMeshPacket {
        payload: packet,
        queued_at: Instant::now(),
        _budget_permit: permit,
    }) {
        Ok(()) => MeshPacketDelivery::Queued,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
            crate::status::record_packet(
                &address.to_string(),
                crate::status::PacketCounter::Dropped,
            );
            tracing::debug!(peer_address = %address, "dropping outbound mesh packet because the peer send queue is full");
            MeshPacketDelivery::Dropped
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            MeshPacketDelivery::ReceiverClosed
        }
    }
}

struct QueuedMeshPacket {
    payload: Vec<u8>,
    queued_at: Instant,
    _budget_permit: tokio::sync::OwnedSemaphorePermit,
}

fn mesh_packet_expired(queued_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(queued_at) >= MESH_OUTBOUND_PACKET_TTL
}

fn discard_queued_mesh_packets(
    receiver: &mut tokio::sync::mpsc::Receiver<QueuedMeshPacket>,
    address: Ipv4Addr,
) -> usize {
    let mut dropped = 0_u64;
    while receiver.try_recv().is_ok() {
        dropped = dropped.saturating_add(1);
    }
    if dropped > 0 {
        MESH_DROPPED_PACKETS.fetch_add(dropped, Ordering::Relaxed);
        for _ in 0..dropped {
            crate::status::record_packet(
                &address.to_string(),
                crate::status::PacketCounter::Dropped,
            );
        }
        tracing::debug!(peer_address = %address, dropped, "discarding queued mesh packets after path failure");
    }
    usize::try_from(dropped).unwrap_or(usize::MAX)
}

pub type PeerConnectFuture =
    Pin<Box<dyn Future<Output = Result<PeerChannel, IdentityError>> + Send>>;
pub type PeerConnector = Arc<dyn Fn(bool) -> PeerConnectFuture + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathQualityPolicy {
    max_rtt: Duration,
    max_loss_percent: u8,
    bad_windows: u8,
}

impl Default for PathQualityPolicy {
    fn default() -> Self {
        Self {
            max_rtt: Duration::from_millis(350),
            max_loss_percent: 20,
            bad_windows: 2,
        }
    }
}

impl PathQualityPolicy {
    fn from_values(
        rtt_ms: Option<&str>,
        loss_percent: Option<&str>,
        windows: Option<&str>,
    ) -> Self {
        let defaults = Self::default();
        let parse = |name: &str, value: Option<&str>, min: u64, max: u64, default: u64| {
            value.map_or(default, |raw| match raw.parse::<u64>() {
                Ok(value) if (min..=max).contains(&value) => value,
                _ => {
                    tracing::warn!(
                        variable = name,
                        value = raw,
                        "invalid path quality setting; using default"
                    );
                    default
                }
            })
        };
        Self {
            max_rtt: Duration::from_millis(parse(
                "MINI_TUNNEL_QUALITY_RTT_THRESHOLD_MS",
                rtt_ms,
                1,
                60_000,
                defaults.max_rtt.as_millis() as u64,
            )),
            max_loss_percent: parse(
                "MINI_TUNNEL_QUALITY_LOSS_THRESHOLD_PERCENT",
                loss_percent,
                0,
                100,
                defaults.max_loss_percent as u64,
            ) as u8,
            bad_windows: parse(
                "MINI_TUNNEL_QUALITY_BAD_WINDOWS",
                windows,
                1,
                30,
                defaults.bad_windows as u64,
            ) as u8,
        }
    }

    fn from_environment() -> Self {
        Self::from_values(
            std::env::var("MINI_TUNNEL_QUALITY_RTT_THRESHOLD_MS")
                .ok()
                .as_deref(),
            std::env::var("MINI_TUNNEL_QUALITY_LOSS_THRESHOLD_PERCENT")
                .ok()
                .as_deref(),
            std::env::var("MINI_TUNNEL_QUALITY_BAD_WINDOWS")
                .ok()
                .as_deref(),
        )
    }
}

static PATH_QUALITY_POLICY: OnceLock<PathQualityPolicy> = OnceLock::new();

fn path_quality_policy() -> &'static PathQualityPolicy {
    PATH_QUALITY_POLICY.get_or_init(PathQualityPolicy::from_environment)
}

fn effective_health_probe_interval(configured_interval: Duration) -> Duration {
    configured_interval.min(HEALTH_PROBE_INTERVAL)
}

#[cfg(test)]
fn quality_detection_budget(
    policy: PathQualityPolicy,
    probe_timeout: Duration,
    probe_interval: Duration,
) -> Duration {
    let required_probes = u32::from(policy.bad_windows).saturating_mul(3);
    // Probe misses are counted while sending the next keepalive, then observed by the
    // following health tick. Include that polling delay after the final missed probe.
    probe_timeout + probe_interval * required_probes
}

fn conservative_ice_disconnected_budget() -> Duration {
    crate::ice::ICE_DISCONNECTED_TIMEOUT
        .saturating_sub(crate::ice::ICE_CONSENT_MAX_INTERVAL)
        .saturating_sub(crate::HEALTH_PROBE_TIMEOUT)
        .saturating_sub(HEALTH_PROBE_INTERVAL)
}

fn conservative_ice_disconnected_remaining(degradation_age: Duration) -> Duration {
    conservative_ice_disconnected_budget().saturating_sub(degradation_age)
}

fn mesh_path_failure_reason(quality_degraded: bool, failure: &IdentityError) -> &'static str {
    if quality_degraded {
        "quality_threshold"
    } else if matches!(failure, IdentityError::Transport(reason) if reason == "ICE consent expired")
    {
        "ice_consent_expired"
    } else {
        "transport_failure"
    }
}

/// Whether an authenticated direct UDP recovery probe meets the configured RTT limit.
#[must_use]
pub fn path_quality_rtt_is_acceptable(rtt: Duration) -> bool {
    path_quality_rtt_is_acceptable_with_policy(rtt, *path_quality_policy())
}

/// Number of consecutive bad RTT samples required before a path is considered degraded.
#[must_use]
pub fn path_quality_bad_window_limit() -> u8 {
    path_quality_policy().bad_windows
}

fn path_quality_rtt_is_acceptable_with_policy(rtt: Duration, policy: PathQualityPolicy) -> bool {
    rtt <= policy.max_rtt
}

/// Whether an authenticated candidate's measured probe loss stays within the active path policy.
#[must_use]
pub fn path_quality_loss_is_acceptable(probes_succeeded: u64, probes_missed: u64) -> bool {
    path_quality_loss_is_acceptable_with_policy(
        probes_succeeded,
        probes_missed,
        *path_quality_policy(),
    )
}

fn path_quality_loss_is_acceptable_with_policy(
    probes_succeeded: u64,
    probes_missed: u64,
    policy: PathQualityPolicy,
) -> bool {
    let total = probes_succeeded.saturating_add(probes_missed);
    total > 0
        && u128::from(probes_missed) * 100
            <= u128::from(policy.max_loss_percent) * u128::from(total)
}

fn next_direct_probe_rendezvous_delay(now: SystemTime, period: Duration) -> Duration {
    let period_nanos = period.as_nanos();
    assert!(period_nanos > 0, "rendezvous period must be non-zero");
    let now_nanos = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let remainder = now_nanos % period_nanos;
    let delay_nanos = if remainder == 0 {
        period_nanos
    } else {
        period_nanos - remainder
    };
    Duration::from_nanos(delay_nanos as u64)
}

fn coordinated_direct_probe_interval(now: SystemTime, period: Duration) -> tokio::time::Interval {
    let delay = next_direct_probe_rendezvous_delay(now, period);
    let start = tokio::time::Instant::now() + delay;
    let mut interval = tokio::time::interval_at(start, period);
    // Keep all peers on the same UTC cadence even when one probe runs past a tick.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

fn immediate_direct_probe_interval() -> tokio::time::Interval {
    let start = tokio::time::Instant::now() + Duration::from_millis(1);
    let mut interval = tokio::time::interval_at(start, Duration::from_secs(3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

fn mesh_probe_rendezvous_interval(peers: &[MeshPeerInput]) -> Duration {
    common_probe_rendezvous_interval(peers.iter().map(|peer| peer.4.as_ref().map(|_| peer.5)))
}

fn common_probe_rendezvous_interval(hints: impl Iterator<Item = Option<Duration>>) -> Duration {
    hints
        .flatten()
        .map(|hint| hint.clamp(Duration::from_millis(1), DIRECT_PROBE_RENDEZVOUS_INTERVAL))
        .min()
        // Dynamic meshes can start with no peers and receive their first peer later.
        // Use the normal recovery cadence in that case instead of the upper bound,
        // otherwise the added peer inherits a 60-second schedule it never requested.
        .unwrap_or(DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL)
}

#[derive(Default)]
pub struct PathQualityTracker {
    last_successes: u64,
    last_missed: u64,
    window_probes: u64,
    window_missed: u64,
    bad_windows: u8,
    healthy_windows: u8,
    last_window_healthy: bool,
    degraded: bool,
    policy: Option<PathQualityPolicy>,
}

impl PathQualityTracker {
    fn with_baseline(snapshot: crate::PeerHealthSnapshot) -> Self {
        Self {
            last_successes: snapshot.probes_succeeded,
            last_missed: snapshot.probes_missed,
            ..Self::default()
        }
    }

    /// Require three probes per window and the configured consecutive bad windows before degrading.
    pub fn observe(&mut self, snapshot: crate::PeerHealthSnapshot) -> bool {
        self.last_window_healthy = false;
        let successes = snapshot
            .probes_succeeded
            .saturating_sub(self.last_successes);
        let missed = snapshot.probes_missed.saturating_sub(self.last_missed);
        self.last_successes = snapshot.probes_succeeded;
        self.last_missed = snapshot.probes_missed;
        self.window_probes = self.window_probes.saturating_add(successes + missed);
        self.window_missed = self.window_missed.saturating_add(missed);
        if self.window_probes < 3 || self.degraded {
            return self.degraded;
        }
        let policy = *self.policy.get_or_insert_with(|| *path_quality_policy());
        let bad = u128::from(self.window_missed) * 100
            > u128::from(policy.max_loss_percent) * u128::from(self.window_probes)
            || snapshot.rtt.is_some_and(|rtt| rtt > policy.max_rtt);
        if bad {
            self.bad_windows = self.bad_windows.saturating_add(1);
            self.healthy_windows = 0;
        } else {
            self.bad_windows = 0;
            self.healthy_windows = self.healthy_windows.saturating_add(1);
            self.last_window_healthy = true;
        }
        self.window_probes = 0;
        self.window_missed = 0;
        self.degraded = self.bad_windows >= policy.bad_windows;
        self.degraded
    }

    fn healthy_recovery_ready(&self) -> bool {
        let policy = self.policy.unwrap_or_else(|| *path_quality_policy());
        self.healthy_windows >= policy.bad_windows
    }
}

pub struct ReconnectingPeer {
    pub address: Ipv4Addr,
    pub ipv6_address: Option<Ipv6Addr>,
    pub channel: Arc<PeerChannel>,
    pub connector: PeerConnector,
    /// Authenticated candidate probe used to migrate a healthy reliable session back to UDP.
    pub probe: Option<PeerConnector>,
    /// Desired maximum delay between authenticated direct probes. The mesh chooses one common
    /// cadence from its peers (the shortest hint, capped at 60 seconds) for ICE rendezvous.
    pub probe_cooldown: Duration,
    /// Keep one authenticated reliable standby while a UDP path is active.
    /// Both endpoints must enable this to keep a pre-paired Relay channel ready.
    pub relay_standby: bool,
}

/// Runtime membership changes consumed by the mesh packet pump.
pub enum MeshPeerUpdate {
    Add(ReconnectingPeer),
    Remove(Ipv4Addr),
    /// The Coordinator published new candidates or ICE credentials for this peer.
    CandidatesChanged(Ipv4Addr),
}

struct MeshPeerRuntime {
    traffic: crate::status::PeerTrafficCounter,
    ipv6_address: Option<Ipv6Addr>,
    channel: Arc<tokio::sync::RwLock<Arc<PeerChannel>>>,
    connector: Option<PeerConnector>,
    probe: Option<PeerConnector>,
    probe_rendezvous_interval: Duration,
    relay_standby: bool,
    candidate_refresh: tokio::sync::mpsc::Sender<()>,
    pending_events: Arc<AtomicUsize>,
    outbound: tokio::sync::mpsc::Sender<QueuedMeshPacket>,
}

struct MeshPeerReceiver {
    address: Ipv4Addr,
    traffic: crate::status::PeerTrafficCounter,
    channel: Arc<tokio::sync::RwLock<Arc<PeerChannel>>>,
    connector: Option<PeerConnector>,
    probe: Option<PeerConnector>,
    probe_rendezvous_interval: Duration,
    relay_standby: bool,
    candidate_refresh_rx: tokio::sync::mpsc::Receiver<()>,
    pending_events: Arc<AtomicUsize>,
    outbound_rx: tokio::sync::mpsc::Receiver<QueuedMeshPacket>,
    event_tx: tokio::sync::mpsc::Sender<MeshEvent>,
    quality_interval: Duration,
}

fn new_mesh_peer_runtime(
    address: Ipv4Addr,
    ipv6_address: Option<Ipv6Addr>,
    channel: Arc<PeerChannel>,
    connector: Option<PeerConnector>,
    probe: Option<PeerConnector>,
    probe_rendezvous_interval: Duration,
    relay_standby: bool,
) -> (
    MeshPeerRuntime,
    tokio::sync::mpsc::Receiver<QueuedMeshPacket>,
    tokio::sync::mpsc::Receiver<()>,
) {
    let (outbound, outbound_rx) = tokio::sync::mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
    let (candidate_refresh, candidate_refresh_rx) = tokio::sync::mpsc::channel(1);
    (
        MeshPeerRuntime {
            traffic: crate::status::traffic_counter(&address.to_string()),
            ipv6_address,
            channel: Arc::new(tokio::sync::RwLock::new(channel)),
            connector,
            probe,
            probe_rendezvous_interval,
            relay_standby,
            candidate_refresh,
            pending_events: Arc::new(AtomicUsize::new(0)),
            outbound,
        },
        outbound_rx,
        candidate_refresh_rx,
    )
}

struct MeshReceiverTasks(HashMap<Ipv4Addr, tokio::task::JoinHandle<()>>);

struct AbortOnDropTask(Option<tokio::task::JoinHandle<()>>);

// At most eight authenticated peer packets wait for the tunnel writer per standby channel.
const MESH_RECEIVE_QUEUE_PER_PEER: usize = MESH_OUTBOUND_QUEUE_PER_PEER;
type MeshReceiveQueue =
    Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<Vec<u8>, IdentityError>>>>;

/// Owns the only receiver for a peer channel and keeps a small, bounded packet queue.
/// Retaining this task across path promotion avoids canceling a partially-read TCP frame.
struct MeshReceivePump {
    channel: Arc<PeerChannel>,
    receiver: MeshReceiveQueue,
    activity: tokio::sync::watch::Receiver<u64>,
    task: tokio::task::JoinHandle<()>,
    last_health_successes: u64,
    last_health_missed: u64,
    consecutive_misses: u8,
}

impl MeshReceivePump {
    fn spawn(channel: Arc<PeerChannel>, address: Ipv4Addr) -> Self {
        let (sender, receiver) = tokio::sync::mpsc::channel(MESH_RECEIVE_QUEUE_PER_PEER);
        let (activity_sender, activity) = tokio::sync::watch::channel(0_u64);
        let task_channel = Arc::clone(&channel);
        let peer_key = address.to_string();
        let task = tokio::spawn(async move {
            loop {
                match task_channel.recv_packet().await {
                    Ok(packet) => {
                        activity_sender.send_modify(|activity| {
                            *activity = activity.wrapping_add(1);
                        });
                        if packet.is_empty() {
                            continue;
                        }
                        match sender.try_send(Ok(packet)) {
                            Ok(()) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
                                crate::status::record_packet(
                                    &peer_key,
                                    crate::status::PacketCounter::Dropped,
                                );
                                tracing::debug!(
                                    peer_address = %peer_key,
                                    "dropping inbound packet because the peer receive queue is full"
                                );
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            peer_address = %peer_key,
                            path = task_channel.transport_name(),
                            %error,
                            "peer receive pump stopped after transport receive failure"
                        );
                        let _ = sender.send(Err(error)).await;
                        break;
                    }
                }
            }
        });
        let health = channel.health_snapshot();
        Self {
            channel,
            receiver: Arc::new(tokio::sync::Mutex::new(receiver)),
            activity,
            task,
            last_health_successes: health.probes_succeeded,
            last_health_missed: health.probes_missed,
            consecutive_misses: 0,
        }
    }

    async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
        self.channel.close_async().await;
    }
}

fn mesh_receive(
    active: Arc<PeerChannel>,
    standby: Option<(
        Arc<PeerChannel>,
        MeshReceiveQueue,
        tokio::sync::watch::Receiver<u64>,
    )>,
) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, IdentityError>> + Send>> {
    if let Some((standby_channel, receiver, mut activity)) = standby
        && Arc::ptr_eq(&standby_channel, &active)
    {
        Box::pin(async move {
            tokio::select! {
                packet = async { receiver.lock().await.recv().await } => packet.unwrap_or_else(|| {
                    Err(IdentityError::Transport("peer receive pump stopped".to_owned()))
                }),
                changed = activity.changed() => {
                    if changed.is_ok() {
                        Ok(Vec::new())
                    } else {
                        Err(IdentityError::Transport("peer receive pump stopped".to_owned()))
                    }
                }
            }
        })
    } else {
        Box::pin(async move { active.recv_packet().await })
    }
}

impl Drop for MeshReceivePump {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AbortOnDropTask {
    fn abort(&self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }

    async fn abort_and_wait(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for AbortOnDropTask {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

fn spawn_reliable_fallback_task(
    connector: &PeerConnector,
    address: Ipv4Addr,
    sender: tokio::sync::mpsc::Sender<Result<PeerChannel, IdentityError>>,
) -> AbortOnDropTask {
    let connector = Arc::clone(connector);
    AbortOnDropTask(Some(tokio::spawn(async move {
        let mut attempt = 0_u32;
        loop {
            tokio::time::sleep(crate::mesh_reconnect_delay(attempt)).await;
            attempt = attempt.saturating_add(1);
            match connector(true).await {
                Ok(candidate) => {
                    let _ = sender.send(Ok(candidate)).await;
                    break;
                }
                Err(IdentityError::UnauthorizedPeer) => {
                    let _ = sender.send(Err(IdentityError::UnauthorizedPeer)).await;
                    break;
                }
                Err(error) => tracing::warn!(
                    peer_address = %address,
                    attempt,
                    error = %error,
                    "reliable fallback connection attempt failed"
                ),
            }
        }
    })))
}

async fn cancel_prepared_fallback(
    fallback_task: &mut Option<AbortOnDropTask>,
    fallback_rx: &mut tokio::sync::mpsc::Receiver<Result<PeerChannel, IdentityError>>,
    ready_fallback: &mut Option<MeshReceivePump>,
) {
    if let Some(task) = fallback_task.take() {
        task.abort_and_wait().await;
    }
    while let Ok(result) = fallback_rx.try_recv() {
        if let Ok(candidate) = result {
            candidate.close_async().await;
        }
    }
    if let Some(candidate) = ready_fallback.take() {
        candidate.stop().await;
    }
}

async fn take_live_ready_fallback(
    ready_fallback: &mut Option<MeshReceivePump>,
    address: Ipv4Addr,
) -> Option<MeshReceivePump> {
    if ready_fallback
        .as_ref()
        .is_some_and(|candidate| candidate.task.is_finished())
    {
        if let Some(candidate) = ready_fallback.take() {
            tracing::warn!(
                peer_address = %address,
                path = candidate.channel.transport_name(),
                "discarding a closed prepared reliable fallback"
            );
            candidate.stop().await;
        }
        return None;
    }
    ready_fallback.take()
}

async fn wait_for_ice_consent_state_change(
    receiver: &mut Option<tokio::sync::watch::Receiver<bool>>,
    last_state: &mut bool,
) -> bool {
    let Some(receiver) = receiver.as_mut() else {
        std::future::pending::<()>().await;
        unreachable!();
    };
    let current = *receiver.borrow();
    if current != *last_state {
        *last_state = current;
        return current;
    }
    if receiver.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
    let current = *receiver.borrow();
    *last_state = current;
    current
}

async fn wait_for_ice_consent_failure_signal(
    receiver: &mut Option<tokio::sync::watch::Receiver<bool>>,
) -> bool {
    let Some(receiver) = receiver else {
        return std::future::pending::<bool>().await;
    };
    loop {
        if *receiver.borrow() {
            return true;
        }
        if receiver.changed().await.is_err() {
            return false;
        }
    }
}

fn unix_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn start_retired_ice_consent_observation(
    peer_address: Ipv4Addr,
    active: &Arc<PeerChannel>,
    fallback_path: &str,
) -> Option<(Arc<PeerChannel>, u64, Instant)> {
    if !active.has_ice_consent_monitor() {
        return None;
    }
    if active
        .ice_consent_failure_receiver()
        .is_some_and(|receiver| *receiver.borrow())
    {
        tracing::debug!(
            peer_address = %peer_address,
            path = active.transport_name(),
            "ICE consent had already failed before reliable fallback became active"
        );
        return None;
    }
    let fallback_ready_at_unix_ms = unix_timestamp_ms();
    let fallback_ready_at = Instant::now();
    tracing::info!(
        peer_address = %peer_address,
        from_path = active.transport_name(),
        to_path = fallback_path,
        fallback_ready_at_unix_ms,
        "starting bounded ICE consent observation on retired UDP path"
    );
    Some((
        Arc::clone(active),
        fallback_ready_at_unix_ms,
        fallback_ready_at,
    ))
}

async fn stop_retired_ice_consent_observation(
    peer_address: Ipv4Addr,
    retired: &mut Option<(Arc<PeerChannel>, u64, Instant)>,
    reason: &'static str,
) {
    if let Some((peer, fallback_ready_at_unix_ms, fallback_ready_at)) = retired.take() {
        let observation_ended_at_unix_ms = unix_timestamp_ms();
        tracing::info!(
            peer_address = %peer_address,
            fallback_ready_at_unix_ms,
            observation_ended_at_unix_ms,
            ice_consent_observation_ms = fallback_ready_at.elapsed().as_millis() as u64,
            reason,
            "stopping bounded ICE consent observation"
        );
        peer.stop_ice_consent_monitor().await;
    }
}

impl Deref for MeshReceiverTasks {
    type Target = HashMap<Ipv4Addr, tokio::task::JoinHandle<()>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for MeshReceiverTasks {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for MeshReceiverTasks {
    fn drop(&mut self) {
        for task in self.0.values() {
            task.abort();
        }
    }
}

type MeshPeerInput = (
    Ipv4Addr,
    Option<Ipv6Addr>,
    Arc<PeerChannel>,
    Option<PeerConnector>,
    Option<PeerConnector>,
    Duration,
    bool,
);

#[derive(Debug, Error)]
pub enum PeerTunnelError {
    #[error(transparent)]
    Tun(#[from] TunError),
    #[error(transparent)]
    Peer(#[from] IdentityError),
    #[error("no authenticated peers remain connected")]
    NoPeers,
    #[error("multiple authenticated peers claim the same overlay IP address")]
    DuplicatePeerAddress,
}

/// Injectable boundary that allows the packet pump to be tested without a privileged OS TUN.
#[allow(async_fn_in_trait)]
pub trait TunnelPacketIo: Sync {
    async fn read_outbound_packet(&self) -> Result<Vec<u8>, TunError>;
    async fn write_inbound_packet(
        &self,
        packet: &[u8],
        expected_peer_ipv4: Ipv4Addr,
    ) -> Result<(), TunError>;

    async fn write_inbound_ip_packet(
        &self,
        packet: &[u8],
        expected_peer_ipv4: Ipv4Addr,
        expected_peer_ipv6: Option<Ipv6Addr>,
    ) -> Result<(), TunError> {
        let (source, _) = crate::tun_device::packet_addresses(packet)?;
        match source {
            IpAddr::V4(source) if source == expected_peer_ipv4 => {
                self.write_inbound_packet(packet, expected_peer_ipv4).await
            }
            IpAddr::V6(source) if Some(source) == expected_peer_ipv6 => {
                Err(crate::tun_device::IpPacketError::UnexpectedSource.into())
            }
            _ => Err(crate::tun_device::IpPacketError::UnexpectedSource.into()),
        }
    }
}

impl TunnelPacketIo for crate::tun_device::TunDevice {
    async fn read_outbound_packet(&self) -> Result<Vec<u8>, TunError> {
        crate::tun_device::TunDevice::read_outbound_packet(self).await
    }

    async fn write_inbound_packet(
        &self,
        packet: &[u8],
        expected_peer_ipv4: Ipv4Addr,
    ) -> Result<(), TunError> {
        crate::tun_device::TunDevice::write_inbound_packet(self, packet, expected_peer_ipv4).await
    }

    async fn write_inbound_ip_packet(
        &self,
        packet: &[u8],
        expected_peer_ipv4: Ipv4Addr,
        expected_peer_ipv6: Option<Ipv6Addr>,
    ) -> Result<(), TunError> {
        let (source, _) = crate::tun_device::packet_addresses(packet)?;
        let expected_peer = match source {
            IpAddr::V4(source) if source == expected_peer_ipv4 => IpAddr::V4(source),
            IpAddr::V6(source) if Some(source) == expected_peer_ipv6 => IpAddr::V6(source),
            _ => return Err(crate::tun_device::IpPacketError::UnexpectedSource.into()),
        };
        crate::tun_device::TunDevice::write_inbound_ip_packet(self, packet, expected_peer).await
    }
}

/// Forward validated IPv4 packets in both directions until the TUN or peer fails.
///
/// Calls `send_packet` only with local-originated packets. Incoming packets are revalidated by the
/// packet device against the authenticated peer's assigned address before entering the local stack.
pub async fn pump_peer_packets<T: TunnelPacketIo>(
    packet_io: &T,
    peer: &PeerChannel,
    peer_ipv4: Ipv4Addr,
    peer_ipv6: Option<Ipv6Addr>,
) -> Result<(), PeerTunnelError> {
    let key = format!("peer@{peer_ipv4}");
    let mut keepalive = tokio::time::interval(Duration::from_secs(10));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    let mut last_received = tokio::time::Instant::now();
    let mut inbound = Box::pin(peer.recv_packet());
    let initial_health = peer.health_snapshot();
    crate::status::update(
        key.clone(),
        true,
        peer.transport_name(),
        initial_health.rtt.map(|rtt| rtt.as_millis() as u64),
        initial_health.probes_succeeded,
        initial_health.probes_missed,
        None,
    );
    let traffic = crate::status::traffic_counter(&key);
    let outcome = loop {
        tokio::select! {
            _ = peer.wait_ice_consent_failure() => {
                break Err(IdentityError::Transport("ICE consent expired".to_owned()).into());
            }
            outbound = packet_io.read_outbound_packet() => {
                let packet = match outbound {
                    Ok(packet) => packet,
                    Err(TunError::InvalidPacket(_)) => continue,
                    Err(error) => break Err(error.into()),
                };
                if let Err(error) = peer.send_packet(&packet).await {
                    break Err(error.into());
                }
                traffic.record(crate::status::PacketCounter::Sent);
            }
            result = tokio::time::timeout_at(last_received + Duration::from_secs(30), &mut inbound) => {
                let packet = match result {
                    Ok(Ok(packet)) => packet,
                    Ok(Err(error)) => break Err(error.into()),
                    Err(_) => break Err(IdentityError::Transport("peer keepalive timed out".to_owned()).into()),
                };
                last_received = tokio::time::Instant::now();
                if !packet.is_empty() {
                    match packet_io
                        .write_inbound_ip_packet(&packet, peer_ipv4, peer_ipv6)
                        .await
                    {
                        Ok(()) => traffic.record(crate::status::PacketCounter::Received),
                        Err(TunError::InvalidPacket(_)) => {
                            traffic.record(crate::status::PacketCounter::Rejected)
                        }
                        Err(error) => break Err(error.into()),
                    }
                }
                inbound = Box::pin(peer.recv_packet());
            }
            _ = keepalive.tick() => {
                let health = peer.health_snapshot();
                crate::status::update(
                    key.clone(), true, peer.transport_name(),
                    health.rtt.map(|rtt| rtt.as_millis() as u64),
                    health.probes_succeeded, health.probes_missed, None,
                );
                if let Err(error) = peer.send_keepalive().await {
                    break Err(error.into());
                }
            },
        }
    };
    peer.stop_ice_consent_monitor().await;
    let health = peer.health_snapshot();
    crate::status::update(
        key,
        false,
        peer.transport_name(),
        health.rtt.map(|rtt| rtt.as_millis() as u64),
        health.probes_succeeded,
        health.probes_missed,
        None,
    );
    outcome
}

async fn receive_mesh_peer(receiver: MeshPeerReceiver) {
    let MeshPeerReceiver {
        address,
        traffic,
        channel,
        connector,
        probe,
        probe_rendezvous_interval,
        relay_standby,
        mut candidate_refresh_rx,
        pending_events,
        mut outbound_rx,
        event_tx,
        quality_interval,
    } = receiver;
    // Keep the previous nominated UDP session alive only as an ICE consent observer after
    // switching packet forwarding to a reliable path. The recovery probe cadence bounds it.
    let mut retired_ice_consent: Option<(Arc<PeerChannel>, u64, Instant)> = None;
    let mut selected_standby: Option<MeshReceivePump> = None;
    loop {
        let active = Arc::clone(&*channel.read().await);
        let mut active_standby = selected_standby.take();
        if active_standby
            .as_ref()
            .is_some_and(|standby| !Arc::ptr_eq(&standby.channel, &active))
            && let Some(stale) = active_standby.take()
        {
            stale.stop().await;
        }
        // Probe often enough to observe a sustained UDP loss window before the QUIC idle timeout.
        // User-configured shorter intervals remain respected for tests and constrained deployments.
        let mut keepalive =
            tokio::time::interval(effective_health_probe_interval(quality_interval));
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        let mut last_received = tokio::time::Instant::now();
        let mut inbound = mesh_receive(
            Arc::clone(&active),
            active_standby.as_ref().map(|standby| {
                (
                    Arc::clone(&standby.channel),
                    Arc::clone(&standby.receiver),
                    standby.activity.clone(),
                )
            }),
        );
        let mut ice_consent_degraded = active.ice_consent_degraded_receiver();
        let mut last_ice_consent_degraded = false;
        let mut health_status_windows = 0_u8;
        let initial_health = active.health_snapshot();
        let mut quality = PathQualityTracker::with_baseline(initial_health);
        let mut last_health_successes = initial_health.probes_succeeded;
        let mut last_health_missed = initial_health.probes_missed;
        let mut unresolved_health_misses = 0_u64;
        let mut udp_degradation_started_at: Option<Instant> = None;
        let mut fallback_cooldown_until = tokio::time::Instant::now();
        crate::status::update(
            address.to_string(),
            true,
            active.transport_name(),
            initial_health.rtt.map(|rtt| rtt.as_millis() as u64),
            initial_health.probes_succeeded,
            initial_health.probes_missed,
            None,
        );
        let mut force_reliable = false;
        let mut retired_consent_failure = retired_ice_consent
            .as_ref()
            .and_then(|(peer, _, _)| peer.ice_consent_failure_receiver());
        let mut observe_retired_consent = retired_consent_failure.is_some();
        let mut probe_interval =
            coordinated_direct_probe_interval(SystemTime::now(), probe_rendezvous_interval);
        let mut candidate_refresh_pending = false;
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::channel(1);
        let mut probe_task = None;
        let (fallback_tx, mut fallback_rx) = tokio::sync::mpsc::channel(1);
        let mut fallback_task = None;
        let mut ready_fallback = None;
        let mut next_standby = None;
        if relay_standby
            && is_udp_path(active.transport_name())
            && let Some(connector) = connector.as_ref()
        {
            tracing::info!(peer_address = %address, path = active.transport_name(), "preparing opt-in reliable Relay standby");
            fallback_task = Some(spawn_reliable_fallback_task(
                connector,
                address,
                fallback_tx.clone(),
            ));
        }
        let outcome = loop {
            tokio::select! {
                result = tokio::time::timeout_at(last_received + PEER_IDLE_TIMEOUT, &mut inbound) => {
                    let result = match result {
                        Ok(result) => result,
                        Err(_) => Err(IdentityError::Transport("peer keepalive timed out".to_owned())),
                    };
                    match result {
                        Ok(packet) => {
                            last_received = tokio::time::Instant::now();
                            inbound = mesh_receive(
                                Arc::clone(&active),
                                active_standby.as_ref().map(|standby| {
                                    (
                                        Arc::clone(&standby.channel),
                                        Arc::clone(&standby.receiver),
                                        standby.activity.clone(),
                                    )
                                }),
                            );
                            if !packet.is_empty()
                                && try_deliver_mesh_packet(&event_tx, address, packet, &pending_events)
                                    == MeshPacketDelivery::ReceiverClosed
                            {
                                return;
                            }
                        }
                        Err(error) => break Err(error),
                    }
                }
                _ = active.wait_ice_consent_failure() => {
                    break Err(IdentityError::Transport("ICE consent expired".to_owned()));
                }
                consent_failed = wait_for_ice_consent_failure_signal(&mut retired_consent_failure), if observe_retired_consent => {
                    if let Some((retired, fallback_ready_at_unix_ms, fallback_ready_at)) = retired_ice_consent.take() {
                        if consent_failed {
                            let consent_expiry_observed_at_unix_ms = unix_timestamp_ms();
                            tracing::info!(
                                peer_address = %address,
                                fallback_ready_at_unix_ms,
                                consent_expiry_observed_at_unix_ms,
                                ice_consent_observation_ms = fallback_ready_at.elapsed().as_millis() as u64,
                                active_path = active.transport_name(),
                                reason = "ice_consent_expired_after_reliable_fallback",
                                "retired direct ICE consent monitor reported expiry while reliable path remained active"
                            );
                        } else {
                            tracing::warn!(
                                peer_address = %address,
                                fallback_ready_at_unix_ms,
                                observation_ms = fallback_ready_at.elapsed().as_millis() as u64,
                                active_path = active.transport_name(),
                                reason = "ice_consent_monitor_stopped_without_failure",
                                "retired ICE consent monitor stopped before reporting expiry"
                            );
                        }
                        retired.stop_ice_consent_monitor().await;
                        retired_consent_failure = None;
                        observe_retired_consent = false;
                    }
                }
                degraded = wait_for_ice_consent_state_change(
                    &mut ice_consent_degraded,
                    &mut last_ice_consent_degraded,
                ), if ice_consent_degraded.is_some() && !force_reliable => {
                    if degraded {
                        if fallback_task.is_none()
                            && ready_fallback.is_none()
                            && let Some(connector) = connector.as_ref()
                        {
                            tracing::warn!(
                                peer_address = %address,
                                path = active.transport_name(),
                                reason = "ice_consent_disconnected",
                                "preparing reliable fallback while ICE consent is in its disconnected grace period"
                            );
                            fallback_task = Some(spawn_reliable_fallback_task(
                                connector,
                                address,
                                fallback_tx.clone(),
                            ));
                        }
                    } else if !relay_standby
                        && (fallback_task.is_some() || ready_fallback.is_some())
                    {
                        cancel_prepared_fallback(
                            &mut fallback_task,
                            &mut fallback_rx,
                            &mut ready_fallback,
                        )
                        .await;
                    }
                }
                outbound = outbound_rx.recv() => {
                    let Some(packet) = outbound else { return };
                    if mesh_packet_expired(packet.queued_at, Instant::now()) {
                        MESH_DROPPED_PACKETS.fetch_add(1, Ordering::Relaxed);
                        traffic.record(crate::status::PacketCounter::Dropped);
                        tracing::debug!(peer_address = %address, "dropping expired queued mesh packet");
                        continue;
                    }
                    if let Err(error) = active.send_packet(&packet.payload).await {
                        break Err(error);
                    }
                    traffic.record(crate::status::PacketCounter::Sent);
                }
                refresh = candidate_refresh_rx.recv(), if probe.is_some() && active.transport_name() != "QUIC/UDP" => {
                    if refresh.is_some() {
                        if probe_task.is_some() {
                            candidate_refresh_pending = true;
                        } else {
                            probe_interval = immediate_direct_probe_interval();
                        }
                        let next_probe_delay = next_direct_probe_rendezvous_delay(
                            SystemTime::now(),
                            probe_rendezvous_interval,
                        );
                        tracing::debug!(
                            peer_address = %address,
                            active_path = active.transport_name(),
                            next_probe_delay_ms = next_probe_delay.as_millis() as u64,
                            rendezvous_interval_ms = probe_rendezvous_interval.as_millis() as u64,
                            "peer candidates changed; scheduling an authenticated direct recovery probe"
                        );
                    }
                }
                _ = keepalive.tick() => {
                    let health = active.health_snapshot();
                    let new_successes = health.probes_succeeded.saturating_sub(last_health_successes);
                    let new_missed = health.probes_missed.saturating_sub(last_health_missed);
                    last_health_successes = health.probes_succeeded;
                    last_health_missed = health.probes_missed;
                    if new_missed > 0 {
                        unresolved_health_misses = unresolved_health_misses.saturating_add(new_missed);
                        if is_udp_path(active.transport_name()) {
                            udp_degradation_started_at.get_or_insert_with(Instant::now);
                        }
                    } else if new_successes > 0 {
                        unresolved_health_misses = 0;
                        udp_degradation_started_at = None;
                    }
                    crate::status::update(
                        address.to_string(), true, active.transport_name(),
                        health.rtt.map(|rtt| rtt.as_millis() as u64),
                        health.probes_succeeded, health.probes_missed, None,
                    );
                    health_status_windows += 1;
                    if health_status_windows == 6 {
                        health_status_windows = 0;
                        tracing::debug!(
                            peer_address = %address,
                            path = active.transport_name(),
                            rtt_ms = health.rtt.map(|rtt| rtt.as_millis() as u64),
                            probes_succeeded = health.probes_succeeded,
                            probes_missed = health.probes_missed,
                            "peer path health snapshot"
                        );
                    }
                    let quality_degraded = quality.observe(health);
                    let completed_healthy_window = quality.last_window_healthy;
                    if !force_reliable
                        && is_udp_path(active.transport_name())
                        && unresolved_health_misses >= EARLY_FALLBACK_MISSES
                        && !completed_healthy_window
                        && tokio::time::Instant::now() >= fallback_cooldown_until
                        && fallback_task.is_none()
                        && ready_fallback.is_none()
                        && let Some(connector) = connector.as_ref()
                    {
                        let degradation_age = udp_degradation_started_at.map(|started| started.elapsed());
                        let disconnected_deadline_remaining = degradation_age
                            .map(conservative_ice_disconnected_remaining);
                        tracing::debug!(
                            peer_address = %address,
                            unresolved_missed_probes = unresolved_health_misses,
                            udp_degradation_age_ms = degradation_age.map(|age| age.as_millis() as u64),
                            conservative_ice_disconnected_remaining_ms = disconnected_deadline_remaining.map(|remaining| remaining.as_millis() as u64),
                            "preparing reliable fallback while UDP health is degraded"
                        );
                        fallback_task = Some(spawn_reliable_fallback_task(
                            connector,
                            address,
                            fallback_tx.clone(),
                        ));
                    }
                    if quality.healthy_recovery_ready()
                        && !force_reliable
                        && !relay_standby
                        && (fallback_task.is_some() || ready_fallback.is_some())
                    {
                        cancel_prepared_fallback(
                            &mut fallback_task,
                            &mut fallback_rx,
                            &mut ready_fallback,
                        )
                        .await;
                    }
                    if is_udp_path(active.transport_name()) && quality_degraded && !force_reliable {
                        let degradation_age = udp_degradation_started_at.map(|started| started.elapsed());
                        let disconnected_deadline_remaining = degradation_age
                            .map(conservative_ice_disconnected_remaining);
                        tracing::warn!(
                            peer_address = %address,
                            path = active.transport_name(),
                            rtt_ms = health.rtt.map(|rtt| rtt.as_millis() as u64),
                            probes_succeeded = health.probes_succeeded,
                            probes_missed = health.probes_missed,
                            udp_degradation_age_ms = degradation_age.map(|age| age.as_millis() as u64),
                            conservative_ice_disconnected_remaining_ms = disconnected_deadline_remaining.map(|remaining| remaining.as_millis() as u64),
                            reason = "quality_threshold",
                            "peer path quality degraded; switching to reliable fallback"
                        );
                        crate::status::update(
                            address.to_string(), true, active.transport_name(),
                            health.rtt.map(|rtt| rtt.as_millis() as u64),
                            health.probes_succeeded, health.probes_missed, Some("quality_threshold"),
                        );
                        force_reliable = true;
                        let Some(connector) = connector.as_ref() else {
                            break Err(IdentityError::Transport(
                                "peer path quality degraded".to_owned(),
                            ));
                        };
                        let prepared_fallback =
                            take_live_ready_fallback(&mut ready_fallback, address).await;
                        if let Some(candidate) = prepared_fallback
                            && path_rank(candidate.channel.transport_name())
                                > path_rank(active.transport_name())
                        {
                            let previous_path = active.transport_name();
                            let fallback_path = candidate.channel.transport_name();
                            tracing::info!(
                                peer_address = %address,
                                from_path = previous_path,
                                to_path = fallback_path,
                                reason = "quality_threshold",
                                udp_degradation_age_ms = udp_degradation_started_at.map(|started: Instant| started.elapsed().as_millis() as u64),
                                conservative_ice_disconnected_remaining_ms = udp_degradation_started_at.map(|started: Instant| conservative_ice_disconnected_remaining(started.elapsed()).as_millis() as u64),
                                "peer path switched to prepared reliable fallback"
                            );
                            retired_ice_consent = start_retired_ice_consent_observation(
                                address,
                                &active,
                                fallback_path,
                            );
                            *channel.write().await = Arc::clone(&candidate.channel);
                            next_standby = Some(candidate);
                            let health = channel.read().await.health_snapshot();
                            crate::status::update(
                                address.to_string(), true, fallback_path,
                                health.rtt.map(|rtt| rtt.as_millis() as u64),
                                health.probes_succeeded, health.probes_missed,
                                Some("quality_threshold"),
                            );
                            break Ok(());
                        }
                        if fallback_task.is_none() {
                            fallback_task = Some(spawn_reliable_fallback_task(
                                connector,
                                address,
                                fallback_tx.clone(),
                            ));
                        }
                    }
                    if let Err(error) = active.send_keepalive().await {
                        break Err(error);
                    }
                    if relay_standby
                        && let Some(standby) = ready_fallback.as_mut()
                    {
                        if let Err(error) = standby.channel.send_keepalive().await {
                            tracing::warn!(peer_address = %address, %error, "reliable Relay standby probe send failed");
                        }
                        let health = standby.channel.health_snapshot();
                        if health.probes_succeeded > standby.last_health_successes {
                            standby.consecutive_misses = 0;
                        } else if health.probes_missed > standby.last_health_missed {
                            standby.consecutive_misses = standby.consecutive_misses.saturating_add(1);
                        }
                        standby.last_health_successes = health.probes_succeeded;
                        standby.last_health_missed = health.probes_missed;
                    }
                    let standby_discard_reason = ready_fallback.as_ref().and_then(|standby| {
                        relay_standby_discard_reason(
                            standby.task.is_finished(),
                            relay_standby,
                            standby.consecutive_misses,
                        )
                    });
                    if let Some(reason) = standby_discard_reason {
                        if let Some(standby) = ready_fallback.take() {
                            let health = standby.channel.health_snapshot();
                            tracing::warn!(
                                peer_address = %address,
                                path = standby.channel.transport_name(),
                                reason,
                                consecutive_probe_misses = standby.consecutive_misses,
                                probes_succeeded = health.probes_succeeded,
                                probes_missed = health.probes_missed,
                                rtt_ms = health.rtt.map(|rtt| rtt.as_millis() as u64),
                                "discarding unhealthy reliable Relay standby"
                            );
                            standby.stop().await;
                        }
                        if fallback_task.is_none()
                            && let Some(connector) = connector.as_ref()
                        {
                            fallback_task = Some(spawn_reliable_fallback_task(
                                connector,
                                address,
                                fallback_tx.clone(),
                            ));
                        }
                    }
                }
                _ = probe_interval.tick(), if probe.is_some() && active.transport_name() != "QUIC/UDP" && probe_task.is_none() => {
                    stop_retired_ice_consent_observation(
                        address,
                        &mut retired_ice_consent,
                        "direct_recovery_probe_started",
                    ).await;
                    let connector = Arc::clone(probe.as_ref().expect("guarded above"));
                    let sender = probe_tx.clone();
                    let try_udp_relay = should_probe_udp_relay_recovery(active.transport_name());
                    let coordination_channel = Arc::clone(&active);
                    probe_task = Some(tokio::spawn(async move {
                        let mut result = connector(try_udp_relay).await;
                        if let Ok(candidate) = &result
                            && path_rank(candidate.transport_name())
                                < path_rank(coordination_channel.transport_name())
                            && !coordination_channel
                                .negotiate_direct_path_promotion(candidate, Duration::from_secs(5))
                                .await
                        {
                            tracing::warn!(
                                active_path = coordination_channel.transport_name(),
                                candidate_path = candidate.transport_name(),
                                "direct UDP candidate was healthy locally but peer promotion was not confirmed"
                            );
                            candidate.close_async().await;
                            result = Err(IdentityError::Transport(
                                "peer did not confirm direct path promotion".to_owned(),
                            ));
                        }
                        let _ = sender.send(result).await;
                    }));
                }
                result = probe_rx.recv(), if probe_task.is_some() => {
                    probe_task = None;
                    let recovery_failed = match result {
                        Some(Ok(candidate))
                            if path_rank(candidate.transport_name())
                                < path_rank(active.transport_name()) =>
                        {
                            let previous_path = active.transport_name();
                            let promoted_path = candidate.transport_name();
                            let promotion_reason = udp_promotion_reason(promoted_path);
                            tracing::info!(
                                peer_address = %address,
                                from_path = previous_path,
                                to_path = promoted_path,
                                reason = promotion_reason,
                                "peer path promoted"
                            );
                            *channel.write().await = Arc::new(candidate);
                            let health = channel.read().await.health_snapshot();
                            crate::status::update(
                                address.to_string(), true, promoted_path,
                                health.rtt.map(|rtt| rtt.as_millis() as u64),
                                health.probes_succeeded, health.probes_missed, Some(promotion_reason),
                            );
                            break Ok(());
                        }
                        Some(Ok(candidate)) => {
                            candidate.close_async().await;
                            true
                        }
                        Some(Err(error)) => {
                            tracing::warn!(
                                peer_address = %address,
                                active_path = active.transport_name(),
                                %error,
                                "direct UDP recovery probe failed; retaining the active reliable path"
                            );
                            true
                        }
                        None => {
                            tracing::warn!(
                                peer_address = %address,
                                active_path = active.transport_name(),
                                "direct UDP recovery probe stopped without a result; retaining the active reliable path"
                            );
                            true
                        }
                    };
                    if recovery_failed {
                        if candidate_refresh_pending {
                            candidate_refresh_pending = false;
                            probe_interval = immediate_direct_probe_interval();
                        } else {
                            probe_interval = coordinated_direct_probe_interval(SystemTime::now(), probe_rendezvous_interval);
                        }
                        let next_probe_delay = next_direct_probe_rendezvous_delay(
                            SystemTime::now(),
                            probe_rendezvous_interval,
                        );
                        tracing::debug!(
                            peer_address = %address,
                            next_probe_delay_ms = next_probe_delay.as_millis() as u64,
                            rendezvous_interval_ms = probe_rendezvous_interval.as_millis() as u64,
                            "retaining the shared direct UDP recovery schedule after an unsuccessful probe"
                        );
                    }
                }
                result = fallback_rx.recv(), if fallback_task.is_some() => {
                    fallback_task = None;
                    match result {
                        Some(Ok(candidate)) => {
                            let candidate = MeshReceivePump::spawn(Arc::new(candidate), address);
                            if path_rank(candidate.channel.transport_name()) > path_rank(active.transport_name()) && force_reliable {
                                let previous_path = active.transport_name();
                                let fallback_path = candidate.channel.transport_name();
                                tracing::info!(
                                    peer_address = %address,
                                    from_path = previous_path,
                                    to_path = fallback_path,
                                    reason = "quality_threshold",
                                    udp_degradation_age_ms = udp_degradation_started_at.map(|started: Instant| started.elapsed().as_millis() as u64),
                                    conservative_ice_disconnected_remaining_ms = udp_degradation_started_at.map(|started: Instant| conservative_ice_disconnected_remaining(started.elapsed()).as_millis() as u64),
                                    "peer path switched to reliable fallback"
                                );
                                retired_ice_consent = start_retired_ice_consent_observation(
                                    address,
                                    &active,
                                    fallback_path,
                                );
                                *channel.write().await = Arc::clone(&candidate.channel);
                                next_standby = Some(candidate);
                                let health = channel.read().await.health_snapshot();
                                crate::status::update(
                                    address.to_string(), true, fallback_path,
                                    health.rtt.map(|rtt| rtt.as_millis() as u64),
                                    health.probes_succeeded, health.probes_missed,
                                    Some("quality_threshold"),
                                );
                                break Ok(());
                            }
                            if path_rank(candidate.channel.transport_name()) > path_rank(active.transport_name()) {
                            tracing::debug!(
                                peer_address = %address,
                                path = candidate.channel.transport_name(),
                                udp_degradation_age_ms = udp_degradation_started_at.map(|started: Instant| started.elapsed().as_millis() as u64),
                                conservative_ice_disconnected_remaining_ms = udp_degradation_started_at.map(|started: Instant| conservative_ice_disconnected_remaining(started.elapsed()).as_millis() as u64),
                                "reliable fallback is ready; retaining the active path until degradation"
                            );
                            ready_fallback = Some(candidate);
                            } else {
                                candidate.stop().await;
                            }
                        }
                        Some(Err(error)) if !force_reliable => {
                            fallback_cooldown_until = tokio::time::Instant::now()
                                + Duration::from_secs(30);
                            tracing::warn!(
                                peer_address = %address,
                                error = %error,
                                "early reliable fallback preparation failed while the active path remains usable"
                            );
                        }
                        Some(Err(error)) => break Err(error),
                        None => break Err(IdentityError::Transport(
                            "reliable fallback task stopped".to_owned(),
                        )),
                    }
                }
            }
        };
        drop(inbound);
        let pending_direct_probe = if outcome
            .as_ref()
            .is_err_and(IdentityError::is_transport_failure)
            && active.transport_name() != "QUIC/UDP"
        {
            if let Some(task) = probe_task.take() {
                let result = tokio::time::timeout(DIRECT_PROBE_HANDOFF_GRACE, probe_rx.recv())
                    .await
                    .ok()
                    .flatten();
                if result.is_some() {
                    let _ = task.await;
                } else {
                    task.abort();
                    let _ = task.await;
                    if let Ok(Ok(candidate)) = probe_rx.try_recv() {
                        candidate.close_async().await;
                    }
                }
                result
            } else {
                None
            }
        } else {
            if let Some(task) = probe_task.take() {
                task.abort();
            }
            None
        };
        let failure = match outcome {
            Ok(()) => {
                if let Some(task) = fallback_task.take() {
                    task.abort();
                }
                if let Some(standby) = active_standby.take() {
                    standby.stop().await;
                }
                selected_standby = next_standby.take();
                if retired_ice_consent
                    .as_ref()
                    .is_some_and(|(retired, _, _)| Arc::ptr_eq(retired, &active))
                {
                    active.close();
                } else {
                    active.stop_ice_consent_monitor().await;
                }
                continue;
            }
            Err(failure) => failure,
        };
        if let Some(Ok(candidate)) = pending_direct_probe {
            if path_rank(candidate.transport_name()) < path_rank(active.transport_name()) {
                candidate.close_async().await;
                tracing::warn!(
                    peer_address = %address,
                    active_path = active.transport_name(),
                    candidate_path = candidate.transport_name(),
                    "direct UDP candidate completed after the reliable coordination channel closed; retaining recovery fallback"
                );
            } else {
                candidate.close_async().await;
            }
        }
        let health = active.health_snapshot();
        if is_udp_path(active.transport_name()) && failure.is_transport_failure() {
            force_reliable = true;
        }
        let prepared_fallback = take_live_ready_fallback(&mut ready_fallback, address).await;
        if let Some(candidate) = prepared_fallback {
            if path_rank(candidate.channel.transport_name()) > path_rank(active.transport_name()) {
                discard_queued_mesh_packets(&mut outbound_rx, address);
                let fallback_path = candidate.channel.transport_name();
                let switch_reason = mesh_path_failure_reason(quality.degraded, &failure);
                tracing::info!(
                    peer_address = %address,
                    from_path = active.transport_name(),
                    to_path = fallback_path,
                    reason = switch_reason,
                    udp_degradation_age_ms = udp_degradation_started_at.map(|started: Instant| started.elapsed().as_millis() as u64),
                    conservative_ice_disconnected_remaining_ms = udp_degradation_started_at.map(|started: Instant| conservative_ice_disconnected_remaining(started.elapsed()).as_millis() as u64),
                    "peer path recovered immediately with a prepared reliable channel"
                );
                retired_ice_consent =
                    start_retired_ice_consent_observation(address, &active, fallback_path);
                active.close_async().await;
                *channel.write().await = Arc::clone(&candidate.channel);
                selected_standby = Some(candidate);
                if let Some(standby) = active_standby.take() {
                    standby.stop().await;
                }
                let recovered_health = channel.read().await.health_snapshot();
                crate::status::update(
                    address.to_string(),
                    true,
                    fallback_path,
                    recovered_health.rtt.map(|rtt| rtt.as_millis() as u64),
                    recovered_health.probes_succeeded,
                    recovered_health.probes_missed,
                    Some(switch_reason),
                );
                continue;
            }
            candidate.stop().await;
        }
        if let Some(standby) = active_standby.take() {
            standby.stop().await;
        }
        active.stop_ice_consent_monitor().await;
        stop_retired_ice_consent_observation(
            address,
            &mut retired_ice_consent,
            "active_reliable_path_failed",
        )
        .await;
        crate::status::update(
            address.to_string(),
            false,
            active.transport_name(),
            health.rtt.map(|rtt| rtt.as_millis() as u64),
            health.probes_succeeded,
            health.probes_missed,
            None,
        );
        discard_queued_mesh_packets(&mut outbound_rx, address);
        tracing::warn!(
            peer_address = %address,
            path = active.transport_name(),
            reason = %failure,
            reliable_fallback = force_reliable,
            "peer path failed; reconnecting"
        );
        if let Some(task) = fallback_task.take() {
            let reconnected = match fallback_rx.recv().await {
                Some(Ok(candidate)) => Some(candidate),
                Some(Err(error)) => {
                    task.abort();
                    let _ = event_tx
                        .send(MeshEvent {
                            address,
                            result: Err(error),
                            pending: None,
                        })
                        .await;
                    return;
                }
                None => {
                    task.abort();
                    None
                }
            };
            if let Some(reconnected) = reconnected {
                let to_path = reconnected.transport_name();
                tracing::info!(
                    peer_address = %address,
                    from_path = active.transport_name(),
                    to_path,
                    reliable_fallback = force_reliable,
                    "peer reconnected using pending reliable fallback"
                );
                *channel.write().await = Arc::new(reconnected);
                continue;
            }
        }
        if connector.is_none() {
            let _ = event_tx
                .send(MeshEvent {
                    address,
                    result: Err(failure),
                    pending: None,
                })
                .await;
            return;
        }
        let connector = connector.as_ref().expect("checked above");
        let mut attempt = 0_u32;
        loop {
            tokio::time::sleep(crate::mesh_reconnect_delay(attempt)).await;
            attempt = attempt.saturating_add(1);
            match (connector)(force_reliable).await {
                Ok(reconnected) => {
                    tracing::info!(
                        peer_address = %address,
                        from_path = active.transport_name(),
                        to_path = reconnected.transport_name(),
                        attempt,
                        reliable_fallback = force_reliable,
                        "peer path reconnected"
                    );
                    *channel.write().await = Arc::new(reconnected);
                    break;
                }
                Err(IdentityError::UnauthorizedPeer) => {
                    tracing::error!(
                        peer_address = %address,
                        attempt,
                        "peer identity authorization failed during reconnect"
                    );
                    let _ = event_tx
                        .send(MeshEvent {
                            address,
                            result: Err(IdentityError::UnauthorizedPeer),
                            pending: None,
                        })
                        .await;
                    return;
                }
                Err(error) => {
                    tracing::warn!(
                        peer_address = %address,
                        attempt,
                        error = %error,
                        "peer reconnect attempt failed"
                    );
                }
            }
        }
    }
}

fn path_rank(transport: &str) -> u8 {
    match transport {
        "QUIC/UDP" => 0,
        "Relay/QUIC/UDP" => 1,
        "TLS/TCP" => 2,
        "Relay/TLS" => 3,
        _ => u8::MAX,
    }
}

fn relay_standby_discard_reason(
    receive_task_finished: bool,
    relay_standby: bool,
    consecutive_misses: u8,
) -> Option<&'static str> {
    if receive_task_finished {
        Some("receive_task_finished")
    } else if relay_standby && consecutive_misses >= 2 {
        Some("consecutive_probe_misses")
    } else {
        None
    }
}

fn is_udp_path(transport: &str) -> bool {
    matches!(transport, "QUIC/UDP" | "Relay/QUIC/UDP")
}

fn should_probe_udp_relay_recovery(active_path: &str) -> bool {
    matches!(active_path, "TLS/TCP" | "Relay/TLS")
}

fn udp_promotion_reason(transport: &str) -> &'static str {
    if transport == "Relay/QUIC/UDP" {
        "healthy_udp_relay_probe"
    } else {
        "healthy_direct_probe"
    }
}

/// Route packets across one TUN and multiple independently authenticated peer channels.
///
/// Packets with no matching peer destination are dropped. A failed peer is removed from the
/// forwarding table without stopping the other peer sessions.
pub async fn pump_peer_mesh<T: TunnelPacketIo>(
    packet_io: &T,
    peers: Vec<(Ipv4Addr, Arc<PeerChannel>)>,
) -> Result<(), PeerTunnelError> {
    pump_mesh(
        packet_io,
        peers
            .into_iter()
            .map(|(address, channel)| {
                (
                    address,
                    None,
                    channel,
                    None,
                    None,
                    Duration::from_secs(3600),
                    false,
                )
            })
            .collect(),
        None,
    )
    .await
}

pub async fn pump_peer_mesh_reconnecting<T: TunnelPacketIo>(
    packet_io: &T,
    peers: Vec<ReconnectingPeer>,
) -> Result<(), PeerTunnelError> {
    pump_mesh(
        packet_io,
        peers
            .into_iter()
            .map(|peer| {
                (
                    peer.address,
                    peer.ipv6_address,
                    peer.channel,
                    Some(peer.connector),
                    peer.probe,
                    peer.probe_cooldown,
                    peer.relay_standby,
                )
            })
            .collect(),
        None,
    )
    .await
}

/// Run a mesh whose peer set can change without recreating the TUN interface.
pub async fn pump_peer_mesh_dynamic<T: TunnelPacketIo>(
    packet_io: &T,
    peers: Vec<ReconnectingPeer>,
    updates: tokio::sync::mpsc::Receiver<MeshPeerUpdate>,
) -> Result<(), PeerTunnelError> {
    pump_mesh(
        packet_io,
        peers
            .into_iter()
            .map(|peer| {
                (
                    peer.address,
                    peer.ipv6_address,
                    peer.channel,
                    Some(peer.connector),
                    peer.probe,
                    peer.probe_cooldown,
                    peer.relay_standby,
                )
            })
            .collect(),
        Some(updates),
    )
    .await
}

async fn mark_mesh_peer_offline(
    address: Ipv4Addr,
    channel: &tokio::sync::RwLock<Arc<PeerChannel>>,
) {
    let channel = Arc::clone(&*channel.read().await);
    let health = channel.health_snapshot();
    crate::status::update(
        address.to_string(),
        false,
        channel.transport_name(),
        health.rtt.map(|rtt| rtt.as_millis() as u64),
        health.probes_succeeded,
        health.probes_missed,
        None,
    );
}

async fn pump_mesh<T: TunnelPacketIo>(
    packet_io: &T,
    peers: Vec<MeshPeerInput>,
    updates: Option<tokio::sync::mpsc::Receiver<MeshPeerUpdate>>,
) -> Result<(), PeerTunnelError> {
    pump_mesh_with_quality_interval(packet_io, peers, updates, Duration::from_secs(10)).await
}

async fn pump_mesh_with_quality_interval<T: TunnelPacketIo>(
    packet_io: &T,
    peers: Vec<MeshPeerInput>,
    mut updates: Option<tokio::sync::mpsc::Receiver<MeshPeerUpdate>>,
    quality_interval: Duration,
) -> Result<(), PeerTunnelError> {
    if peers.is_empty() && updates.is_none() {
        return Err(PeerTunnelError::NoPeers);
    }
    // All peers in this mesh use one UTC cadence so simultaneous ICE checks rendezvous,
    // regardless of each peer's previous failure history.
    let probe_rendezvous_interval = mesh_probe_rendezvous_interval(&peers);
    let outbound_budget = Arc::new(tokio::sync::Semaphore::new(MESH_OUTBOUND_QUEUE_GLOBAL));
    let mut channels = HashMap::with_capacity(peers.len());
    let mut outbound_receivers = HashMap::with_capacity(peers.len());
    let mut candidate_refresh_receivers = HashMap::with_capacity(peers.len());
    let mut ipv6_routes = HashMap::new();
    for (address, ipv6_address, channel, connector, probe, _probe_cooldown, relay_standby) in peers
    {
        if let Some(ipv6_address) = ipv6_address
            && ipv6_routes.insert(ipv6_address, address).is_some()
        {
            return Err(PeerTunnelError::DuplicatePeerAddress);
        }
        let (runtime, outbound_rx, candidate_refresh_rx) = new_mesh_peer_runtime(
            address,
            ipv6_address,
            channel,
            connector,
            probe,
            probe_rendezvous_interval,
            relay_standby,
        );
        if channels.insert(address, runtime).is_some() {
            return Err(PeerTunnelError::DuplicatePeerAddress);
        }
        outbound_receivers.insert(address, outbound_rx);
        candidate_refresh_receivers.insert(address, candidate_refresh_rx);
    }

    let (event_tx, mut event_rx) =
        tokio::sync::mpsc::channel(mesh_event_queue_capacity(channels.len()));
    let mut receivers = MeshReceiverTasks(HashMap::with_capacity(channels.len()));
    for (&address, runtime) in &channels {
        let outbound_rx = outbound_receivers
            .remove(&address)
            .expect("every initial peer has an outbound queue");
        let candidate_refresh_rx = candidate_refresh_receivers
            .remove(&address)
            .expect("every initial peer has a candidate refresh queue");
        receivers.insert(
            address,
            spawn_mesh_receiver(
                address,
                runtime,
                outbound_rx,
                candidate_refresh_rx,
                event_tx.clone(),
                quality_interval,
            ),
        );
    }

    while !channels.is_empty() || updates.is_some() {
        tokio::select! {
            outbound = packet_io.read_outbound_packet() => {
                let packet = match outbound {
                    Ok(packet) => packet,
                    Err(TunError::InvalidPacket(_)) => continue,
                    Err(error) => return Err(error.into()),
                };
                let Ok((_, destination)) = crate::tun_device::packet_addresses(&packet) else {
                    continue;
                };
                let peer_key = match destination {
                    IpAddr::V4(address) => Some(address),
                    IpAddr::V6(address) => ipv6_routes.get(&address).copied(),
                };
                if let Some(peer_key) = peer_key
                    && let Some(runtime) = channels.get(&peer_key)
                    && try_queue_mesh_packet(
                        &runtime.outbound,
                        peer_key,
                        packet,
                        &outbound_budget,
                    )
                        == MeshPacketDelivery::ReceiverClosed
                {
                    tracing::debug!(peer_address = %peer_key, "dropping packet because the peer send task stopped");
                }
            }
            inbound = event_rx.recv() => {
                let Some(event) = inbound else {
                    return Err(PeerTunnelError::NoPeers);
                };
                release_mesh_event_quota(&event);
                let address = event.address;
                let result = event.result;
                match result {
                    Ok(packet) => {
                        let Some(runtime) = channels.get(&address) else { continue };
                        match packet_io.write_inbound_ip_packet(
                            &packet,
                            address,
                            runtime.ipv6_address,
                        ).await {
                        Ok(()) => runtime.traffic.record(crate::status::PacketCounter::Received),
                        Err(TunError::InvalidPacket(_)) => runtime.traffic.record(crate::status::PacketCounter::Rejected),
                        Err(error) => return Err(error.into()),
                        }
                    }
                    Err(_) => {
                        if let Some(runtime) = channels.remove(&address) {
                            mark_mesh_peer_offline(address, &runtime.channel).await;
                            if let Some(ipv6_address) = runtime.ipv6_address {
                                ipv6_routes.remove(&ipv6_address);
                            }
                            Arc::clone(&*runtime.channel.read().await)
                                .close_async()
                                .await;
                        }
                        if let Some(task) = receivers.remove(&address) {
                            task.abort();
                        }
                    }
                }
            }
            update = async {
                match updates.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match update {
                    Some(MeshPeerUpdate::Add(peer)) => {
                        let address = peer.address;
                        if channels.contains_key(&address)
                            || peer.ipv6_address.is_some_and(|ipv6| ipv6_routes.contains_key(&ipv6))
                        {
                            peer.channel.close_async().await;
                            return Err(PeerTunnelError::DuplicatePeerAddress);
                        }
                        if let Some(ipv6_address) = peer.ipv6_address {
                            ipv6_routes.insert(ipv6_address, address);
                        }
                        if channels.contains_key(&address) {
                            peer.channel.close_async().await;
                            continue;
                        }
                        let (runtime, outbound_rx, candidate_refresh_rx) = new_mesh_peer_runtime(
                            address,
                            peer.ipv6_address,
                            peer.channel,
                            Some(peer.connector),
                            peer.probe,
                            probe_rendezvous_interval,
                            peer.relay_standby,
                        );
                        receivers.insert(
                            address,
                            spawn_mesh_receiver(
                                address,
                                &runtime,
                                outbound_rx,
                                candidate_refresh_rx,
                                event_tx.clone(),
                                quality_interval,
                            ),
                        );
                        channels.insert(address, runtime);
                    }
                    Some(MeshPeerUpdate::CandidatesChanged(address)) => {
                        if let Some(runtime) = channels.get(&address) {
                            let _ = runtime.candidate_refresh.try_send(());
                        }
                    }
                    Some(MeshPeerUpdate::Remove(address)) => {
                        if let Some(runtime) = channels.remove(&address) {
                            mark_mesh_peer_offline(address, &runtime.channel).await;
                            if let Some(ipv6_address) = runtime.ipv6_address {
                                ipv6_routes.remove(&ipv6_address);
                            }
                            Arc::clone(&*runtime.channel.read().await)
                                .close_async()
                                .await;
                        }
                        if let Some(task) = receivers.remove(&address) {
                            task.abort();
                        }
                    }
                    None => {
                        updates = None;
                        if channels.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    }
    for task in receivers.values() {
        task.abort();
    }
    Err(PeerTunnelError::NoPeers)
}

fn spawn_mesh_receiver(
    address: Ipv4Addr,
    runtime: &MeshPeerRuntime,
    outbound_rx: tokio::sync::mpsc::Receiver<QueuedMeshPacket>,
    candidate_refresh_rx: tokio::sync::mpsc::Receiver<()>,
    event_tx: tokio::sync::mpsc::Sender<MeshEvent>,
    quality_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(receive_mesh_peer(MeshPeerReceiver {
        address,
        traffic: runtime.traffic.clone(),
        channel: Arc::clone(&runtime.channel),
        connector: runtime.connector.clone(),
        probe: runtime.probe.clone(),
        probe_rendezvous_interval: runtime.probe_rendezvous_interval,
        relay_standby: runtime.relay_standby,
        candidate_refresh_rx,
        pending_events: Arc::clone(&runtime.pending_events),
        outbound_rx,
        event_tx,
        quality_interval,
    }))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use tokio::sync::{Mutex, mpsc};

    use super::*;
    use crate::{
        Identity, accept_peer, accept_tcp_peer_any, connect_peer, connect_tcp_peer, peer_endpoint,
        peer_tcp_listener,
    };

    #[cfg(target_os = "linux")]
    struct TestVethPair {
        left: String,
        right: String,
        left_namespace: String,
        right_namespace: String,
        qdisc_active: bool,
    }

    #[cfg(target_os = "linux")]
    impl TestVethPair {
        fn create() -> (Self, SocketAddr, SocketAddr) {
            fn run(command: &str, args: &[&str]) {
                let output = std::process::Command::new(command)
                    .args(args)
                    .output()
                    .unwrap_or_else(|error| panic!("run {command}: {error}"));
                assert!(
                    output.status.success(),
                    "{command} {args:?} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }

            let pid = std::process::id();
            let suffix = format!("{}", pid % 10_000_000);
            let left = format!("mtl{suffix}");
            let right = format!("mtr{suffix}");
            let left_namespace = format!("mtna{suffix}");
            let right_namespace = format!("mtnb{suffix}");
            let subnet = (pid % 250 + 1) as u8;
            let local: SocketAddr = format!("198.18.{subnet}.1:0").parse().unwrap();
            let remote: SocketAddr = format!("198.18.{subnet}.2:0").parse().unwrap();
            run("ip", &["netns", "add", &left_namespace]);
            run("ip", &["netns", "add", &right_namespace]);
            run(
                "ip",
                &["link", "add", &left, "type", "veth", "peer", "name", &right],
            );
            let pair = Self {
                left: left.clone(),
                right: right.clone(),
                left_namespace: left_namespace.clone(),
                right_namespace: right_namespace.clone(),
                qdisc_active: false,
            };
            run(
                "ip",
                &["link", "set", "dev", &left, "netns", &left_namespace],
            );
            run(
                "ip",
                &["link", "set", "dev", &right, "netns", &right_namespace],
            );
            run(
                "ip",
                &[
                    "-n",
                    &left_namespace,
                    "address",
                    "add",
                    &format!("198.18.{subnet}.1/30"),
                    "dev",
                    &left,
                ],
            );
            run(
                "ip",
                &[
                    "-n",
                    &right_namespace,
                    "address",
                    "add",
                    &format!("198.18.{subnet}.2/30"),
                    "dev",
                    &right,
                ],
            );
            run("ip", &["-n", &left_namespace, "link", "set", "lo", "up"]);
            run("ip", &["-n", &right_namespace, "link", "set", "lo", "up"]);
            run(
                "ip",
                &["-n", &left_namespace, "link", "set", "dev", &left, "up"],
            );
            run(
                "ip",
                &["-n", &right_namespace, "link", "set", "dev", &right, "up"],
            );
            (pair, local, remote)
        }

        fn run_in_namespace(namespace: &str, command: &str, args: &[&str]) -> std::process::Output {
            std::process::Command::new("ip")
                .args(["netns", "exec", namespace, command])
                .args(args)
                .output()
                .unwrap_or_else(|error| panic!("run {command} in {namespace}: {error}"))
        }

        fn set_mtu(&self, mtu: &str) {
            for (namespace, device) in [
                (&self.left_namespace, &self.left),
                (&self.right_namespace, &self.right),
            ] {
                let output = Self::run_in_namespace(
                    namespace,
                    "ip",
                    &["link", "set", "dev", device, "mtu", mtu],
                );
                assert!(
                    output.status.success(),
                    "could not set veth MTU: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }

        fn drop_left_egress(&mut self) {
            Self::set_egress_loss(&self.left_namespace, &self.left);
            self.qdisc_active = true;
        }

        fn delay_both_egress(&mut self) {
            for (namespace, device) in [
                (&self.left_namespace, &self.left),
                (&self.right_namespace, &self.right),
            ] {
                let output = Self::run_in_namespace(
                    namespace,
                    "tc",
                    &[
                        "qdisc", "replace", "dev", device, "root", "netem", "delay", "200ms",
                    ],
                );
                assert!(
                    output.status.success(),
                    "tc delay-only profile on {device} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            self.qdisc_active = true;
        }

        fn reorder_both_egress(&mut self) {
            for (namespace, device) in [
                (&self.left_namespace, &self.left),
                (&self.right_namespace, &self.right),
            ] {
                let output = Self::run_in_namespace(
                    namespace,
                    "tc",
                    &[
                        "qdisc", "replace", "dev", device, "root", "netem", "delay", "50ms",
                        "20ms", "reorder", "5%", "loss", "2%",
                    ],
                );
                assert!(
                    output.status.success(),
                    "tc packet-reordering profile on {device} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            self.qdisc_active = true;
        }

        fn restore_both_egress(&mut self) {
            if !self.qdisc_active {
                return;
            }
            for (namespace, device) in [
                (&self.left_namespace, &self.left),
                (&self.right_namespace, &self.right),
            ] {
                let output = Self::run_in_namespace(
                    namespace,
                    "tc",
                    &["qdisc", "del", "dev", device, "root"],
                );
                assert!(
                    output.status.success(),
                    "could not remove test qdisc from {device}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            self.qdisc_active = false;
        }

        fn set_egress_loss(namespace: &str, device: &str) {
            let output = Self::run_in_namespace(
                namespace,
                "tc",
                &[
                    "qdisc", "replace", "dev", device, "root", "netem", "loss", "100%",
                ],
            );
            assert!(
                output.status.success(),
                "tc netem loss on {device} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn restore_left_egress(&mut self) {
            if !self.qdisc_active {
                return;
            }
            let output = Self::run_in_namespace(
                &self.left_namespace,
                "tc",
                &["qdisc", "del", "dev", &self.left, "root"],
            );
            assert!(
                output.status.success(),
                "could not remove tc loss qdisc: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            self.qdisc_active = false;
        }

        fn qdisc_stats(&self) -> String {
            [
                (&self.left_namespace, &self.left),
                (&self.right_namespace, &self.right),
            ]
            .into_iter()
            .map(|(namespace, device)| {
                let output = Self::run_in_namespace(
                    namespace,
                    "tc",
                    &["-s", "qdisc", "show", "dev", device],
                );
                format!(
                    "{namespace}/{device}: {}",
                    String::from_utf8_lossy(&output.stdout).trim()
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for TestVethPair {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip")
                .args(["netns", "del", &self.left_namespace])
                .output();
            let _ = std::process::Command::new("ip")
                .args(["netns", "del", &self.right_namespace])
                .output();
        }
    }

    #[cfg(target_os = "linux")]
    struct NetworkNamespaceGuard {
        original: std::fs::File,
        active: bool,
    }

    #[cfg(target_os = "linux")]
    impl NetworkNamespaceGuard {
        fn enter(namespace: &str) -> Self {
            use std::os::fd::AsRawFd;

            let original = std::fs::File::open("/proc/self/ns/net").expect("open current netns");
            let target = std::fs::File::open(format!("/var/run/netns/{namespace}"))
                .expect("open target netns");
            let result = unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) };
            assert_eq!(
                result,
                0,
                "enter network namespace: {}",
                std::io::Error::last_os_error()
            );
            Self {
                original,
                active: true,
            }
        }

        fn restore(mut self) {
            use std::os::fd::AsRawFd;

            let result = unsafe { libc::setns(self.original.as_raw_fd(), libc::CLONE_NEWNET) };
            assert_eq!(
                result,
                0,
                "restore network namespace: {}",
                std::io::Error::last_os_error()
            );
            self.active = false;
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for NetworkNamespaceGuard {
        fn drop(&mut self) {
            if self.active {
                use std::os::fd::AsRawFd;
                let _ = unsafe { libc::setns(self.original.as_raw_fd(), libc::CLONE_NEWNET) };
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn peer_endpoint_in_namespace(
        identity: &Identity,
        bind_address: SocketAddr,
        namespace: &str,
    ) -> Result<quinn::Endpoint, crate::IdentityError> {
        let guard = NetworkNamespaceGuard::enter(namespace);
        let endpoint = peer_endpoint(identity, bind_address);
        guard.restore();
        endpoint
    }

    #[test]
    fn mesh_event_queue_capacity_is_bounded_at_maximum_network_size() {
        assert_eq!(mesh_event_queue_capacity(0), MESH_EVENT_QUEUE_PER_PEER);
        assert_eq!(mesh_event_queue_capacity(1), MESH_EVENT_QUEUE_PER_PEER);
        assert_eq!(mesh_event_queue_capacity(4), 32);
        assert_eq!(
            mesh_event_queue_capacity(4096),
            MAX_MESH_EVENT_QUEUE_CAPACITY
        );
        assert_eq!(
            MAX_MESH_EVENT_QUEUE_CAPACITY * crate::MAX_TUN_PACKET,
            9_216_000
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root privileges, iproute2, and tc netem"]
    async fn privileged_linux_veth_quic_probe_loss_and_recovery() {
        let (mut link, local_address, remote_address) = TestVethPair::create();
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-veth-loss-{}", uuid::Uuid::new_v4()));
        let identity_a = Identity::load_or_create_at(temp.join("a/device.key")).unwrap();
        let identity_b = Identity::load_or_create_at(temp.join("b/device.key")).unwrap();
        let endpoint_a =
            peer_endpoint_in_namespace(&identity_a, local_address, &link.left_namespace)
                .expect("endpoint A");
        let endpoint_b =
            peer_endpoint_in_namespace(&identity_b, remote_address, &link.right_namespace)
                .expect("endpoint B");
        let peer_id = identity_a.device_id();
        let peer_key = identity_a.public_key();
        let accept_endpoint = endpoint_b.clone();
        let accept_identity = Arc::new(identity_b);
        let accept_peer_identity = Arc::clone(&accept_identity);
        let accept = tokio::spawn(async move {
            accept_peer(
                &accept_endpoint,
                "veth-loss-test",
                &accept_peer_identity,
                &peer_id,
                peer_key,
            )
            .await
        });
        let channel_a = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().expect("endpoint B socket address"),
            "veth-loss-test",
            &identity_a,
            &accept_identity.device_id(),
            accept_identity.public_key(),
        )
        .await
        .expect("establish QUIC over veth before loss");
        let channel_b = accept
            .await
            .expect("join accept task")
            .expect("accept peer");
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");
        let (received_tx, mut received_rx) = mpsc::channel(1);
        let responder = Arc::new(channel_b);
        let responder_task = {
            let responder = Arc::clone(&responder);
            tokio::spawn(async move {
                while let Ok(packet) = responder.recv_packet().await {
                    if !packet.is_empty() && received_tx.send(packet).await.is_err() {
                        break;
                    }
                }
            })
        };
        let missed_before = channel_a.health_snapshot().probes_missed;
        link.drop_left_egress();
        for _ in 0..24 {
            channel_a
                .send_keepalive()
                .await
                .expect("QUIC accepts probe before network egress loss");
            if channel_a.health_snapshot().probes_missed > missed_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let lost = channel_a.health_snapshot();
        assert!(
            lost.probes_missed > missed_before,
            "real veth loss did not increase missed probes: {lost:?}"
        );
        link.restore_left_egress();

        let succeeded_before = channel_a.health_snapshot().probes_succeeded;
        channel_a
            .probe_health(3, Duration::from_secs(2))
            .await
            .expect("authenticated probes recover after removing network loss");
        let recovered = channel_a.health_snapshot();
        assert!(recovered.probes_succeeded >= succeeded_before + 3);
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");

        link.set_mtu("1280");
        let large_packet = (0..crate::MAX_TUN_PACKET)
            .map(|byte| (byte % 251) as u8)
            .collect::<Vec<_>>();
        channel_a
            .send_packet(&large_packet)
            .await
            .expect("fragment maximum-sized overlay packet after reducing veth MTU");
        let received = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
            .await
            .expect("receive reassembled packet over constrained veth")
            .expect("responder receives reassembled packet");
        assert_eq!(received, large_packet);

        responder_task.abort();
        endpoint_a.close(0_u32.into(), b"veth test complete");
        endpoint_b.close(0_u32.into(), b"veth test complete");
        drop(link);
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root privileges, iproute2, and tc netem"]
    async fn privileged_linux_veth_high_rtt_triggers_mesh_tcp_fallback() {
        let (mut link, local_address, remote_address) = TestVethPair::create();
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-veth-fallback-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/device.key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/device.key")).unwrap());
        let endpoint_a = peer_endpoint_in_namespace(&a, local_address, &link.left_namespace)
            .expect("endpoint A");
        let endpoint_b = peer_endpoint_in_namespace(&b, remote_address, &link.right_namespace)
            .expect("endpoint B");
        assert_eq!(
            endpoint_a
                .local_addr()
                .expect("endpoint A local address")
                .ip(),
            local_address.ip(),
            "endpoint A must bind to the left veth address"
        );
        assert_eq!(
            endpoint_b
                .local_addr()
                .expect("endpoint B local address")
                .ip(),
            remote_address.ip(),
            "endpoint B must bind to the right veth address"
        );
        let network = "veth-qos-fallback";
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept_udp = tokio::spawn(async move {
            accept_peer(&server_endpoint, network, &server_identity, &a_id, a_key).await
        });
        let mut initial_channel = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().expect("endpoint B address"),
            network,
            &a,
            &b_id,
            b_key,
        )
        .await
        .expect("establish authenticated QUIC over veth");
        let (monitor, mut cancel, failure_sender) = crate::ice::IceConsentMonitor::new();
        let mut failure_observer = monitor.failure_receiver();
        let mut cancel_observer = cancel.clone();
        let (expire_tx, expire_rx) = tokio::sync::oneshot::channel();
        monitor
            .set_task(tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.changed() => {}
                    _ = expire_rx => {
                        failure_sender.send_replace(true);
                    }
                }
            }))
            .await;
        initial_channel.set_ice_consent_monitor(monitor);
        let initial = Arc::new(initial_channel);
        let remote_initial = accept_udp.await.expect("join UDP accept").unwrap();
        let remote_initial = Arc::new(remote_initial);
        let responder_task = {
            let remote_initial = Arc::clone(&remote_initial);
            tokio::spawn(async move { while remote_initial.recv_packet().await.is_ok() {} })
        };

        let tcp_listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("TCP fallback listener");
        let tcp_address = tcp_listener.local_addr().expect("TCP listener address");
        let allowed = vec![(a.device_id(), a.public_key())];
        let accept_identity = Arc::clone(&b);
        let accept_tcp = tokio::spawn(async move {
            accept_tcp_peer_any(&tcp_listener, network, &accept_identity, &allowed).await
        });
        let requested_reliable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let connector: PeerConnector = {
            let identity = Arc::clone(&a);
            let requested_reliable = Arc::clone(&requested_reliable);
            Arc::new(move |force_reliable| -> PeerConnectFuture {
                let identity = Arc::clone(&identity);
                let requested_reliable = Arc::clone(&requested_reliable);
                let expected_peer_id = b_id.clone();
                Box::pin(async move {
                    requested_reliable.store(force_reliable, Ordering::SeqCst);
                    connect_tcp_peer(tcp_address, network, &identity, &expected_peer_id, b_key)
                        .await
                })
            })
        };

        let local_ip = Ipv4Addr::new(10, 0, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(2);
        let packet_io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        };
        let missed_before_impairment = initial.health_snapshot().probes_missed;
        link.delay_both_egress();
        let delayed_qdisc = link.qdisc_stats();
        assert!(delayed_qdisc.contains("delay 200ms"), "{delayed_qdisc}");
        let initial_for_diagnostics = Arc::clone(&initial);
        let pump = tokio::spawn(async move {
            pump_mesh_with_quality_interval(
                &packet_io,
                vec![(
                    peer_ip,
                    None,
                    initial,
                    Some(connector),
                    None,
                    Duration::from_secs(3600),
                    false,
                )],
                None,
                Duration::from_millis(100),
            )
            .await
        });

        let accept_result = tokio::time::timeout(Duration::from_secs(12), accept_tcp).await;
        let (accepted_id, recovered_remote) = match accept_result {
            Ok(joined) => joined
                .expect("join TCP accept")
                .expect("accept authenticated TCP fallback"),
            Err(_) => {
                let health = initial_for_diagnostics.health_snapshot();
                let route = std::process::Command::new("ip")
                    .args([
                        "-n",
                        &link.left_namespace,
                        "route",
                        "get",
                        &remote_address.ip().to_string(),
                        "from",
                        &local_address.ip().to_string(),
                    ])
                    .output()
                    .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
                    .unwrap_or_else(|error| error.to_string());
                panic!(
                    "mesh did not reconnect over TCP after latency-only UDP degradation; health={health:?}, reliable_requested={}, local={}, remote={}, channel_remote={}, route={}, qdisc={}",
                    requested_reliable.load(Ordering::SeqCst),
                    endpoint_a.local_addr().expect("endpoint A address"),
                    endpoint_b.local_addr().expect("endpoint B address"),
                    initial_for_diagnostics.remote_address(),
                    route.trim(),
                    link.qdisc_stats()
                );
            }
        };
        assert_eq!(accepted_id, a.device_id());
        assert!(
            requested_reliable.load(Ordering::SeqCst),
            "RTT-triggered fallback must filter the degraded UDP path"
        );
        let impaired_health = initial_for_diagnostics.health_snapshot();
        assert!(
            impaired_health
                .rtt
                .is_some_and(|rtt| rtt > Duration::from_millis(350)),
            "the fallback must be caused by RTT above the 350 ms policy threshold: {impaired_health:?}"
        );
        assert_eq!(
            impaired_health.probes_missed, missed_before_impairment,
            "the latency-only profile must not lose health probes"
        );

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if crate::status::snapshot().into_iter().any(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "TLS/TCP"
                        && status.last_switch_reason.as_deref() == Some("quality_threshold")
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("degraded UDP quality should promote the prepared TCP path before forwarding");

        assert!(
            !*failure_observer.borrow() && !*cancel_observer.borrow(),
            "the old ICE consent monitor must remain active after TCP fallback"
        );
        expire_tx
            .send(())
            .expect("request deterministic consent expiry after fallback");
        tokio::time::timeout(Duration::from_secs(1), async {
            while !*failure_observer.borrow() {
                failure_observer
                    .changed()
                    .await
                    .expect("monitor reports deterministic consent expiry");
            }
        })
        .await
        .expect("consent monitor remains observable after fallback");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if *cancel_observer.borrow() {
                    break;
                }
                cancel_observer
                    .changed()
                    .await
                    .expect("observer owner stops monitor after expiry");
            }
        })
        .await
        .expect("mesh cleans up retired ICE monitor after expiry");
        assert!(
            crate::status::snapshot().into_iter().any(|status| {
                status.peer == peer_ip.to_string()
                    && status.online
                    && status.active_path == "TLS/TCP"
            }),
            "consent expiry on the retired UDP path must not interrupt TCP forwarding"
        );

        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .expect("queue overlay packet for recovered peer");
        let forwarded = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = recovered_remote
                    .recv_packet()
                    .await
                    .expect("receive forwarded overlay packet");
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("recovered TCP path did not forward the packet");
        assert_eq!(forwarded, packet(local_ip, peer_ip, 28));

        let reverse_packet = packet(peer_ip, local_ip, 36);
        recovered_remote
            .send_packet(&reverse_packet)
            .await
            .expect("prepared reliable channel should send the reverse overlay packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), inbound_rx.recv())
                .await
                .expect("reverse overlay packet did not reach the local TUN writer")
                .expect("local TUN writer closed"),
            reverse_packet
        );

        pump.abort();
        responder_task.abort();
        endpoint_a.close(0_u32.into(), b"veth fallback test complete");
        endpoint_b.close(0_u32.into(), b"veth fallback test complete");
        drop(link);
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root privileges, iproute2, and tc netem"]
    async fn privileged_linux_veth_quic_survives_packet_reordering_and_recovers() {
        let (mut link, local_address, remote_address) = TestVethPair::create();
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-veth-reorder-{}", uuid::Uuid::new_v4()));
        let identity_a = Arc::new(Identity::load_or_create_at(temp.join("a/device.key")).unwrap());
        let identity_b = Arc::new(Identity::load_or_create_at(temp.join("b/device.key")).unwrap());
        let endpoint_a =
            peer_endpoint_in_namespace(&identity_a, local_address, &link.left_namespace)
                .expect("endpoint A");
        let endpoint_b =
            peer_endpoint_in_namespace(&identity_b, remote_address, &link.right_namespace)
                .expect("endpoint B");
        let peer_id = identity_a.device_id();
        let peer_key = identity_a.public_key();
        let accept_endpoint = endpoint_b.clone();
        let accept_identity = Arc::clone(&identity_b);
        let accept = tokio::spawn(async move {
            accept_peer(
                &accept_endpoint,
                "veth-reorder-test",
                &accept_identity,
                &peer_id,
                peer_key,
            )
            .await
        });
        let channel_a = Arc::new(
            connect_peer(
                &endpoint_a,
                endpoint_b.local_addr().expect("endpoint B address"),
                "veth-reorder-test",
                &identity_a,
                &identity_b.device_id(),
                identity_b.public_key(),
            )
            .await
            .expect("establish authenticated QUIC over veth"),
        );
        let channel_b = Arc::new(
            accept
                .await
                .expect("join accept task")
                .expect("accept authenticated peer"),
        );
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");

        let responder = Arc::clone(&channel_b);
        let responder_task = tokio::spawn(async move {
            while let Ok(payload) = responder.recv_packet().await {
                if !payload.is_empty() && responder.send_packet(&payload).await.is_err() {
                    break;
                }
            }
        });

        link.reorder_both_egress();
        assert!(
            link.qdisc_stats().contains("netem"),
            "the isolated veth interfaces must carry the netem profile"
        );
        let impaired_qdisc = link.qdisc_stats();
        let impaired_rtt = channel_a
            .probe_health(3, Duration::from_secs(3))
            .await
            .expect("authenticated QUIC health probes survive reordering");
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");

        let payload = vec![0x5a; 512];
        let echoed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                channel_a
                    .send_packet(&payload)
                    .await
                    .expect("send overlay payload while packets are reordered");
                if let Ok(packet) = tokio::time::timeout(Duration::from_millis(500), async {
                    loop {
                        let packet = channel_a.recv_packet().await.expect("receive peer payload");
                        if packet == payload {
                            break packet;
                        }
                    }
                })
                .await
                {
                    break packet;
                }
            }
        })
        .await
        .expect("peer payload did not arrive after bounded retries on the lossy link");
        assert_eq!(echoed, payload);

        link.restore_both_egress();
        let recovered_rtt = channel_a
            .probe_health(3, Duration::from_secs(3))
            .await
            .expect("authenticated probes recover after removing netem");
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");
        tracing::info!(
            impaired_rtt_ms = impaired_rtt.as_millis() as u64,
            recovered_rtt_ms = recovered_rtt.as_millis() as u64,
            impaired_qdisc,
            "isolated QUIC reordering validation completed"
        );

        responder_task.abort();
        endpoint_a.close(0_u32.into(), b"veth reorder test complete");
        endpoint_b.close(0_u32.into(), b"veth reorder test complete");
        drop(channel_a);
        drop(channel_b);
        drop(link);
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn mesh_packet_delivery_drops_on_full_queue_and_reports_closed_receiver() {
        let address = Ipv4Addr::new(10, 77, 0, 2);
        let (sender, mut receiver) = mpsc::channel(16);
        let peer_a_pending = Arc::new(AtomicUsize::new(0));
        let peer_b_pending = Arc::new(AtomicUsize::new(0));
        let before = mesh_dropped_packets_total();

        for packet in 0..MESH_EVENT_QUEUE_PER_PEER {
            assert_eq!(
                try_deliver_mesh_packet(&sender, address, vec![packet as u8], &peer_a_pending),
                MeshPacketDelivery::Queued
            );
        }
        assert_eq!(
            try_deliver_mesh_packet(&sender, address, vec![99], &peer_a_pending),
            MeshPacketDelivery::Dropped
        );
        assert!(mesh_dropped_packets_total() > before);
        assert_eq!(
            peer_a_pending.load(Ordering::Relaxed),
            MESH_EVENT_QUEUE_PER_PEER
        );
        assert_eq!(
            try_deliver_mesh_packet(
                &sender,
                Ipv4Addr::new(10, 77, 0, 3),
                vec![10],
                &peer_b_pending,
            ),
            MeshPacketDelivery::Queued,
            "another peer still gets queue capacity during peer A's burst"
        );
        assert_eq!(peer_b_pending.load(Ordering::Relaxed), 1);
        let first = receiver.recv().await.expect("queued event");
        assert_eq!(
            first.result.as_ref().expect("queued packet payload"),
            &vec![0]
        );
        release_mesh_event_quota(&first);
        assert_eq!(
            peer_a_pending.load(Ordering::Relaxed),
            MESH_EVENT_QUEUE_PER_PEER - 1
        );
        assert_eq!(
            try_deliver_mesh_packet(&sender, address, vec![11], &peer_a_pending),
            MeshPacketDelivery::Queued,
            "consuming an event releases capacity for its peer"
        );

        drop(receiver);
        let peer_c_pending = Arc::new(AtomicUsize::new(0));
        assert_eq!(
            try_deliver_mesh_packet(&sender, address, vec![4], &peer_c_pending),
            MeshPacketDelivery::ReceiverClosed
        );

        let (small_sender, _small_receiver) = mpsc::channel(1);
        let small_peer_a_pending = Arc::new(AtomicUsize::new(0));
        let global_full_pending = Arc::new(AtomicUsize::new(0));
        assert_eq!(
            try_deliver_mesh_packet(&small_sender, address, vec![5], &small_peer_a_pending),
            MeshPacketDelivery::Queued
        );
        assert_eq!(
            try_deliver_mesh_packet(
                &small_sender,
                Ipv4Addr::new(10, 77, 0, 3),
                vec![6],
                &global_full_pending,
            ),
            MeshPacketDelivery::Dropped
        );
        assert_eq!(global_full_pending.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn mesh_outbound_queue_isolates_a_full_peer_queue() {
        let peer_a =
            Ipv4Addr::from(<[u8; 4]>::try_from(&uuid::Uuid::new_v4().as_bytes()[..4]).unwrap());
        let peer_b =
            Ipv4Addr::from(<[u8; 4]>::try_from(&uuid::Uuid::new_v4().as_bytes()[..4]).unwrap());
        let (slow_sender, mut slow_receiver) = mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
        let (fast_sender, mut fast_receiver) = mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
        let budget = Arc::new(tokio::sync::Semaphore::new(MESH_OUTBOUND_QUEUE_GLOBAL));
        let before = mesh_dropped_packets_total();
        crate::status::update(peer_a.to_string(), true, "test", None, 0, 0, None);

        for sequence in 0..MESH_OUTBOUND_QUEUE_PER_PEER {
            assert_eq!(
                try_queue_mesh_packet(&slow_sender, peer_a, vec![sequence as u8], &budget),
                MeshPacketDelivery::Queued
            );
        }
        assert_eq!(
            try_queue_mesh_packet(&slow_sender, peer_a, vec![99], &budget),
            MeshPacketDelivery::Dropped
        );
        assert!(mesh_dropped_packets_total() > before);
        assert_eq!(
            crate::status::snapshot()
                .into_iter()
                .find(|status| status.peer == peer_a.to_string())
                .unwrap()
                .packets_dropped_total,
            1
        );
        assert_eq!(
            try_queue_mesh_packet(&fast_sender, peer_b, vec![3], &budget),
            MeshPacketDelivery::Queued,
            "a slow peer's full queue does not consume another peer's capacity"
        );
        assert_eq!(
            fast_receiver
                .recv()
                .await
                .expect("fast peer packet")
                .payload,
            vec![3]
        );
        assert_eq!(
            slow_receiver
                .recv()
                .await
                .expect("slow peer packet")
                .payload,
            vec![0]
        );
    }

    #[tokio::test]
    async fn mesh_outbound_global_budget_bounds_all_peer_queues() {
        let peer_a =
            Ipv4Addr::from(<[u8; 4]>::try_from(&uuid::Uuid::new_v4().as_bytes()[..4]).unwrap());
        let peer_b =
            Ipv4Addr::from(<[u8; 4]>::try_from(&uuid::Uuid::new_v4().as_bytes()[..4]).unwrap());
        let (sender_a, mut receiver_a) = mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
        let (sender_b, _receiver_b) = mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        crate::status::update(peer_b.to_string(), true, "test", None, 0, 0, None);

        assert_eq!(
            try_queue_mesh_packet(&sender_a, peer_a, vec![1], &budget),
            MeshPacketDelivery::Queued
        );
        assert_eq!(
            try_queue_mesh_packet(&sender_b, peer_b, vec![2], &budget),
            MeshPacketDelivery::Dropped
        );
        assert_eq!(
            crate::status::snapshot()
                .into_iter()
                .find(|status| status.peer == peer_b.to_string())
                .unwrap()
                .packets_dropped_total,
            1
        );
        drop(receiver_a.recv().await.expect("first queued packet"));
        assert_eq!(
            try_queue_mesh_packet(&sender_b, peer_b, vec![3], &budget),
            MeshPacketDelivery::Queued
        );
    }

    #[test]
    fn queued_mesh_packets_expire_after_the_recovery_window() {
        let now = Instant::now();
        assert!(!mesh_packet_expired(now, now));
        assert!(mesh_packet_expired(
            now.checked_sub(MESH_OUTBOUND_PACKET_TTL)
                .expect("subtract packet lifetime"),
            now
        ));
    }

    #[test]
    fn direct_and_relay_quic_paths_are_classified_as_udp() {
        assert!(is_udp_path("QUIC/UDP"));
        assert!(is_udp_path("Relay/QUIC/UDP"));
        assert!(!is_udp_path("TLS/TCP"));
        assert!(!is_udp_path("Relay/TLS"));
    }

    #[test]
    fn udp_relay_recovery_is_only_probed_from_reliable_paths() {
        assert!(should_probe_udp_relay_recovery("TLS/TCP"));
        assert!(should_probe_udp_relay_recovery("Relay/TLS"));
        assert!(!should_probe_udp_relay_recovery("QUIC/UDP"));
        assert!(!should_probe_udp_relay_recovery("Relay/QUIC/UDP"));
    }

    #[test]
    fn udp_recovery_promotion_reason_identifies_relay_path() {
        assert_eq!(udp_promotion_reason("QUIC/UDP"), "healthy_direct_probe");
        assert_eq!(
            udp_promotion_reason("Relay/QUIC/UDP"),
            "healthy_udp_relay_probe"
        );
    }

    #[test]
    fn path_rank_prefers_direct_udp_then_relay_udp_then_reliable_paths() {
        assert!(path_rank("QUIC/UDP") < path_rank("Relay/QUIC/UDP"));
        assert!(path_rank("Relay/QUIC/UDP") < path_rank("TLS/TCP"));
        assert!(path_rank("TLS/TCP") < path_rank("Relay/TLS"));
    }

    #[test]
    fn relay_standby_discard_reason_distinguishes_receive_end_from_probe_misses() {
        assert_eq!(
            relay_standby_discard_reason(true, true, 2),
            Some("receive_task_finished"),
            "a finished receive task is the primary discard cause"
        );
        assert_eq!(
            relay_standby_discard_reason(false, true, 2),
            Some("consecutive_probe_misses")
        );
        assert_eq!(relay_standby_discard_reason(false, true, 1), None);
        assert_eq!(
            relay_standby_discard_reason(false, false, 2),
            None,
            "probe-miss discard policy applies only to Relay standbys"
        );
    }

    #[test]
    fn mesh_path_failure_reason_distinguishes_consent_from_transport_close() {
        assert_eq!(
            mesh_path_failure_reason(
                false,
                &IdentityError::Transport("ICE consent expired".to_owned())
            ),
            "ice_consent_expired"
        );
        assert_eq!(
            mesh_path_failure_reason(
                false,
                &IdentityError::Transport("peer transport failed: closed".to_owned())
            ),
            "transport_failure"
        );
        assert_eq!(
            mesh_path_failure_reason(false, &IdentityError::CandidateProbeTimeout),
            "transport_failure"
        );
        assert_eq!(
            mesh_path_failure_reason(
                true,
                &IdentityError::Transport("ICE consent expired".to_owned())
            ),
            "quality_threshold",
            "a quality decision remains the primary switch reason"
        );
    }

    #[test]
    fn production_health_cadence_precedes_ice_consent_failure_with_margin() {
        assert_eq!(
            effective_health_probe_interval(Duration::from_secs(10)),
            HEALTH_PROBE_INTERVAL
        );
        assert_eq!(
            effective_health_probe_interval(Duration::from_millis(100)),
            Duration::from_millis(100)
        );

        let default_policy = PathQualityPolicy::default();
        assert_eq!(default_policy.bad_windows, 2);
        let quality_detection = quality_detection_budget(
            default_policy,
            crate::HEALTH_PROBE_TIMEOUT,
            HEALTH_PROBE_INTERVAL,
        );
        let conservative_ice_fallback_deadline = conservative_ice_disconnected_budget();
        assert!(
            quality_detection == Duration::from_millis(2_900),
            "default quality timing must include the missed-probe deadline and poll after the last missed probe"
        );
        assert_eq!(
            conservative_ice_disconnected_budget(),
            Duration::from_millis(8_100),
            "the estimate must account for maximum consent phase and first-miss observation delay"
        );
        assert!(
            quality_detection + Duration::from_secs(5) <= conservative_ice_fallback_deadline,
            "quality detection must leave five seconds before ICE Disconnected after consent-interval phase"
        );
        assert_eq!(
            conservative_ice_disconnected_remaining(quality_detection),
            Duration::from_millis(5_200),
            "the logged conservative estimate must retain at least five seconds after default quality detection"
        );
        assert_eq!(
            conservative_ice_disconnected_remaining(Duration::from_secs(10)),
            Duration::ZERO,
            "the estimate must saturate after the conservative ICE deadline"
        );
        assert!(
            quality_detection < PEER_IDLE_TIMEOUT,
            "default loss windows should be observable before the peer idle timeout"
        );
    }

    #[tokio::test]
    async fn retired_ice_consent_observer_reports_only_explicit_failure() {
        let (failure_sender, failure_receiver) = tokio::sync::watch::channel(false);
        let mut receiver = Some(failure_receiver);
        let observer =
            tokio::spawn(async move { wait_for_ice_consent_failure_signal(&mut receiver).await });
        tokio::task::yield_now().await;
        assert!(!observer.is_finished());
        failure_sender.send_replace(true);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), observer)
                .await
                .expect("observer wakes after consent failure")
                .expect("observer task")
        );

        let (failure_sender, failure_receiver) = tokio::sync::watch::channel(false);
        let mut receiver = Some(failure_receiver);
        let observer =
            tokio::spawn(async move { wait_for_ice_consent_failure_signal(&mut receiver).await });
        drop(failure_sender);
        assert!(
            !tokio::time::timeout(Duration::from_secs(1), observer)
                .await
                .expect("observer exits after monitor closes")
                .expect("observer task")
        );
    }

    #[test]
    fn consent_observation_timestamps_use_unix_milliseconds() {
        assert!(unix_timestamp_ms() > 1_700_000_000_000);
    }

    #[tokio::test]
    async fn path_failure_discards_already_queued_mesh_packets() {
        let address =
            Ipv4Addr::from(<[u8; 4]>::try_from(&uuid::Uuid::new_v4().as_bytes()[..4]).unwrap());
        let (sender, mut receiver) = mpsc::channel(MESH_OUTBOUND_QUEUE_PER_PEER);
        let budget = Arc::new(tokio::sync::Semaphore::new(MESH_OUTBOUND_QUEUE_GLOBAL));
        let before = mesh_dropped_packets_total();
        crate::status::update(address.to_string(), true, "test", None, 0, 0, None);
        assert_eq!(
            try_queue_mesh_packet(&sender, address, vec![1], &budget),
            MeshPacketDelivery::Queued
        );
        assert_eq!(discard_queued_mesh_packets(&mut receiver, address), 1);
        assert!(receiver.try_recv().is_err());
        assert!(mesh_dropped_packets_total() > before);
        assert_eq!(
            crate::status::snapshot()
                .into_iter()
                .find(|status| status.peer == address.to_string())
                .unwrap()
                .packets_dropped_total,
            1
        );
    }

    #[test]
    fn path_quality_requires_configured_bad_windows_and_resets_after_a_healthy_window() {
        let mut tracker = PathQualityTracker {
            policy: Some(PathQualityPolicy {
                max_rtt: Duration::from_millis(350),
                max_loss_percent: 20,
                bad_windows: 3,
            }),
            ..PathQualityTracker::default()
        };
        let mut snapshot = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(500)),
            probes_succeeded: 0,
            probes_missed: 0,
        };
        for window in 0..2 {
            snapshot.probes_succeeded += 3;
            assert!(
                !tracker.observe(snapshot),
                "window {window} must not trigger a switch"
            );
        }
        snapshot.rtt = Some(Duration::from_millis(50));
        snapshot.probes_succeeded += 3;
        assert!(
            !tracker.observe(snapshot),
            "healthy window resets the hysteresis counter"
        );
        snapshot.rtt = Some(Duration::from_millis(500));
        for _ in 0..2 {
            snapshot.probes_succeeded += 3;
            assert!(!tracker.observe(snapshot));
        }
        snapshot.probes_succeeded += 3;
        assert!(tracker.observe(snapshot));
    }

    #[test]
    fn path_quality_ignores_probe_history_before_path_activation() {
        let initial_health = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(500)),
            probes_succeeded: 0,
            probes_missed: 3,
        };
        let mut tracker = PathQualityTracker {
            policy: Some(PathQualityPolicy {
                max_rtt: Duration::from_millis(350),
                max_loss_percent: 20,
                bad_windows: 3,
            }),
            ..PathQualityTracker::with_baseline(initial_health)
        };
        let mut snapshot = initial_health;

        // Candidate setup/probation failures predate activation and must not form a bad window.
        snapshot.probes_succeeded += 3;
        snapshot.rtt = Some(Duration::from_millis(50));
        assert!(!tracker.observe(snapshot));
        assert_eq!(tracker.bad_windows, 0);

        // Hysteresis still reacts to bad windows observed after activation.
        snapshot.rtt = Some(Duration::from_millis(500));
        for _ in 0..2 {
            snapshot.probes_missed += 3;
            assert!(!tracker.observe(snapshot));
        }
        snapshot.probes_missed += 3;
        assert!(tracker.observe(snapshot));
    }

    #[test]
    fn fallback_recovery_requires_the_configured_number_of_healthy_windows() {
        let mut tracker = PathQualityTracker::default();
        let mut snapshot = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(50)),
            probes_succeeded: 0,
            probes_missed: 0,
        };

        for window in 0..1 {
            snapshot.probes_succeeded += 3;
            assert!(!tracker.observe(snapshot));
            assert!(!tracker.healthy_recovery_ready());
            assert!(tracker.last_window_healthy);
            assert_eq!(tracker.healthy_windows, window + 1);
        }

        snapshot.probes_missed += 1;
        snapshot.probes_succeeded += 2;
        assert!(!tracker.observe(snapshot));
        assert_eq!(
            tracker.healthy_windows, 0,
            "a bad window resets recovery hysteresis"
        );
        assert!(!tracker.healthy_recovery_ready());

        for window in 0..usize::from(PathQualityPolicy::default().bad_windows) {
            snapshot.probes_succeeded += 3;
            assert!(!tracker.observe(snapshot));
            assert_eq!(
                tracker.healthy_recovery_ready(),
                window + 1 == usize::from(PathQualityPolicy::default().bad_windows),
                "fallback cancellation requires the configured consecutive clean windows"
            );
        }
    }

    #[test]
    fn path_quality_uses_packet_loss_threshold_with_three_window_hysteresis() {
        let mut tracker = PathQualityTracker {
            policy: Some(PathQualityPolicy {
                max_rtt: Duration::from_millis(350),
                max_loss_percent: 20,
                bad_windows: 3,
            }),
            ..PathQualityTracker::default()
        };
        let mut snapshot = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(50)),
            probes_succeeded: 0,
            probes_missed: 0,
        };

        // Exactly 20% loss is not above the configured degradation threshold.
        snapshot.probes_succeeded += 4;
        snapshot.probes_missed += 1;
        assert!(!tracker.observe(snapshot));

        // 1/3 loss is poor, but must persist for three consecutive windows.
        for window in 0..2 {
            snapshot.probes_succeeded += 2;
            snapshot.probes_missed += 1;
            assert!(
                !tracker.observe(snapshot),
                "packet loss window {window} must not trigger a switch"
            );
        }

        // One healthy window clears the accumulated bad-window count.
        snapshot.probes_succeeded += 5;
        assert!(!tracker.observe(snapshot));

        for window in 0..2 {
            snapshot.probes_succeeded += 2;
            snapshot.probes_missed += 1;
            assert!(
                !tracker.observe(snapshot),
                "packet loss window {window} after reset must not trigger a switch"
            );
        }
        snapshot.probes_succeeded += 2;
        snapshot.probes_missed += 1;
        assert!(tracker.observe(snapshot));
    }

    #[test]
    fn candidate_probation_loss_uses_the_configured_loss_boundary() {
        let policy = PathQualityPolicy {
            max_rtt: Duration::from_millis(350),
            max_loss_percent: 20,
            bad_windows: 2,
        };
        assert!(path_quality_loss_is_acceptable_with_policy(4, 1, policy));
        assert!(path_quality_loss_is_acceptable_with_policy(7, 1, policy));
        assert!(!path_quality_loss_is_acceptable_with_policy(3, 1, policy));
        assert!(!path_quality_loss_is_acceptable_with_policy(7, 2, policy));
        assert!(!path_quality_loss_is_acceptable_with_policy(0, 0, policy));
    }

    #[test]
    fn path_quality_policy_parses_and_bounds_environment_settings() {
        assert_eq!(
            PathQualityPolicy::from_values(Some("900"), Some("35"), Some("2")),
            PathQualityPolicy {
                max_rtt: Duration::from_millis(900),
                max_loss_percent: 35,
                bad_windows: 2,
            }
        );
        assert_eq!(
            PathQualityPolicy::from_values(Some("0"), Some("101"), Some("31")),
            PathQualityPolicy::default()
        );
    }

    #[test]
    fn custom_path_quality_policy_controls_degradation() {
        let mut tracker = PathQualityTracker {
            policy: Some(PathQualityPolicy {
                max_rtt: Duration::from_millis(100),
                max_loss_percent: 10,
                bad_windows: 1,
            }),
            ..PathQualityTracker::default()
        };
        let snapshot = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(101)),
            probes_succeeded: 3,
            probes_missed: 0,
        };
        assert!(tracker.observe(snapshot));
    }

    #[test]
    fn custom_packet_loss_threshold_uses_strict_greater_than_boundary() {
        let mut tracker = PathQualityTracker {
            policy: Some(PathQualityPolicy {
                max_rtt: Duration::from_millis(1_000),
                max_loss_percent: 25,
                bad_windows: 1,
            }),
            ..PathQualityTracker::default()
        };
        let mut snapshot = crate::PeerHealthSnapshot {
            rtt: Some(Duration::from_millis(50)),
            probes_succeeded: 3,
            probes_missed: 1,
        };
        assert!(!tracker.observe(snapshot), "exactly 25% loss is acceptable");

        snapshot.probes_succeeded += 2;
        snapshot.probes_missed += 1;
        assert!(
            tracker.observe(snapshot),
            "loss above 25% degrades the path"
        );
    }

    #[test]
    fn udp_recovery_rtt_check_uses_the_path_quality_policy() {
        let policy = PathQualityPolicy::from_values(Some("900"), None, None);
        assert!(path_quality_rtt_is_acceptable_with_policy(
            Duration::from_millis(900),
            policy
        ));
        assert!(!path_quality_rtt_is_acceptable_with_policy(
            Duration::from_millis(901),
            policy
        ));
    }

    #[test]
    fn failed_direct_probes_align_to_the_same_utc_rendezvous() {
        let period = DIRECT_PROBE_RENDEZVOUS_INTERVAL;
        let first_failure = UNIX_EPOCH + Duration::from_millis(119_999);
        let second_failure = UNIX_EPOCH + Duration::from_millis(120_001);
        let first_delay = next_direct_probe_rendezvous_delay(first_failure, period);
        let second_delay = next_direct_probe_rendezvous_delay(second_failure, period);
        let first_slot = first_failure + first_delay;
        let second_slot = second_failure + second_delay;

        assert_eq!(first_slot, UNIX_EPOCH + Duration::from_secs(120));
        assert_eq!(second_slot, UNIX_EPOCH + Duration::from_secs(180));
        assert_eq!(first_slot + period, second_slot);
        assert_eq!(
            next_direct_probe_rendezvous_delay(UNIX_EPOCH + period, period),
            period,
            "a probe landing on a slot boundary schedules the following full slot"
        );
    }

    #[test]
    fn direct_recovery_schedule_does_not_depend_on_local_retry_cooldown() {
        let period = DIRECT_PROBE_RENDEZVOUS_INTERVAL;
        let peer_a_failure = UNIX_EPOCH + Duration::from_millis(601_234);
        let peer_b_failure = UNIX_EPOCH + Duration::from_millis(718_901);
        let peer_a_slot =
            peer_a_failure + next_direct_probe_rendezvous_delay(peer_a_failure, period);
        let peer_b_slot =
            peer_b_failure + next_direct_probe_rendezvous_delay(peer_b_failure, period);

        assert!(peer_a_slot <= peer_b_slot);
        let separation = peer_b_slot.duration_since(peer_a_slot).unwrap();
        assert!(separation == Duration::ZERO || separation == period);
        assert!(peer_b_slot <= peer_a_slot + period);
    }

    #[test]
    fn mesh_uses_one_probe_cadence_for_all_direct_peers() {
        assert_eq!(
            common_probe_rendezvous_interval(
                [Some(DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL)].into_iter()
            ),
            DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL
        );
        assert_eq!(
            common_probe_rendezvous_interval(
                [
                    Some(Duration::from_secs(240)),
                    None,
                    Some(Duration::from_millis(10))
                ]
                .into_iter()
            ),
            Duration::from_millis(10)
        );
        assert_eq!(
            common_probe_rendezvous_interval([Some(Duration::ZERO)].into_iter()),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn empty_dynamic_mesh_uses_default_recovery_probe_cadence() {
        assert_eq!(
            mesh_probe_rendezvous_interval(&[]),
            DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL,
            "a peer added after an empty dynamic mesh starts must not inherit the 60-second ceiling"
        );
        assert_eq!(
            common_probe_rendezvous_interval(std::iter::empty()),
            DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL
        );
    }

    #[test]
    fn default_recovery_probes_join_the_next_shared_fifteen_second_slot() {
        let period = DEFAULT_DIRECT_RECOVERY_PROBE_INTERVAL;
        let failures = [
            UNIX_EPOCH + Duration::from_millis(1_234),
            UNIX_EPOCH + Duration::from_millis(14_999),
            UNIX_EPOCH + Duration::from_millis(15_001),
        ];
        let slots: Vec<_> = failures
            .into_iter()
            .map(|failure| failure + next_direct_probe_rendezvous_delay(failure, period))
            .collect();

        assert_eq!(slots[0], UNIX_EPOCH + Duration::from_secs(15));
        assert_eq!(slots[1], UNIX_EPOCH + Duration::from_secs(15));
        assert_eq!(slots[2], UNIX_EPOCH + Duration::from_secs(30));
        for (failure, slot) in failures.into_iter().zip(slots) {
            assert!(slot.duration_since(failure).unwrap() <= period);
        }
    }

    #[tokio::test]
    async fn mesh_receive_pump_forwards_authenticated_health_activity() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-receive-health-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let network = "mesh-receive-health";
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept = tokio::spawn(async move {
            accept_peer(&server_endpoint, network, &server_identity, &a_id, a_key).await
        });
        let local = Arc::new(
            connect_peer(
                &endpoint_a,
                endpoint_b.local_addr().unwrap(),
                network,
                &a,
                &b_id,
                b_key,
            )
            .await
            .unwrap(),
        );
        let remote = accept.await.unwrap().unwrap();
        let standby = MeshReceivePump::spawn(Arc::clone(&local), Ipv4Addr::LOCALHOST);

        remote.send_keepalive().await.unwrap();
        let activity = tokio::time::timeout(
            Duration::from_secs(1),
            mesh_receive(
                Arc::clone(&local),
                Some((
                    Arc::clone(&standby.channel),
                    Arc::clone(&standby.receiver),
                    standby.activity.clone(),
                )),
            ),
        )
        .await;
        let health_was_forwarded =
            activity.is_ok_and(|packet| packet.is_ok_and(|packet| packet.is_empty()));

        standby.stop().await;
        remote.close_async().await;
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        std::fs::remove_dir_all(temp).unwrap();

        assert!(
            health_was_forwarded,
            "the mesh idle timer must observe authenticated health packets received by its pump"
        );
    }

    #[tokio::test]
    async fn mesh_discards_closed_ready_fallback_before_quality_switch() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-closed-fallback-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let network = "mesh-closed-fallback";
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept = tokio::spawn(async move {
            accept_peer(&server_endpoint, network, &server_identity, &a_id, a_key).await
        });
        let local = Arc::new(
            connect_peer(
                &endpoint_a,
                endpoint_b.local_addr().unwrap(),
                network,
                &a,
                &b_id,
                b_key,
            )
            .await
            .unwrap(),
        );
        let remote = accept.await.unwrap().unwrap();
        let mut ready_fallback = Some(MeshReceivePump::spawn(
            Arc::clone(&local),
            Ipv4Addr::LOCALHOST,
        ));
        remote.close_async().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !ready_fallback
                .as_ref()
                .expect("prepared fallback exists")
                .task
                .is_finished()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closed relay receive pump must stop before switching");

        let selected = take_live_ready_fallback(&mut ready_fallback, Ipv4Addr::LOCALHOST).await;
        assert!(
            selected.is_none(),
            "a closed Relay standby must not be promoted"
        );
        assert!(ready_fallback.is_none());

        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mesh_switches_udp_relay_to_tcp_after_sustained_quality_degradation() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-quality-fallback-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let network = "mesh-quality-fallback";
        let peer_socket = endpoint_b.local_addr().unwrap();
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept_udp = tokio::spawn(async move {
            accept_peer(&server_endpoint, network, &server_identity, &a_id, a_key).await
        });
        let mut initial = connect_peer(&endpoint_a, peer_socket, network, &a, &b_id, b_key)
            .await
            .unwrap();
        // Exercise the same channel's Relay/QUIC/UDP transport classification while retaining
        // this loopback fixture's deterministic QUIC connection and health counters.
        initial.relay = true;
        let initial = Arc::new(initial);
        let remote_initial = accept_udp.await.unwrap().unwrap();
        // One missed probe prepares fallback; later interleave successes with >20% loss to
        // exercise the quality threshold without making the initial RTT itself degraded.
        initial.health.lock().unwrap().rtt = Some(Duration::from_millis(50));

        let tcp_listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let tcp_address = tcp_listener.local_addr().unwrap();
        let allowed = vec![(a.device_id(), a.public_key())];
        let accept_identity = Arc::clone(&b);
        let mut accept_tcp = tokio::spawn(async move {
            accept_tcp_peer_any(&tcp_listener, network, &accept_identity, &allowed).await
        });
        let requested_reliable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reliable_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (fallback_started_tx, mut fallback_started_rx) = mpsc::channel(1);
        let (fallback_release_tx, fallback_release_rx) = tokio::sync::oneshot::channel::<()>();
        let fallback_release = Arc::new(std::sync::Mutex::new(Some(fallback_release_rx)));
        let connector: PeerConnector = {
            let a = Arc::clone(&a);
            let b_id = b.device_id();
            let b_key = b.public_key();
            let requested_reliable = Arc::clone(&requested_reliable);
            let reliable_attempts = Arc::clone(&reliable_attempts);
            let fallback_started_tx = fallback_started_tx.clone();
            let fallback_release = Arc::clone(&fallback_release);
            Arc::new(move |force_reliable| -> PeerConnectFuture {
                let a = Arc::clone(&a);
                let b_id = b_id.clone();
                let requested_reliable = Arc::clone(&requested_reliable);
                let reliable_attempts = Arc::clone(&reliable_attempts);
                let fallback_started_tx = fallback_started_tx.clone();
                let release = if force_reliable {
                    fallback_release.lock().unwrap().take()
                } else {
                    None
                };
                Box::pin(async move {
                    requested_reliable.store(force_reliable, Ordering::SeqCst);
                    if force_reliable {
                        reliable_attempts.fetch_add(1, Ordering::SeqCst);
                        fallback_started_tx
                            .send(())
                            .await
                            .expect("test is waiting for reliable fallback startup");
                        if let Some(release) = release {
                            release.await.expect("release reliable fallback connector");
                        }
                    }
                    connect_tcp_peer(tcp_address, network, &a, &b_id, b_key).await
                })
            })
        };

        let local_ip = Ipv4Addr::new(10, 254, 253, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 253, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(2);
        let io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        };
        let health_channel = Arc::clone(&initial);
        let (continue_quality_tx, continue_quality_rx) = tokio::sync::oneshot::channel();
        let health_driver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if let Ok(mut health) = health_channel.health.lock() {
                health.rtt = Some(Duration::from_millis(50));
                health.probes_missed = health.probes_missed.saturating_add(1);
            }
            continue_quality_rx
                .await
                .expect("test releases sustained quality degradation");
            for _ in 0..32 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if let Ok(mut health) = health_channel.health.lock() {
                    health.probes_succeeded = health.probes_succeeded.saturating_add(2);
                    health.probes_missed = health.probes_missed.saturating_add(1);
                }
            }
        });
        let pump = tokio::spawn(async move {
            pump_mesh_with_quality_interval(
                &io,
                vec![(
                    peer_ip,
                    None,
                    initial,
                    Some(connector),
                    None,
                    Duration::from_secs(3600),
                    false,
                )],
                None,
                Duration::from_millis(100),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), fallback_started_rx.recv())
            .await
            .expect("an authenticated health miss did not start fallback preparation")
            .expect("fallback connector stopped before starting");
        let pending_fallback_status = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(status) = crate::status::snapshot().into_iter().find(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "Relay/QUIC/UDP"
                }) {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("active UDP path must remain online while fallback is prepared");
        assert_eq!(pending_fallback_status.active_path, "Relay/QUIC/UDP");
        assert_ne!(
            pending_fallback_status.last_switch_reason.as_deref(),
            Some("quality_threshold"),
            "one missed probe prepares fallback before the quality threshold"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut accept_tcp)
                .await
                .is_err(),
            "fallback must not be considered ready before authentication completes"
        );

        fallback_release_tx
            .send(())
            .expect("allow the reliable fallback to authenticate");
        let recovered_remote = tokio::time::timeout(Duration::from_secs(3), &mut accept_tcp)
            .await
            .expect("prepared reliable fallback did not authenticate")
            .unwrap()
            .unwrap()
            .1;
        assert!(crate::status::snapshot().into_iter().any(|status| {
            status.peer == peer_ip.to_string()
                && status.online
                && status.active_path == "Relay/QUIC/UDP"
        }));

        continue_quality_tx
            .send(())
            .expect("start sustained loss after fallback is ready");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if crate::status::snapshot().into_iter().any(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "TLS/TCP"
                        && status.last_switch_reason.as_deref() == Some("quality_threshold")
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("intermittent probe successes must not cancel fallback while quality degrades");
        assert_eq!(
            reliable_attempts.load(Ordering::SeqCst),
            1,
            "the fallback candidate prepared during UDP health loss should be reused"
        );
        assert!(requested_reliable.load(Ordering::SeqCst));
        assert_eq!(
            reliable_attempts.load(Ordering::SeqCst),
            1,
            "the quality switch must reuse the candidate prepared after the first missed probe"
        );
        let fallback_status = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(status) = crate::status::snapshot().into_iter().find(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "TLS/TCP"
                }) {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("live mesh status did not report reliable fallback");
        assert_eq!(
            fallback_status.last_switch_reason.as_deref(),
            Some("quality_threshold")
        );
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(3), recovered_remote.recv_packet())
                .await
                .expect("recovered TCP path did not forward the packet")
                .unwrap();
        assert_eq!(forwarded, packet(local_ip, peer_ip, 28));

        health_driver.abort();
        pump.abort();
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        drop(recovered_remote);
        drop(remote_initial);
        fs::remove_dir_all(temp).unwrap();
    }

    struct MockPacketIo {
        outbound: Mutex<mpsc::Receiver<Vec<u8>>>,
        inbound: mpsc::Sender<Vec<u8>>,
        local_ipv4: Ipv4Addr,
        local_ipv6: Option<Ipv6Addr>,
        mtu: usize,
    }

    impl TunnelPacketIo for MockPacketIo {
        async fn read_outbound_packet(&self) -> Result<Vec<u8>, TunError> {
            let packet = self.outbound.lock().await.recv().await.ok_or_else(|| {
                TunError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mock TUN closed",
                ))
            })?;
            crate::tun_device::validate_outbound_packet(
                &packet,
                self.local_ipv4,
                self.local_ipv6,
                self.mtu,
            )?;
            Ok(packet)
        }

        async fn write_inbound_packet(
            &self,
            packet: &[u8],
            expected_peer_ipv4: Ipv4Addr,
        ) -> Result<(), TunError> {
            crate::tun_device::validate_inbound_ipv4(
                packet,
                self.local_ipv4,
                expected_peer_ipv4,
                self.mtu,
            )?;
            self.inbound.send(packet.to_vec()).await.map_err(|_| {
                TunError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mock TUN receiver closed",
                ))
            })
        }

        async fn write_inbound_ip_packet(
            &self,
            packet: &[u8],
            expected_peer_ipv4: Ipv4Addr,
            expected_peer_ipv6: Option<Ipv6Addr>,
        ) -> Result<(), TunError> {
            let expected_peer = match crate::tun_device::packet_addresses(packet)?.0 {
                IpAddr::V4(address) if address == expected_peer_ipv4 => IpAddr::V4(address),
                IpAddr::V6(address) if Some(address) == expected_peer_ipv6 => IpAddr::V6(address),
                _ => return Err(crate::tun_device::IpPacketError::UnexpectedSource.into()),
            };
            crate::tun_device::validate_inbound_packet(
                packet,
                IpAddr::V4(self.local_ipv4),
                self.local_ipv6.map(IpAddr::V6),
                expected_peer,
                self.mtu,
            )?;
            self.inbound.send(packet.to_vec()).await.map_err(|_| {
                TunError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mock TUN receiver closed",
                ))
            })
        }
    }

    fn packet(source: Ipv4Addr, destination: Ipv4Addr, size: usize) -> Vec<u8> {
        let mut packet = vec![0; size];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet
    }

    fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr, payload_length: usize) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload_length];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet
    }

    #[tokio::test]
    async fn mesh_reconnects_peer_after_tcp_disconnect() {
        async fn tcp_pair(a: Arc<Identity>, b: Arc<Identity>) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let peer_id = b.device_id();
            let accept = accept_tcp_peer_any(&listener, "mesh-reconnect", &b, &allowed);
            let connect = connect_tcp_peer(address, "mesh-reconnect", &a, &peer_id, b.public_key());
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-reconnect-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let (initial, remote_initial) = tcp_pair(Arc::clone(&a), Arc::clone(&b)).await;
        let remote_channel = Arc::new(Mutex::new(None));
        let remote_notify = Arc::new(tokio::sync::Notify::new());
        let connector: PeerConnector = {
            let a = Arc::clone(&a);
            let b = Arc::clone(&b);
            let remote_channel = Arc::clone(&remote_channel);
            let remote_notify = Arc::clone(&remote_notify);
            Arc::new(move |_force_reliable| -> PeerConnectFuture {
                let a = Arc::clone(&a);
                let b = Arc::clone(&b);
                let remote_channel = Arc::clone(&remote_channel);
                let remote_notify = Arc::clone(&remote_notify);
                Box::pin(async move {
                    let (local, remote) = tcp_pair(a, b).await;
                    *remote_channel.lock().await = Some(remote);
                    remote_notify.notify_one();
                    Ok(local)
                })
            })
        };
        let local_ip = Ipv4Addr::new(10, 254, 252, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 252, 2);
        let local_ipv6: Ipv6Addr = "fd00::1".parse().unwrap();
        let peer_ipv6: Ipv6Addr = "fd00::2".parse().unwrap();
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        let (inbound_tx, _inbound_rx) = mpsc::channel(4);
        let io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: Some(local_ipv6),
            mtu: 1500,
        });
        let pump_io = Arc::clone(&io);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: Some(peer_ipv6),
                    channel: Arc::new(initial),
                    connector,
                    probe: None,
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
            )
            .await
        });
        drop(remote_initial);
        tokio::time::timeout(Duration::from_secs(3), remote_notify.notified())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        let recovered = remote_channel.lock().await.take().unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = recovered.recv_packet().await.unwrap();
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("overlay packet delivered after fallback");
        assert_eq!(delivered.len(), 28);
        let outbound_ipv6 = ipv6_packet(local_ipv6, peer_ipv6, 8);
        outbound_tx.send(outbound_ipv6.clone()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), recovered.recv_packet())
                .await
                .unwrap()
                .unwrap(),
            outbound_ipv6
        );
        pump.abort();
        drop(recovered);
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_recovers_overlay_after_relay_restart_without_restarting_peers() {
        use std::sync::atomic::AtomicU64;

        fn relay_connector(
            relay_addr: SocketAddr,
            identity: Arc<Identity>,
            peer: Arc<Identity>,
            session_id: [u8; 16],
            ticket_key: [u8; 32],
            next_ticket: Arc<AtomicU64>,
        ) -> PeerConnector {
            Arc::new(move |_| {
                let identity = Arc::clone(&identity);
                let peer = Arc::clone(&peer);
                let next_ticket = Arc::clone(&next_ticket);
                Box::pin(async move {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("system clock after Unix epoch")
                        .as_millis() as u64;
                    let ticket_sequence = next_ticket
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        .to_be_bytes();
                    let mut ticket_id = [0_u8; 16];
                    ticket_id[8..].copy_from_slice(&ticket_sequence);
                    let ticket = mini_tunnel_protocol::issue_relay_ticket(
                        &ticket_key,
                        &mini_tunnel_protocol::RelayTicketClaims {
                            version: mini_tunnel_protocol::RELAY_TICKET_VERSION,
                            network_id: "mesh-restart-test".into(),
                            source_device_id: identity.device_id(),
                            target_device_id: peer.device_id(),
                            session_id,
                            ticket_id,
                            expires_at_ms: now + 60_000,
                        },
                    )
                    .expect("issue unique relay ticket");
                    crate::connect_relay_peer(
                        relay_addr,
                        &ticket,
                        "mesh-restart-test",
                        &identity,
                        &peer.device_id(),
                        peer.public_key(),
                    )
                    .await
                })
            })
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-relay-restart-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let ticket_key = [41_u8; 32];
        let session_id = [42_u8; 16];
        let relay_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(ticket_key));
        let relay_task = tokio::spawn(async move { server.run(relay_listener).await });
        let connect_a = relay_connector(
            relay_addr,
            Arc::clone(&a),
            Arc::clone(&b),
            session_id,
            ticket_key,
            Arc::new(AtomicU64::new(1)),
        );
        let connect_b = relay_connector(
            relay_addr,
            Arc::clone(&b),
            Arc::clone(&a),
            session_id,
            ticket_key,
            Arc::new(AtomicU64::new(100)),
        );
        let (initial_a, initial_b) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(connect_a(true), connect_b(true))
        })
        .await
        .expect("initial peers should pair through Relay");
        let local_ip = Ipv4Addr::new(10, 253, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 253, 0, 2);
        let (outbound_a, outbound_a_rx) = mpsc::channel(4);
        let (inbound_a, _inbound_a_rx) = mpsc::channel(4);
        let (_outbound_b, outbound_b_rx) = mpsc::channel(4);
        let (inbound_b, mut inbound_b_rx) = mpsc::channel(4);
        let io_a = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_a_rx),
            inbound: inbound_a,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let io_b = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_b_rx),
            inbound: inbound_b,
            local_ipv4: peer_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io_a = Arc::clone(&io_a);
        let pump_a = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io_a,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial_a.expect("connect peer A")),
                    connector: connect_a,
                    probe: None,
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
            )
            .await
        });
        let pump_io_b = Arc::clone(&io_b);
        let pump_b = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io_b,
                vec![ReconnectingPeer {
                    address: local_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial_b.expect("connect peer B")),
                    connector: connect_b,
                    probe: None,
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
            )
            .await
        });

        outbound_a
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), inbound_b_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            packet(local_ip, peer_ip, 28),
            "overlay traffic should flow before the outage"
        );

        relay_task.abort();
        let _ = relay_task.await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let restarted_listener = tokio::net::TcpListener::bind(relay_addr).await.unwrap();
        let restarted_server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(ticket_key));
        let restarted_task =
            tokio::spawn(async move { restarted_server.run(restarted_listener).await });
        outbound_a
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(8), inbound_b_rx.recv())
                .await
                .expect("mesh should recover after Relay restart")
                .expect("packet should arrive after recovery"),
            packet(local_ip, peer_ip, 28)
        );

        pump_a.abort();
        pump_b.abort();
        restarted_task.abort();
        let _ = tokio::join!(pump_a, pump_b, restarted_task);
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_reconnects_relay_standby_after_restart_then_survives_udp_failure() {
        async fn relay_pair(
            relay_addr: SocketAddr,
            a: Arc<Identity>,
            b: Arc<Identity>,
            ticket_key: [u8; 32],
            session_id: [u8; 16],
            ticket_sequence: u8,
        ) -> Result<(PeerChannel, PeerChannel), IdentityError> {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after Unix epoch")
                .as_millis() as u64;
            let make_ticket = |source: &Identity, target: &Identity, suffix: u8| {
                let mut ticket_id = [0_u8; 16];
                ticket_id[15] = ticket_sequence.wrapping_add(suffix);
                mini_tunnel_protocol::issue_relay_ticket(
                    &ticket_key,
                    &mini_tunnel_protocol::RelayTicketClaims {
                        version: mini_tunnel_protocol::RELAY_TICKET_VERSION,
                        network_id: "mesh-non-ice-fallback".into(),
                        source_device_id: source.device_id(),
                        target_device_id: target.device_id(),
                        session_id,
                        ticket_id,
                        expires_at_ms: now + 60_000,
                    },
                )
                .expect("issue Relay test ticket")
            };
            let ticket_a = make_ticket(&a, &b, 0);
            let ticket_b = make_ticket(&b, &a, 1);
            let a_id = a.device_id();
            let b_id = b.device_id();
            let connect_a = crate::connect_relay_peer(
                relay_addr,
                &ticket_a,
                "mesh-non-ice-fallback",
                &a,
                &b_id,
                b.public_key(),
            );
            let connect_b = crate::connect_relay_peer(
                relay_addr,
                &ticket_b,
                "mesh-non-ice-fallback",
                &b,
                &a_id,
                a.public_key(),
            );
            let (channel_a, channel_b) = tokio::join!(connect_a, connect_b);
            Ok((channel_a?, channel_b?))
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-non-ice-fallback-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let ticket_key = [71_u8; 32];
        let relay_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(ticket_key));
        let relay_task = tokio::spawn(async move { relay_server.run(relay_listener).await });
        let network = "mesh-non-ice-fallback";
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept_udp = tokio::spawn(async move {
            accept_peer(&server_endpoint, network, &server_identity, &a_id, a_key).await
        });
        let initial = Arc::new(
            connect_peer(
                &endpoint_a,
                endpoint_b.local_addr().unwrap(),
                network,
                &a,
                &b_id,
                b_key,
            )
            .await
            .unwrap(),
        );
        let remote_initial = accept_udp.await.unwrap().unwrap();
        assert!(!initial.has_ice_consent_monitor());

        let local_ip = Ipv4Addr::new(10, 82, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 82, 0, 2);
        let connector_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fallback_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let standby_generation = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let remote_fallback = Arc::new(Mutex::new(None));
        let connector: PeerConnector = {
            let a = Arc::clone(&a);
            let b = Arc::clone(&b);
            let connector_attempts = Arc::clone(&connector_attempts);
            let fallback_calls = Arc::clone(&fallback_calls);
            let standby_generation = Arc::clone(&standby_generation);
            let remote_fallback = Arc::clone(&remote_fallback);
            Arc::new(move |force_reliable| -> PeerConnectFuture {
                let a = Arc::clone(&a);
                let b = Arc::clone(&b);
                let relay_addr = relay_addr;
                let ticket_key = ticket_key;
                let connector_attempts = Arc::clone(&connector_attempts);
                let fallback_calls = Arc::clone(&fallback_calls);
                let standby_generation = Arc::clone(&standby_generation);
                let remote_fallback = Arc::clone(&remote_fallback);
                Box::pin(async move {
                    connector_attempts.fetch_add(1, Ordering::SeqCst);
                    if !force_reliable {
                        return Err(IdentityError::Transport(
                            "test fixture has no direct reconnect candidate".to_owned(),
                        ));
                    }
                    fallback_calls.fetch_add(1, Ordering::SeqCst);
                    let session_sequence = fallback_calls.load(Ordering::SeqCst) as u8;
                    let mut session_id = [0_u8; 16];
                    session_id[15] = 90_u8.wrapping_add(session_sequence);
                    let (local, remote) = relay_pair(
                        relay_addr,
                        a,
                        b,
                        ticket_key,
                        session_id,
                        session_sequence.wrapping_mul(2),
                    )
                    .await?;
                    let replacement = MeshReceivePump::spawn(Arc::new(remote), peer_ip);
                    let previous = remote_fallback.lock().await.replace(replacement);
                    if let Some(previous) = previous {
                        previous.stop().await;
                    }
                    standby_generation.fetch_add(1, Ordering::SeqCst);
                    Ok(local)
                })
            })
        };

        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(2);
        let io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        };
        let pump = tokio::spawn(async move {
            pump_mesh_with_quality_interval(
                &io,
                vec![(
                    peer_ip,
                    None,
                    initial,
                    Some(connector),
                    None,
                    Duration::from_secs(3600),
                    true,
                )],
                None,
                // This test covers standby lifecycle, not quality-threshold timing. Keep a
                // realistic probe interval so parallel tests do not spuriously degrade UDP.
                Duration::from_secs(1),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if crate::status::snapshot().into_iter().any(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "QUIC/UDP"
                }) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mesh pump must publish the initial UDP path before health changes");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if remote_fallback.lock().await.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("opt-in mesh should establish the paired Relay standby before UDP fails");
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if remote_fallback
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|standby| standby.channel.health_probe_requests_received() > 0)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("standby health pings must be received before the direct path is impaired");
        assert!(crate::status::snapshot().into_iter().any(|status| {
            status.peer == peer_ip.to_string() && status.online && status.active_path == "QUIC/UDP"
        }));

        // A half-closed standby must be replaced even while Relay and direct UDP stay available.
        let initial_calls = fallback_calls.load(Ordering::SeqCst);
        let initial_generation = standby_generation.load(Ordering::SeqCst);
        let first_standby = Arc::clone(
            &remote_fallback
                .lock()
                .await
                .as_ref()
                .expect("first standby exists")
                .channel,
        );
        first_standby.close_async().await;
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if fallback_calls.load(Ordering::SeqCst) > initial_calls
                    && standby_generation.load(Ordering::SeqCst) > initial_generation
                    && remote_fallback
                        .lock()
                        .await
                        .as_ref()
                        .is_some_and(|standby| standby.channel.health_probe_requests_received() > 0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a half-closed standby should be replaced while Relay remains available");
        outbound_tx
            .send(packet(local_ip, peer_ip, 27))
            .await
            .unwrap();
        let direct_packet = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = remote_initial.recv_packet().await.unwrap();
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("direct UDP should remain usable while replacing the standby");
        assert_eq!(direct_packet, packet(local_ip, peer_ip, 27));

        // A full Relay outage must still discard the replacement and retry pairing.
        let failed_standby_calls = fallback_calls.load(Ordering::SeqCst);
        relay_task.abort();
        let _ = relay_task.await;
        let replacement_standby = remote_fallback
            .lock()
            .await
            .as_ref()
            .map(|standby| Arc::clone(&standby.channel));
        if let Some(standby) = replacement_standby {
            standby.close_async().await;
        }
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if fallback_calls.load(Ordering::SeqCst) > failed_standby_calls {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the mesh should retry the Relay standby after its connection is lost; attempts={}, reliable_calls={}, standby_generation={}, statuses={:?}",
                connector_attempts.load(Ordering::SeqCst),
                fallback_calls.load(Ordering::SeqCst),
                standby_generation.load(Ordering::SeqCst),
                crate::status::snapshot(),
            )
        });
        outbound_tx
            .send(packet(local_ip, peer_ip, 29))
            .await
            .unwrap();
        let direct_packet = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = remote_initial.recv_packet().await.unwrap();
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("direct UDP should remain usable while Relay is unavailable");
        assert_eq!(direct_packet, packet(local_ip, peer_ip, 29));

        let restarted_listener = tokio::net::TcpListener::bind(relay_addr).await.unwrap();
        let restarted_server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(ticket_key));
        let restarted_task =
            tokio::spawn(async move { restarted_server.run(restarted_listener).await });
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if standby_generation.load(Ordering::SeqCst) >= initial_generation + 2
                    && remote_fallback
                        .lock()
                        .await
                        .as_ref()
                        .is_some_and(|standby| standby.channel.health_probe_requests_received() > 0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the mesh should pair and health-check a replacement standby after Relay returns");
        let calls_before_udp_failure = fallback_calls.load(Ordering::SeqCst);

        remote_initial.close_async().await;
        let switched = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if crate::status::snapshot().into_iter().any(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "Relay/TLS"
                        && matches!(
                            status.last_switch_reason.as_deref(),
                            Some("transport_failure" | "quality_threshold")
                        )
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        switched.unwrap_or_else(|_| {
            panic!(
                "UDP failure or quality degradation should reuse the already prepared reliable path; statuses={:?}; fallback_calls={}; standby_generation={}",
                crate::status::snapshot(),
                fallback_calls.load(Ordering::SeqCst),
                standby_generation.load(Ordering::SeqCst),
            )
        });
        assert_eq!(
            fallback_calls.load(Ordering::SeqCst),
            calls_before_udp_failure
        );

        let recovered_remote = remote_fallback
            .lock()
            .await
            .take()
            .expect("prepared remote reliable channel remains available");
        assert_eq!(
            recovered_remote.receiver.lock().await.capacity(),
            MESH_RECEIVE_QUEUE_PER_PEER,
            "standby receive buffering is bounded per peer"
        );
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        let forwarded = tokio::time::timeout(Duration::from_secs(3), async {
            recovered_remote.receiver.lock().await.recv().await
        })
        .await
        .expect("prepared reliable channel did not forward the overlay packet")
        .expect("standby receive pump stopped")
        .expect("Relay channel failed while receiving the overlay packet");
        assert_eq!(forwarded, packet(local_ip, peer_ip, 28));

        let reverse_packet = packet(peer_ip, local_ip, 36);
        recovered_remote
            .channel
            .send_packet(&reverse_packet)
            .await
            .expect("prepared Relay channel should send the reverse overlay packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), inbound_rx.recv())
                .await
                .expect("reverse overlay packet did not reach the local tunnel writer")
                .expect("local tunnel writer closed"),
            reverse_packet
        );

        pump.abort();
        recovered_remote.stop().await;
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        restarted_task.abort();
        let _ = restarted_task.await;
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_uses_reliable_fallback_after_ice_consent_expiry() {
        async fn tcp_pair(a: Arc<Identity>, b: Arc<Identity>) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let peer_id = b.device_id();
            let accept = accept_tcp_peer_any(&listener, "mesh-udp-fallback", &b, &allowed);
            let connect =
                connect_tcp_peer(address, "mesh-udp-fallback", &a, &peer_id, b.public_key());
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-udp-fallback-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_a = peer_endpoint(&a, bind).unwrap();
        let endpoint_b = peer_endpoint(&b, bind).unwrap();
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let accept = tokio::spawn(async move {
            accept_peer(
                &server_endpoint,
                "mesh-udp-fallback",
                &server_identity,
                &a_id,
                a_key,
            )
            .await
        });
        let mut initial = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().unwrap(),
            "mesh-udp-fallback",
            &a,
            &b_id,
            b_key,
        )
        .await
        .unwrap();
        let _remote_initial = accept.await.unwrap().unwrap();
        let (monitor, mut cancel, consent_failed) = crate::ice::IceConsentMonitor::new();
        let degraded_sender = monitor.degraded_sender();
        monitor
            .set_task(tokio::spawn(async move {
                let _ = cancel.changed().await;
            }))
            .await;
        initial.set_ice_consent_monitor(monitor);

        let reliable_requested = Arc::new(Mutex::new(None));
        let reliable_notify = Arc::new(tokio::sync::Notify::new());
        let reliable_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let remote_channel = Arc::new(Mutex::new(None));
        let connector: PeerConnector = {
            let a = Arc::clone(&a);
            let b = Arc::clone(&b);
            let reliable_requested = Arc::clone(&reliable_requested);
            let reliable_notify = Arc::clone(&reliable_notify);
            let reliable_calls = Arc::clone(&reliable_calls);
            let remote_channel = Arc::clone(&remote_channel);
            Arc::new(move |force_reliable| -> PeerConnectFuture {
                let a = Arc::clone(&a);
                let b = Arc::clone(&b);
                let reliable_requested = Arc::clone(&reliable_requested);
                let reliable_notify = Arc::clone(&reliable_notify);
                let reliable_calls = Arc::clone(&reliable_calls);
                let remote_channel = Arc::clone(&remote_channel);
                Box::pin(async move {
                    reliable_calls.fetch_add(1, Ordering::Relaxed);
                    *reliable_requested.lock().await = Some(force_reliable);
                    reliable_notify.notify_one();
                    let (local, remote) = tcp_pair(a, b).await;
                    *remote_channel.lock().await = Some(remote);
                    Ok(local)
                })
            })
        };
        let local_ip = Ipv4Addr::new(10, 80, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 80, 0, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        let (inbound_tx, _inbound_rx) = mpsc::channel(4);
        let io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io = Arc::clone(&io);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial),
                    connector,
                    probe: None,
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
            )
            .await
        });
        degraded_sender.send_replace(true);
        tokio::time::timeout(Duration::from_secs(3), reliable_notify.notified())
            .await
            .expect("reliable fallback prepared after ICE reports disconnection");
        assert_eq!(*reliable_requested.lock().await, Some(true));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if remote_channel.lock().await.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authenticated fallback channel is prepared before ICE failure");
        let prepared_status = crate::status::snapshot()
            .into_iter()
            .find(|status| status.peer == peer_ip.to_string())
            .expect("peer status available before ICE failure");
        assert!(prepared_status.online);
        assert_eq!(prepared_status.active_path, "QUIC/UDP");
        consent_failed.send_replace(true);

        let recovered = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(channel) = remote_channel.lock().await.take() {
                    break channel;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reliable peer channel established");
        assert_eq!(recovered.transport_name(), "TLS/TCP");
        assert_eq!(reliable_calls.load(Ordering::Relaxed), 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if crate::status::snapshot().into_iter().any(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "TLS/TCP"
                }) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mesh promoted the prepared reliable channel");
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = recovered.recv_packet().await.unwrap();
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("overlay packet delivered after fallback");
        assert_eq!(delivered.len(), 28);

        pump.abort();
        recovered.close_async().await;
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_candidate_refresh_failure_keeps_reliable_path_until_later_udp_recovery() {
        async fn tcp_pair(a: Arc<Identity>, b: Arc<Identity>) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let peer_id = b.device_id();
            let accept = accept_tcp_peer_any(&listener, "mesh-candidate-refresh", &b, &allowed);
            let connect = connect_tcp_peer(
                address,
                "mesh-candidate-refresh",
                &a,
                &peer_id,
                b.public_key(),
            );
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-candidate-refresh-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let (initial, remote_reliable) = tcp_pair(Arc::clone(&a), Arc::clone(&b)).await;
        let remote_reliable = Arc::new(remote_reliable);
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let remote_addr = endpoint_b.local_addr().unwrap();
        let local_id = a.device_id();
        let peer_id = b.device_id();
        let local_key = a.public_key();
        let peer_key = b.public_key();
        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        let (direct_packet_tx, mut direct_packet_rx) = mpsc::channel(2);
        let (reliable_packet_tx, mut reliable_packet_rx) = mpsc::channel(4);
        let reliable_reader_channel = Arc::clone(&remote_reliable);
        let reliable_reader = tokio::spawn(async move {
            while let Ok(packet) = reliable_reader_channel.recv_packet().await {
                if !packet.is_empty() && reliable_packet_tx.send(packet).await.is_err() {
                    break;
                }
            }
        });
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let server_task = tokio::spawn(async move {
            let remote = Arc::new(
                accept_peer(
                    &server_endpoint,
                    "mesh-candidate-refresh",
                    &server_identity,
                    &local_id,
                    local_key,
                )
                .await
                .unwrap(),
            );
            accepted_tx.send(Arc::clone(&remote)).await.unwrap();
            while let Ok(packet) = remote.recv_packet().await {
                if !packet.is_empty() && direct_packet_tx.send(packet).await.is_err() {
                    break;
                }
            }
        });

        let probe_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failed_probe = Arc::new(tokio::sync::Notify::new());
        let probe_endpoint = endpoint_a.clone();
        let probe_identity = Arc::clone(&a);
        let probe_calls_for_connector = Arc::clone(&probe_calls);
        let failed_probe_for_connector = Arc::clone(&failed_probe);
        let probe: PeerConnector = Arc::new(move |try_udp_relay| -> PeerConnectFuture {
            assert!(try_udp_relay);
            let attempt = probe_calls_for_connector.fetch_add(1, Ordering::Relaxed);
            let endpoint = probe_endpoint.clone();
            let identity = Arc::clone(&probe_identity);
            let peer_id = peer_id.clone();
            let failed_probe = Arc::clone(&failed_probe_for_connector);
            Box::pin(async move {
                if attempt == 0 {
                    failed_probe.notify_one();
                    return Err(IdentityError::Transport(
                        "stale direct candidate was unreachable".to_owned(),
                    ));
                }
                let channel = connect_peer(
                    &endpoint,
                    remote_addr,
                    "mesh-candidate-refresh",
                    &identity,
                    &peer_id,
                    peer_key,
                )
                .await?;
                let rtt = channel.probe_health(3, Duration::from_secs(2)).await?;
                if rtt > Duration::from_millis(350) {
                    return Err(IdentityError::Transport(
                        "direct probe RTT exceeded threshold".to_owned(),
                    ));
                }
                Ok(channel)
            })
        });
        let connector: PeerConnector = Arc::new(|_| -> PeerConnectFuture {
            Box::pin(async {
                Err(IdentityError::Transport(
                    "reconnect path should not run during candidate recovery".to_owned(),
                ))
            })
        });
        let local_ip = Ipv4Addr::new(10, 254, 249, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 249, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        let (inbound_tx, _inbound_rx) = mpsc::channel(4);
        let io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io = Arc::clone(&io);
        let (updates_tx, updates_rx) = mpsc::channel(4);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_dynamic(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial),
                    connector,
                    probe: Some(probe),
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
                updates_rx,
            )
            .await
        });

        updates_tx
            .send(MeshPeerUpdate::CandidatesChanged(peer_ip))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), failed_probe.notified())
            .await
            .expect("stale candidate recovery probe was attempted");
        let before_retry_packet = packet(local_ip, peer_ip, 28);
        outbound_tx.send(before_retry_packet.clone()).await.unwrap();
        let delivered_over_reliable =
            tokio::time::timeout(Duration::from_secs(3), reliable_packet_rx.recv())
                .await
                .expect("existing reliable path must carry traffic after stale candidate failure")
                .unwrap();
        assert_eq!(delivered_over_reliable, before_retry_packet);
        assert!(crate::status::snapshot().into_iter().any(|status| {
            status.peer == peer_ip.to_string() && status.online && status.active_path == "TLS/TCP"
        }));

        updates_tx
            .send(MeshPeerUpdate::CandidatesChanged(peer_ip))
            .await
            .unwrap();
        let remote_direct = tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while remote_direct.health_probe_requests_received() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("remote direct candidate received its probation probes");
        let peer_ready_channel = Arc::clone(&remote_reliable);
        let peer_ready_candidate = Arc::clone(&remote_direct);
        let peer_ready = tokio::spawn(async move {
            peer_ready_channel
                .negotiate_direct_path_promotion(&peer_ready_candidate, Duration::from_secs(3))
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_secs(4), peer_ready)
                .await
                .unwrap()
                .unwrap(),
            "peer's healthy direct candidate should acknowledge promotion"
        );
        let promoted_status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(status) = crate::status::snapshot().into_iter().find(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "QUIC/UDP"
                }) {
                    break status;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("healthy replacement path is promoted");
        assert_eq!(
            promoted_status.last_switch_reason.as_deref(),
            Some("healthy_direct_probe")
        );

        let after_recovery_packet = packet(local_ip, peer_ip, 28);
        outbound_tx
            .send(after_recovery_packet.clone())
            .await
            .unwrap();
        let delivered_over_udp = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = direct_packet_rx.recv().await.unwrap();
                if !packet.is_empty() {
                    break packet;
                }
            }
        })
        .await
        .expect("replacement direct path carries overlay traffic");
        assert_eq!(delivered_over_udp, after_recovery_packet);
        assert_eq!(probe_calls.load(Ordering::Relaxed), 2);

        pump.abort();
        reliable_reader.abort();
        server_task.abort();
        remote_direct.close_async().await;
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_keeps_reliable_session_when_peer_does_not_accept_direct_promotion() {
        async fn tcp_pair(a: Arc<Identity>, b: Arc<Identity>) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let peer_id = b.device_id();
            let accept = accept_tcp_peer_any(&listener, "mesh-promotion", &b, &allowed);
            let connect = connect_tcp_peer(address, "mesh-promotion", &a, &peer_id, b.public_key());
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-promotion-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let (initial, remote_initial) = tcp_pair(Arc::clone(&a), Arc::clone(&b)).await;
        let endpoint_a =
            peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let endpoint_b =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let remote_addr = endpoint_b.local_addr().unwrap();
        let a_id = a.device_id();
        let b_id = b.device_id();
        let a_key = a.public_key();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let server_task = tokio::spawn(async move {
            let channel = Arc::new(
                accept_peer(
                    &server_endpoint,
                    "mesh-promotion",
                    &server_identity,
                    &a_id,
                    a_key,
                )
                .await
                .unwrap(),
            );
            for _ in 0..3 {
                channel.recv_packet().await.unwrap();
            }
        });
        let connector: PeerConnector = Arc::new(|_| -> PeerConnectFuture {
            Box::pin(async {
                Err(IdentityError::Transport(
                    "reconnect path should not run during promotion".to_owned(),
                ))
            })
        });
        let probe_endpoint = endpoint_a.clone();
        let probe_identity = Arc::clone(&a);
        let probe: PeerConnector = Arc::new(move |try_udp_relay| -> PeerConnectFuture {
            assert!(
                try_udp_relay,
                "reliable paths should try the UDP Relay candidate"
            );
            let endpoint = probe_endpoint.clone();
            let identity = Arc::clone(&probe_identity);
            let peer_id = b_id.clone();
            Box::pin(async move {
                let channel = connect_peer(
                    &endpoint,
                    remote_addr,
                    "mesh-promotion",
                    &identity,
                    &peer_id,
                    b_key,
                )
                .await?;
                let rtt = channel.probe_health(3, Duration::from_secs(2)).await?;
                if rtt > Duration::from_millis(350) {
                    return Err(IdentityError::Transport(
                        "direct probe RTT exceeded threshold".to_owned(),
                    ));
                }
                Ok(channel)
            })
        });
        let local_ip = Ipv4Addr::new(10, 254, 251, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 251, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(2);
        let io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io = Arc::clone(&io);
        let (updates_tx, updates_rx) = mpsc::channel(2);
        let (reliable_packets_tx, mut reliable_packets_rx) = mpsc::channel(2);
        let remote_reliable_reader = tokio::spawn(async move {
            while let Ok(payload) = remote_initial.recv_packet().await {
                if !payload.is_empty() {
                    if reliable_packets_tx.send(payload).await.is_err() {
                        break;
                    }
                    let reply = packet(peer_ip, local_ip, 28);
                    if remote_initial.send_packet(&reply).await.is_err() {
                        break;
                    }
                }
            }
        });
        let pump = tokio::spawn(async move {
            pump_peer_mesh_dynamic(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial),
                    connector,
                    probe: Some(probe),
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
                updates_rx,
            )
            .await
        });
        updates_tx
            .send(MeshPeerUpdate::CandidatesChanged(peer_ip))
            .await
            .unwrap();
        server_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let retained_status = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = crate::status::snapshot().into_iter().find(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "TLS/TCP"
                }) {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reliable path remains active without peer promotion acknowledgement");
        assert_eq!(retained_status.active_path, "TLS/TCP");
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), reliable_packets_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), 28, "overlay data stays on reliable path");
        let received_reply = tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received_reply.len(),
            28,
            "reverse overlay data stays reliable too"
        );
        pump.abort();
        remote_reliable_reader.abort();
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn mesh_does_not_promote_direct_candidate_after_coordination_path_closes() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-mesh-probe-handoff-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let b_id = b.device_id();

        let relay_listener = peer_tcp_listener("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let allowed = [(a.device_id(), a.public_key())];
        let accept_relay = accept_tcp_peer_any(&relay_listener, "mesh-probe-handoff", &b, &allowed);
        let connect_relay = connect_tcp_peer(
            relay_listener.local_addr().unwrap(),
            "mesh-probe-handoff",
            &a,
            &b_id,
            b.public_key(),
        );
        let (accepted_relay, initial) = tokio::join!(accept_relay, connect_relay);
        let remote_initial = accepted_relay.unwrap().1;
        let initial = initial.unwrap();

        let endpoint_a = peer_endpoint(&a, "127.0.0.1:0".parse().unwrap()).unwrap();
        let endpoint_b = peer_endpoint(&b, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (direct_tx, mut direct_rx) = mpsc::channel(1);
        let accept_direct = {
            let endpoint = endpoint_b.clone();
            let identity = Arc::clone(&b);
            let peer_id = a.device_id();
            let peer_key = a.public_key();
            tokio::spawn(async move {
                let channel = accept_peer(
                    &endpoint,
                    "mesh-probe-handoff",
                    &identity,
                    &peer_id,
                    peer_key,
                )
                .await
                .unwrap();
                direct_tx.send(channel).await.unwrap();
            })
        };
        let direct_candidate = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().unwrap(),
            "mesh-probe-handoff",
            &a,
            &b_id,
            b.public_key(),
        )
        .await
        .unwrap();
        let direct_remote = tokio::time::timeout(Duration::from_secs(2), direct_rx.recv())
            .await
            .unwrap()
            .unwrap();
        accept_direct.await.unwrap();
        let direct_remote = Arc::new(direct_remote);
        let (direct_packet_tx, mut direct_packet_rx) = mpsc::channel(1);
        let direct_responder = {
            let direct_remote = Arc::clone(&direct_remote);
            tokio::spawn(async move {
                while let Ok(packet) = direct_remote.recv_packet().await {
                    if !packet.is_empty() && direct_packet_tx.send(packet).await.is_err() {
                        break;
                    }
                }
            })
        };

        let candidate = Arc::new(Mutex::new(Some(direct_candidate)));
        let probe_started = Arc::new(tokio::sync::Notify::new());
        let probe: PeerConnector = {
            let candidate = Arc::clone(&candidate);
            let probe_started = Arc::clone(&probe_started);
            Arc::new(move |_| -> PeerConnectFuture {
                let candidate = Arc::clone(&candidate);
                let probe_started = Arc::clone(&probe_started);
                Box::pin(async move {
                    probe_started.notify_one();
                    let candidate = candidate.lock().await.take().ok_or_else(|| {
                        IdentityError::Transport("direct probe candidate already consumed".into())
                    })?;
                    candidate.probe_health(3, Duration::from_secs(2)).await?;
                    // Model the remote endpoint finishing its validated direct
                    // probe just after it closes its old reliable channel.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    Ok(candidate)
                })
            })
        };
        let reconnect_attempts = Arc::new(AtomicUsize::new(0));
        let connector: PeerConnector = {
            let reconnect_attempts = Arc::clone(&reconnect_attempts);
            Arc::new(move |_| -> PeerConnectFuture {
                let reconnect_attempts = Arc::clone(&reconnect_attempts);
                Box::pin(async move {
                    reconnect_attempts.fetch_add(1, Ordering::SeqCst);
                    Err(IdentityError::Transport(
                        "unexpected reconnect after direct candidate was ready".into(),
                    ))
                })
            })
        };

        let local_ip = Ipv4Addr::new(10, 254, 250, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 250, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        let (inbound_tx, _inbound_rx) = mpsc::channel(4);
        let io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io = Arc::clone(&io);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial),
                    connector,
                    probe: Some(probe),
                    probe_cooldown: Duration::from_millis(10),
                    relay_standby: false,
                }],
            )
            .await
        });
        let stop_status_watcher = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let offline_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let status_watcher = {
            let stop = Arc::clone(&stop_status_watcher);
            let offline_seen = Arc::clone(&offline_seen);
            tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    if crate::status::snapshot()
                        .into_iter()
                        .any(|status| status.peer == peer_ip.to_string() && !status.online)
                    {
                        offline_seen.store(true, Ordering::SeqCst);
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                offline_seen.load(Ordering::SeqCst)
            })
        };

        tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
            .await
            .expect("direct recovery probe did not start");
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(remote_initial);

        let direct_status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(status) = crate::status::snapshot().into_iter().find(|status| {
                    status.peer == peer_ip.to_string()
                        && status.online
                        && status.active_path == "QUIC/UDP"
                }) {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .ok();

        if direct_status.is_some() {
            outbound_tx
                .send(packet(local_ip, peer_ip, 28))
                .await
                .unwrap();
        }
        let delivered = if direct_status.is_some() {
            tokio::time::timeout(Duration::from_secs(2), direct_packet_rx.recv())
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let attempts = reconnect_attempts.load(Ordering::SeqCst);
        stop_status_watcher.store(true, Ordering::SeqCst);
        let offline_was_reported = status_watcher.await.unwrap();

        pump.abort();
        direct_responder.abort();
        drop(direct_remote);
        if let Some(candidate) = candidate.lock().await.take() {
            candidate.close_async().await;
        }
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();

        assert!(
            direct_status.is_none(),
            "do not promote without a live coordination path"
        );
        assert!(
            attempts > 0,
            "resume reliable reconnect after coordination path closes"
        );
        assert!(
            offline_was_reported,
            "report offline while no safe path is active"
        );
        assert!(
            delivered.is_none(),
            "candidate data is not forwarded before safe promotion"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root privileges, iproute2, and network namespaces"]
    async fn privileged_linux_veth_mesh_promotes_reliable_session_to_direct_udp() {
        async fn tcp_pair(a: Arc<Identity>, b: Arc<Identity>) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let peer_id = b.device_id();
            let accept = accept_tcp_peer_any(&listener, "veth-mesh-promotion", &b, &allowed);
            let connect =
                connect_tcp_peer(address, "veth-mesh-promotion", &a, &peer_id, b.public_key());
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let (link, local_address, remote_address) = TestVethPair::create();
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-veth-promotion-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Arc::new(Identity::load_or_create_at(temp.join("a/key")).unwrap());
        let b = Arc::new(Identity::load_or_create_at(temp.join("b/key")).unwrap());
        let (initial, remote_initial) = tcp_pair(Arc::clone(&a), Arc::clone(&b)).await;
        let remote_initial = Arc::new(remote_initial);
        let remote_initial_reader_channel = Arc::clone(&remote_initial);
        let remote_initial_reader = tokio::spawn(async move {
            while remote_initial_reader_channel.recv_packet().await.is_ok() {}
        });
        let endpoint_a =
            peer_endpoint_in_namespace(&a, local_address, &link.left_namespace).unwrap();
        let endpoint_b =
            peer_endpoint_in_namespace(&b, remote_address, &link.right_namespace).unwrap();
        let local_endpoint_addr = endpoint_a.local_addr().unwrap();
        let remote_endpoint_addr = endpoint_b.local_addr().unwrap();
        assert_eq!(local_endpoint_addr.ip(), local_address.ip());
        assert_eq!(remote_endpoint_addr.ip(), remote_address.ip());
        let route = TestVethPair::run_in_namespace(
            &link.left_namespace,
            "ip",
            &[
                "route",
                "get",
                &remote_endpoint_addr.ip().to_string(),
                "from",
                &local_endpoint_addr.ip().to_string(),
            ],
        );
        assert!(
            route.status.success()
                && String::from_utf8_lossy(&route.stdout).contains(&format!("dev {}", link.left)),
            "direct candidate must route over the left veth: {}",
            String::from_utf8_lossy(&route.stdout)
        );

        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        let server_endpoint = endpoint_b.clone();
        let server_identity = Arc::clone(&b);
        let a_id = a.device_id();
        let a_key = a.public_key();
        let server_task = tokio::spawn(async move {
            let channel = Arc::new(
                accept_peer(
                    &server_endpoint,
                    "veth-mesh-promotion",
                    &server_identity,
                    &a_id,
                    a_key,
                )
                .await
                .unwrap(),
            );
            accepted_tx.send(Arc::clone(&channel)).await.unwrap();
            for _ in 0..3 {
                channel.recv_packet().await.unwrap();
            }
        });
        let reconnect: PeerConnector = Arc::new(|_| -> PeerConnectFuture {
            Box::pin(async {
                Err(IdentityError::Transport(
                    "reconnect path should not run during promotion".to_owned(),
                ))
            })
        });
        let probe_endpoint = endpoint_a.clone();
        let probe_identity = Arc::clone(&a);
        let peer_id = b.device_id();
        let peer_key = b.public_key();
        let probe: PeerConnector = Arc::new(move |_| -> PeerConnectFuture {
            let endpoint = probe_endpoint.clone();
            let identity = Arc::clone(&probe_identity);
            let expected_peer_id = peer_id.clone();
            Box::pin(async move {
                let candidate = connect_peer(
                    &endpoint,
                    remote_endpoint_addr,
                    "veth-mesh-promotion",
                    &identity,
                    &expected_peer_id,
                    peer_key,
                )
                .await?;
                let rtt = candidate.probe_health(3, Duration::from_secs(2)).await?;
                if rtt > Duration::from_millis(350) {
                    return Err(IdentityError::Transport(
                        "direct probe RTT exceeded threshold".to_owned(),
                    ));
                }
                Ok(candidate)
            })
        });

        let local_ip = Ipv4Addr::new(10, 254, 250, 1);
        let peer_ip = Ipv4Addr::new(10, 254, 250, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(2);
        let packet_io = Arc::new(MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1500,
        });
        let pump_io = Arc::clone(&packet_io);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_reconnecting(
                &*pump_io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: Arc::new(initial),
                    connector: reconnect,
                    probe: Some(probe),
                    probe_cooldown: Duration::from_millis(25),
                    relay_standby: false,
                }],
            )
            .await
        });

        let remote = tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
            .await
            .expect("direct UDP candidate was not accepted")
            .expect("direct UDP accept task stopped");
        assert_eq!(remote.transport_name(), "QUIC/UDP");
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("direct UDP health probes did not complete")
            .expect("join direct UDP accept task");
        tokio::time::timeout(Duration::from_secs(2), async {
            while remote.health_probe_requests_received() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("remote direct candidate completed its local health probes");
        assert!(
            remote_initial
                .negotiate_direct_path_promotion(&remote, Duration::from_secs(3))
                .await,
            "remote peer coordinates promotion over the reliable channel"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .expect("queue overlay packet after UDP promotion");
        let delivered = tokio::time::timeout(Duration::from_secs(3), remote.recv_packet())
            .await
            .expect("overlay packet did not use promoted UDP channel")
            .expect("receive overlay packet over promoted UDP channel");
        assert_eq!(delivered, packet(local_ip, peer_ip, 28));

        pump.abort();
        remote.close_async().await;
        remote_initial_reader.abort();
        remote_initial.close_async().await;
        endpoint_a.close(0_u32.into(), b"veth promotion test complete");
        endpoint_b.close(0_u32.into(), b"veth promotion test complete");
        drop(link);
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn packet_pump_forwards_both_directions_and_stops_on_disconnect() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-pump-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_a = peer_endpoint(&a, addr_a).expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, addr_a).expect("endpoint B");
        let a_ip = Ipv4Addr::new(10, 77, 0, 2);
        let b_ip = Ipv4Addr::new(10, 77, 0, 3);
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let accept =
            tokio::spawn(
                async move { accept_peer(&server_endpoint, "office", &b, &a_id, a_key).await },
            );
        let channel_a = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().expect("endpoint B address"),
            "office",
            &a,
            &b_id,
            b_key,
        )
        .await
        .expect("connect peer");
        let channel_b = accept.await.expect("accept task").expect("accept peer");

        let (a_out_tx, a_out_rx) = mpsc::channel(2);
        let (a_in_tx, mut a_in_rx) = mpsc::channel(2);
        let (b_out_tx, b_out_rx) = mpsc::channel(2);
        let (b_in_tx, mut b_in_rx) = mpsc::channel(2);
        let io_a = MockPacketIo {
            outbound: Mutex::new(a_out_rx),
            inbound: a_in_tx,
            local_ipv4: a_ip,
            local_ipv6: None,
            mtu: 1150,
        };
        let io_b = MockPacketIo {
            outbound: Mutex::new(b_out_rx),
            inbound: b_in_tx,
            local_ipv4: b_ip,
            local_ipv6: None,
            mtu: 1150,
        };
        let pump_a =
            tokio::spawn(async move { pump_peer_packets(&io_a, &channel_a, b_ip, None).await });
        let pump_b =
            tokio::spawn(async move { pump_peer_packets(&io_b, &channel_b, a_ip, None).await });

        a_out_tx
            .send(packet(b_ip, b_ip, 28))
            .await
            .expect("inject invalid source packet");
        let packet_a = packet(a_ip, b_ip, 28);
        a_out_tx
            .send(packet_a.clone())
            .await
            .expect("inject A packet");
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), b_in_rx.recv())
                .await
                .expect("B receive timeout")
                .expect("B received packet"),
            packet_a
        );
        let packet_b = packet(b_ip, a_ip, 28);
        b_out_tx
            .send(packet_b.clone())
            .await
            .expect("inject B packet");
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), a_in_rx.recv())
                .await
                .expect("A receive timeout")
                .expect("A received packet"),
            packet_b
        );
        let statuses = crate::status::snapshot();
        let status_a = statuses
            .iter()
            .find(|status| status.peer == format!("peer@{b_ip}"))
            .expect("peer A status exists");
        assert_eq!(status_a.packets_sent_total, 1);
        assert_eq!(status_a.packets_received_total, 1);
        let status_b = statuses
            .iter()
            .find(|status| status.peer == format!("peer@{a_ip}"))
            .expect("peer B status exists");
        assert_eq!(status_b.packets_sent_total, 1);
        assert_eq!(status_b.packets_received_total, 1);

        endpoint_a.close(0_u32.into(), b"test disconnect");
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), pump_a)
            .await
            .expect("packet pump exits after disconnect")
            .expect("pump task joins");
        assert!(result.is_err());
        pump_b.abort();
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn mesh_routes_by_destination_drops_unknown_and_isolates_peer_disconnect() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-mesh-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let c = Identity::load_or_create_at(temp.join("c/device.key")).expect("identity C");
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_a = peer_endpoint(&a, bind).expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, bind).expect("endpoint B");
        let endpoint_c = peer_endpoint(&c, bind).expect("endpoint C");
        let b_id = b.device_id();
        let b_key = b.public_key();
        let c_id = c.device_id();
        let c_key = c.public_key();
        let a_id = a.device_id();
        let a_key = a.public_key();
        let endpoint_b_accept = endpoint_b.clone();
        let accept_b =
            tokio::spawn(
                async move { accept_peer(&endpoint_b_accept, "mesh", &b, &a_id, a_key).await },
            );
        let a_id = a.device_id();
        let a_key = a.public_key();
        let endpoint_c_accept = endpoint_c.clone();
        let accept_c =
            tokio::spawn(
                async move { accept_peer(&endpoint_c_accept, "mesh", &c, &a_id, a_key).await },
            );
        let channel_b = connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().expect("B address"),
            "mesh",
            &a,
            &b_id,
            b_key,
        )
        .await
        .expect("connect B");
        let remote_b = accept_b.await.expect("B task").expect("accept B");
        let channel_c = connect_peer(
            &endpoint_a,
            endpoint_c.local_addr().expect("C address"),
            "mesh",
            &a,
            &c_id,
            c_key,
        )
        .await
        .expect("connect C");
        let remote_c = accept_c.await.expect("C task").expect("accept C");

        let a_ip = Ipv4Addr::new(10, 88, 0, 2);
        let b_ip = Ipv4Addr::new(10, 88, 0, 3);
        let c_ip = Ipv4Addr::new(10, 88, 0, 4);
        let a_ipv6: Ipv6Addr = "fd88::2".parse().unwrap();
        let b_ipv6: Ipv6Addr = "fd88::3".parse().unwrap();
        let c_ipv6: Ipv6Addr = "fd88::4".parse().unwrap();
        let (outbound_tx, outbound_rx) = mpsc::channel(8);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(8);
        let io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: a_ip,
            local_ipv6: Some(a_ipv6),
            mtu: 1150,
        };
        let pump = tokio::spawn(async move {
            pump_mesh(
                &io,
                vec![
                    (
                        b_ip,
                        Some(b_ipv6),
                        Arc::new(channel_b),
                        None,
                        None,
                        Duration::from_secs(3600),
                        false,
                    ),
                    (
                        c_ip,
                        Some(c_ipv6),
                        Arc::new(channel_c),
                        None,
                        None,
                        Duration::from_secs(3600),
                        false,
                    ),
                ],
                None,
            )
            .await
        });

        outbound_tx
            .send(packet(b_ip, b_ip, 28))
            .await
            .expect("inject invalid source packet");
        let to_b = packet(a_ip, b_ip, 28);
        outbound_tx
            .send(to_b.clone())
            .await
            .expect("inject B packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), remote_b.recv_packet())
                .await
                .expect("B packet timeout")
                .expect("receive B packet"),
            to_b
        );

        let to_b_ipv6 = ipv6_packet(a_ipv6, b_ipv6, 8);
        outbound_tx
            .send(to_b_ipv6.clone())
            .await
            .expect("inject B IPv6 packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), remote_b.recv_packet())
                .await
                .expect("B IPv6 packet timeout")
                .expect("receive B IPv6 packet"),
            to_b_ipv6
        );
        let inbound_ipv6 = ipv6_packet(b_ipv6, a_ipv6, 8);
        remote_b
            .send_packet(&inbound_ipv6)
            .await
            .expect("send inbound IPv6");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv())
                .await
                .expect("inbound IPv6 TUN write timeout")
                .expect("inbound IPv6 packet"),
            inbound_ipv6
        );

        outbound_tx
            .send(packet(a_ip, Ipv4Addr::new(10, 88, 0, 99), 28))
            .await
            .expect("inject unknown packet");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), remote_c.recv_packet())
                .await
                .is_err()
        );

        endpoint_b.close(0_u32.into(), b"mesh peer disconnected");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let to_c = packet(a_ip, c_ip, 28);
        outbound_tx
            .send(to_c.clone())
            .await
            .expect("inject C packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), remote_c.recv_packet())
                .await
                .expect("C packet timeout")
                .expect("receive C packet"),
            to_c
        );

        let to_c_ipv6 = ipv6_packet(a_ipv6, c_ipv6, 8);
        outbound_tx
            .send(to_c_ipv6.clone())
            .await
            .expect("inject C IPv6 packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), remote_c.recv_packet())
                .await
                .expect("C IPv6 packet timeout")
                .expect("receive C IPv6 packet"),
            to_c_ipv6
        );

        endpoint_a.close(0_u32.into(), b"mesh test complete");
        endpoint_c.close(0_u32.into(), b"mesh test complete");
        let result = tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("mesh stops when all peers disconnect")
            .expect("mesh task joins");
        assert!(matches!(result, Err(PeerTunnelError::NoPeers)));
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn dynamic_mesh_adds_and_removes_peers_without_restarting_packet_pump() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-dynamic-{}", uuid::Uuid::new_v4()));
        let identity = Arc::new(Identity::load_or_create_at(temp.join("a/device.key")).unwrap());
        let remote_identity =
            Arc::new(Identity::load_or_create_at(temp.join("b/device.key")).unwrap());
        let endpoint_a = peer_endpoint(
            &identity,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        let endpoint_b = peer_endpoint(
            &remote_identity,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        let remote_id = identity.device_id();
        let remote_key = identity.public_key();
        let accept_endpoint = endpoint_b.clone();
        let accept_identity = Arc::clone(&remote_identity);
        let accept = tokio::spawn(async move {
            crate::accept_peer(
                &accept_endpoint,
                "dynamic-mesh",
                &accept_identity,
                &remote_id,
                remote_key,
            )
            .await
        });
        let local_channel = crate::connect_peer(
            &endpoint_a,
            endpoint_b.local_addr().unwrap(),
            "dynamic-mesh",
            &identity,
            &remote_identity.device_id(),
            remote_identity.public_key(),
        )
        .await
        .unwrap();
        let remote_channel = accept.await.unwrap().unwrap();

        let local_ip = Ipv4Addr::new(10, 71, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 71, 0, 2);
        let (outbound_tx, outbound_rx) = mpsc::channel(2);
        let (inbound_tx, _inbound_rx) = mpsc::channel(2);
        let io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1150,
        };
        let (update_tx, update_rx) = mpsc::channel(2);
        let pump =
            tokio::spawn(async move { pump_peer_mesh_dynamic(&io, Vec::new(), update_rx).await });
        let connector: PeerConnector =
            Arc::new(|_| Box::pin(async { Err(IdentityError::UnauthorizedPeer) }));
        update_tx
            .send(MeshPeerUpdate::Add(ReconnectingPeer {
                address: peer_ip,
                ipv6_address: None,
                channel: Arc::new(local_channel),
                connector,
                probe: None,
                probe_cooldown: Duration::from_secs(3600),
                relay_standby: false,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        outbound_tx
            .send(packet(local_ip, peer_ip, 28))
            .await
            .unwrap();
        assert_eq!(remote_channel.recv_packet().await.unwrap().len(), 28);

        crate::status::update(
            peer_ip.to_string(),
            true,
            "QUIC/UDP",
            Some(12),
            5,
            1,
            Some("quality_threshold"),
        );
        update_tx
            .send(MeshPeerUpdate::Remove(peer_ip))
            .await
            .unwrap();
        drop(update_tx);
        let result = tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(PeerTunnelError::NoPeers)));
        let status = crate::status::snapshot()
            .into_iter()
            .find(|status| status.peer == peer_ip.to_string())
            .expect("removed mesh peer remains visible as offline");
        assert!(!status.online);
        assert_eq!(
            status.last_switch_reason.as_deref(),
            Some("quality_threshold")
        );
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn dynamic_mesh_remove_closes_tcp_peer_transport() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-dynamic-tcp-remove-{}",
            uuid::Uuid::new_v4()
        ));
        let identity = Arc::new(Identity::load_or_create_at(temp.join("a/device.key")).unwrap());
        let remote_identity =
            Arc::new(Identity::load_or_create_at(temp.join("b/device.key")).unwrap());
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let allowed = vec![(identity.device_id(), identity.public_key())];
        let peer_id = remote_identity.device_id();
        let accept =
            accept_tcp_peer_any(&listener, "dynamic-tcp-remove", &remote_identity, &allowed);
        let connect = connect_tcp_peer(
            address,
            "dynamic-tcp-remove",
            &identity,
            &peer_id,
            remote_identity.public_key(),
        );
        let (remote_channel, local_channel) = tokio::join!(accept, connect);
        let remote_channel = remote_channel.unwrap().1;
        let local_channel = Arc::new(local_channel.unwrap());

        let local_ip = Ipv4Addr::new(10, 72, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 72, 0, 2);
        let (_outbound_tx, outbound_rx) = mpsc::channel(1);
        let (inbound_tx, _inbound_rx) = mpsc::channel(1);
        let io = MockPacketIo {
            outbound: Mutex::new(outbound_rx),
            inbound: inbound_tx,
            local_ipv4: local_ip,
            local_ipv6: None,
            mtu: 1150,
        };
        let connector: PeerConnector =
            Arc::new(|_| Box::pin(async { Err(IdentityError::UnauthorizedPeer) }));
        let (update_tx, update_rx) = mpsc::channel(1);
        let pump = tokio::spawn(async move {
            pump_peer_mesh_dynamic(
                &io,
                vec![ReconnectingPeer {
                    address: peer_ip,
                    ipv6_address: None,
                    channel: local_channel,
                    connector,
                    probe: None,
                    probe_cooldown: Duration::from_secs(3600),
                    relay_standby: false,
                }],
                update_rx,
            )
            .await
        });
        update_tx
            .send(MeshPeerUpdate::Remove(peer_ip))
            .await
            .unwrap();
        drop(update_tx);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), pump)
                .await
                .unwrap()
                .unwrap(),
            Err(PeerTunnelError::NoPeers)
        ));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), remote_channel.recv_packet())
                .await
                .unwrap()
                .is_err()
        );
        fs::remove_dir_all(temp).unwrap();
    }
}

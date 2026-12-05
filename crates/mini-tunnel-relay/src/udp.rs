//! Bounded ticket-authorized UDP relay for opaque QUIC datagrams.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use mini_tunnel_protocol::{
    RelayTicketClaims, UDP_RELAY_DATA_HEADER_LEN, UDP_RELAY_MAX_DATAGRAM_LEN,
    UDP_RELAY_TICKET_EXPIRED, decode_udp_relay_datagram, relay_auth_signing_bytes,
    verify_relay_ticket,
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, watch},
};

const HELLO: &[u8; 8] = b"MTUHELLO";
const CHALLENGE: &[u8; 8] = b"MTUCHAL1";
const PROOF: &[u8; 8] = b"MTUPROOF";
const READY: &[u8; 8] = b"MTUREADY";
const MAX_TICKET_LENGTH: usize = 2048;
const MAX_PENDING: usize = 1024;
const MAX_SESSIONS: usize = 4096;
const MAX_USED_TICKETS: usize = 16_384;
const CHALLENGE_TTL: Duration = Duration::from_secs(5);
const PAIR_TIMEOUT: Duration = Duration::from_secs(35);
const MAX_TICKET_LIFETIME_MS: u64 = 120_000;
const MAX_SESSION_BYTES: u64 = 1024 * 1024 * 1024;
// UDP datagrams cannot be split, so even a low configured rate needs one maximum-size packet
// of initial capacity. Sustained forwarding still converges to the configured byte rate.
const UDP_RATE_MIN_BURST_BYTES: u64 = UDP_RELAY_MAX_DATAGRAM_LEN as u64;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_UDP_PACKET: usize = 64 * 1024;
const MAX_AUTH_RATE_SOURCES: usize = 4096;
const AUTH_RATE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const AUTH_RATE_BURST: u32 = 20;
const AUTH_RATE_PER_SECOND: u32 = 10;
const AUTH_RATE_TOKEN_MILLI: u32 = 1000;
const STATE_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct UdpRelayConfig {
    pub ticket_key: [u8; 32],
    pub previous_ticket_key: Option<[u8; 32]>,
    pub max_sessions: usize,
    pub max_pending: usize,
    pub auth_burst: u32,
    pub auth_per_second: u32,
    pub max_session_bytes_per_second: Option<NonZeroU64>,
    pub max_network_bytes_per_second: Option<NonZeroU64>,
    pub max_device_bytes_per_second: Option<NonZeroU64>,
}

impl UdpRelayConfig {
    #[must_use]
    pub fn new(ticket_key: [u8; 32]) -> Self {
        Self {
            ticket_key,
            previous_ticket_key: None,
            max_sessions: MAX_SESSIONS,
            max_pending: MAX_PENDING,
            auth_burst: AUTH_RATE_BURST,
            auth_per_second: AUTH_RATE_PER_SECOND,
            max_session_bytes_per_second: None,
            max_network_bytes_per_second: None,
            max_device_bytes_per_second: None,
        }
    }

    #[must_use]
    pub fn with_previous_ticket_key(mut self, key: [u8; 32]) -> Self {
        if key != self.ticket_key {
            self.previous_ticket_key = Some(key);
        }
        self
    }

    #[must_use]
    pub fn with_auth_rate(mut self, burst: u32, per_second: u32) -> Self {
        self.auth_burst = burst.clamp(1, 1_000_000);
        self.auth_per_second = per_second.clamp(1, 1_000_000);
        self
    }

    #[must_use]
    pub fn with_max_session_bytes_per_second(mut self, rate: NonZeroU64) -> Self {
        self.max_session_bytes_per_second = Some(rate);
        self
    }

    #[must_use]
    pub fn with_max_network_bytes_per_second(mut self, rate: NonZeroU64) -> Self {
        self.max_network_bytes_per_second = Some(rate);
        self
    }

    #[must_use]
    pub fn with_max_device_bytes_per_second(mut self, rate: NonZeroU64) -> Self {
        self.max_device_bytes_per_second = Some(rate);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpRelayStats {
    pub active_sessions: usize,
    pub pending_authentications: usize,
    pub forwarded_datagrams_total: u64,
    pub dropped_datagrams_total: u64,
    pub auth_rate_limited_total: u64,
    pub malformed_datagrams_total: u64,
    pub authentication_rejections_total: u64,
    pub invalid_tickets_total: u64,
    pub invalid_ticket_payloads_total: u64,
    pub expired_tickets_total: u64,
    pub excessive_lifetime_tickets_total: u64,
    pub invalid_proofs_total: u64,
    pub stale_challenges_total: u64,
    pub replay_conflicts_total: u64,
    pub session_rejections_total: u64,
    pub capacity_rejections_total: u64,
    pub send_errors_total: u64,
    pub rate_limited_datagrams_total: u64,
    pub rate_limited_bytes_total: u64,
}

#[derive(Clone)]
pub struct UdpRelayServer {
    inner: Arc<Inner>,
}

struct Inner {
    config: UdpRelayConfig,
    state: Mutex<State>,
    forwarded: AtomicU64,
    dropped: AtomicU64,
    auth_rate_limited: AtomicU64,
    malformed: AtomicU64,
    authentication_rejected: AtomicU64,
    invalid_tickets: AtomicU64,
    invalid_ticket_payloads: AtomicU64,
    expired_tickets: AtomicU64,
    excessive_lifetime_tickets: AtomicU64,
    invalid_proofs: AtomicU64,
    stale_challenges: AtomicU64,
    replay_conflicts: AtomicU64,
    session_rejected: AtomicU64,
    capacity_rejected: AtomicU64,
    send_errors: AtomicU64,
    rate_limited_datagrams: AtomicU64,
    rate_limited_bytes: AtomicU64,
    shutdown: watch::Sender<bool>,
}

#[derive(Clone, Copy)]
enum DropReason {
    Malformed,
    Authentication(AuthenticationRejection),
    Session,
    Capacity,
}

#[derive(Clone, Copy)]
enum AuthenticationRejection {
    InvalidTicket,
    ExpiredTicket,
    ExcessiveLifetimeTicket,
    InvalidProof,
    StaleChallenge,
    ReplayConflict,
}

#[derive(Default)]
struct State {
    pending: HashMap<SocketAddr, Pending>,
    used_tickets: HashMap<[u8; 16], u64>,
    accepted_proofs: HashMap<[u8; 16], AcceptedProof>,
    sessions: HashMap<[u8; 16], Session>,
    auth_rate_limits: HashMap<IpAddr, AuthRateLimit>,
    overflow_auth_rate_limit: Option<AuthRateLimit>,
    bandwidth_buckets: HashMap<BandwidthScope, ByteRateBucket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BandwidthScope {
    Network(Arc<str>),
    Device(Arc<str>, Arc<str>),
}

#[derive(Clone)]
struct ByteRateBucket {
    rate: NonZeroU64,
    tokens: u64,
    last_refill: tokio::time::Instant,
    remainder: u128,
}

impl ByteRateBucket {
    fn new(rate: NonZeroU64, now: tokio::time::Instant) -> Self {
        Self {
            rate,
            tokens: rate.get().clamp(UDP_RATE_MIN_BURST_BYTES, 64 * 1024),
            last_refill: now,
            remainder: 0,
        }
    }

    fn allows(&mut self, now: tokio::time::Instant, bytes: u64) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_nanos();
        let scaled = elapsed
            .saturating_mul(u128::from(self.rate.get()))
            .saturating_add(self.remainder);
        let burst = self.rate.get().clamp(UDP_RATE_MIN_BURST_BYTES, 64 * 1024);
        let refill = u64::try_from(scaled / 1_000_000_000).unwrap_or(u64::MAX);
        self.remainder = scaled % 1_000_000_000;
        self.tokens = self.tokens.saturating_add(refill).min(burst);
        if self.tokens == burst {
            self.remainder = 0;
        }
        self.last_refill = now;
        if bytes > self.tokens {
            return false;
        }
        self.tokens -= bytes;
        true
    }
}

fn prune_expired_state(state: &mut State, now: tokio::time::Instant, now_ms: u64) {
    state.sessions.retain(|_, session| {
        if session.endpoints.iter().all(Option::is_some) {
            now.saturating_duration_since(session.last_activity) < SESSION_IDLE_TIMEOUT
                && session.bytes_forwarded < MAX_SESSION_BYTES
        } else {
            session.expires_at_ms > now_ms
                && now.saturating_duration_since(session.created_at) < PAIR_TIMEOUT
        }
    });
    let live_scopes: std::collections::HashSet<_> = state
        .sessions
        .values()
        .flat_map(|session| session.bandwidth_scopes.iter().cloned())
        .collect();
    state
        .bandwidth_buckets
        .retain(|scope, _| live_scopes.contains(scope));
    state.pending.retain(|_, pending| pending.expires_at > now);
    state
        .used_tickets
        .retain(|_, expires_at_ms| *expires_at_ms > now_ms);
    state
        .accepted_proofs
        .retain(|_, proof| proof.expires_at_ms > now_ms);
    state.auth_rate_limits.retain(|_, bucket| {
        now.saturating_duration_since(bucket.last_seen) < AUTH_RATE_IDLE_TIMEOUT
    });
    if state
        .overflow_auth_rate_limit
        .as_ref()
        .is_some_and(|bucket| {
            now.saturating_duration_since(bucket.last_seen) >= AUTH_RATE_IDLE_TIMEOUT
        })
    {
        state.overflow_auth_rate_limit = None;
    }
}

#[derive(Clone)]
struct Pending {
    claims: RelayTicketClaims,
    public_key: [u8; 32],
    challenge: [u8; 32],
    expires_at: tokio::time::Instant,
}

struct AcceptedProof {
    expires_at_ms: u64,
    packet: Vec<u8>,
}

enum AcceptedProofRetry {
    NotAccepted,
    WaitingForPeer,
    Ready,
    Rejected(DropReason),
}

fn accepted_proof_retry(
    state: &State,
    ticket_id: &[u8; 16],
    packet: &[u8],
    claims: &RelayTicketClaims,
    source: SocketAddr,
) -> AcceptedProofRetry {
    let Some(existing) = state.accepted_proofs.get(ticket_id) else {
        return AcceptedProofRetry::NotAccepted;
    };
    if existing.packet.as_slice() != packet {
        return AcceptedProofRetry::Rejected(DropReason::Authentication(
            AuthenticationRejection::ReplayConflict,
        ));
    }
    let source_index = if claims.source_device_id < claims.target_device_id {
        0
    } else {
        1
    };
    let paired = state
        .sessions
        .get(&claims.session_id)
        .is_some_and(|session| {
            session.endpoints.iter().all(Option::is_some)
                && session.endpoints.contains(&Some(source))
        });
    let waiting_for_peer = state
        .sessions
        .get(&claims.session_id)
        .is_some_and(|session| {
            session.endpoints[source_index] == Some(source)
                && session.endpoints[1 - source_index].is_none()
        });
    if waiting_for_peer {
        AcceptedProofRetry::WaitingForPeer
    } else if paired {
        AcceptedProofRetry::Ready
    } else {
        AcceptedProofRetry::Rejected(DropReason::Session)
    }
}

struct AuthRateLimit {
    tokens_milli: u32,
    last_refill: tokio::time::Instant,
    last_seen: tokio::time::Instant,
}

#[derive(Clone)]
struct Session {
    expires_at_ms: u64,
    created_at: tokio::time::Instant,
    last_activity: tokio::time::Instant,
    bytes_forwarded: u64,
    endpoints: [Option<SocketAddr>; 2],
    bandwidth_scopes: [BandwidthScope; 3],
    session_bucket: Option<ByteRateBucket>,
}

#[cfg(test)]
fn empty_bandwidth_scopes() -> [BandwidthScope; 3] {
    let empty: Arc<str> = Arc::from("");
    [
        BandwidthScope::Network(Arc::clone(&empty)),
        BandwidthScope::Device(Arc::clone(&empty), Arc::clone(&empty)),
        BandwidthScope::Device(Arc::clone(&empty), empty),
    ]
}

impl UdpRelayServer {
    #[must_use]
    pub fn new(config: UdpRelayConfig) -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                config,
                state: Mutex::new(State::default()),
                forwarded: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                auth_rate_limited: AtomicU64::new(0),
                malformed: AtomicU64::new(0),
                authentication_rejected: AtomicU64::new(0),
                invalid_tickets: AtomicU64::new(0),
                invalid_ticket_payloads: AtomicU64::new(0),
                expired_tickets: AtomicU64::new(0),
                excessive_lifetime_tickets: AtomicU64::new(0),
                invalid_proofs: AtomicU64::new(0),
                stale_challenges: AtomicU64::new(0),
                replay_conflicts: AtomicU64::new(0),
                session_rejected: AtomicU64::new(0),
                capacity_rejected: AtomicU64::new(0),
                send_errors: AtomicU64::new(0),
                rate_limited_datagrams: AtomicU64::new(0),
                rate_limited_bytes: AtomicU64::new(0),
                shutdown,
            }),
        }
    }

    pub async fn stats(&self) -> UdpRelayStats {
        let mut state = self.inner.state.lock().await;
        prune_expired_state(
            &mut state,
            tokio::time::Instant::now(),
            unix_time_ms().unwrap_or(0),
        );
        UdpRelayStats {
            active_sessions: state.sessions.len(),
            pending_authentications: state.pending.len(),
            forwarded_datagrams_total: self.inner.forwarded.load(Ordering::Relaxed),
            dropped_datagrams_total: self.inner.dropped.load(Ordering::Relaxed),
            auth_rate_limited_total: self.inner.auth_rate_limited.load(Ordering::Relaxed),
            malformed_datagrams_total: self.inner.malformed.load(Ordering::Relaxed),
            authentication_rejections_total: self
                .inner
                .authentication_rejected
                .load(Ordering::Relaxed),
            invalid_tickets_total: self.inner.invalid_tickets.load(Ordering::Relaxed),
            invalid_ticket_payloads_total: self
                .inner
                .invalid_ticket_payloads
                .load(Ordering::Relaxed),
            expired_tickets_total: self.inner.expired_tickets.load(Ordering::Relaxed),
            excessive_lifetime_tickets_total: self
                .inner
                .excessive_lifetime_tickets
                .load(Ordering::Relaxed),
            invalid_proofs_total: self.inner.invalid_proofs.load(Ordering::Relaxed),
            stale_challenges_total: self.inner.stale_challenges.load(Ordering::Relaxed),
            replay_conflicts_total: self.inner.replay_conflicts.load(Ordering::Relaxed),
            session_rejections_total: self.inner.session_rejected.load(Ordering::Relaxed),
            capacity_rejections_total: self.inner.capacity_rejected.load(Ordering::Relaxed),
            send_errors_total: self.inner.send_errors.load(Ordering::Relaxed),
            rate_limited_datagrams_total: self.inner.rate_limited_datagrams.load(Ordering::Relaxed),
            rate_limited_bytes_total: self.inner.rate_limited_bytes.load(Ordering::Relaxed),
        }
    }

    async fn try_send_to<F>(&self, destination: SocketAddr, send: F) -> bool
    where
        F: Future<Output = io::Result<usize>>,
    {
        match send.await {
            Ok(_) => true,
            Err(error) => {
                self.inner.send_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%destination, %error, "UDP relay send failed; dropping packet and keeping listener active");
                false
            }
        }
    }

    async fn reject_expired_ticket(&self, socket: &UdpSocket, source: SocketAddr) -> bool {
        self.reject(DropReason::Authentication(
            AuthenticationRejection::ExpiredTicket,
        ));
        let _ = self
            .try_send_to(source, socket.send_to(UDP_RELAY_TICKET_EXPIRED, source))
            .await;
        false
    }

    async fn send_ready(
        &self,
        socket: &UdpSocket,
        destination: SocketAddr,
        session_id: [u8; 16],
    ) -> bool {
        let mut response = Vec::with_capacity(24);
        response.extend_from_slice(READY);
        response.extend_from_slice(&session_id);
        self.try_send_to(destination, socket.send_to(&response, destination))
            .await
    }

    /// Serve a bound UDP socket until shutdown. Malformed and unauthorized packets are dropped.
    pub async fn run(&self, socket: UdpSocket) -> io::Result<()> {
        self.run_with_maintenance_interval(socket, STATE_MAINTENANCE_INTERVAL)
            .await
    }

    async fn run_with_maintenance_interval(
        &self,
        socket: UdpSocket,
        maintenance_interval: Duration,
    ) -> io::Result<()> {
        let mut shutdown = self.inner.shutdown.subscribe();
        let mut buffer = vec![0; MAX_UDP_PACKET];
        let first_maintenance = tokio::time::Instant::now() + maintenance_interval;
        let mut maintenance = tokio::time::interval_at(first_maintenance, maintenance_interval);
        maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let (length, source) = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { return Ok(()); }
                    continue;
                }
                _ = maintenance.tick() => {
                    self.prune_expired_state().await;
                    continue;
                }
                received = socket.recv_from(&mut buffer) => received?,
            };
            if !self
                .handle_packet(&socket, source, &buffer[..length])
                .await?
            {
                self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
    }

    async fn prune_expired_state(&self) {
        let mut state = self.inner.state.lock().await;
        prune_expired_state(
            &mut state,
            tokio::time::Instant::now(),
            unix_time_ms().unwrap_or(0),
        );
    }

    async fn handle_packet(
        &self,
        socket: &UdpSocket,
        source: SocketAddr,
        packet: &[u8],
    ) -> io::Result<bool> {
        if packet.starts_with(HELLO) {
            if !self.admit_auth_attempt(source.ip()).await {
                return Ok(false);
            }
            return self.handle_hello(socket, source, packet).await;
        }
        if packet.starts_with(PROOF) {
            if !self.admit_auth_attempt(source.ip()).await {
                return Ok(false);
            }
            return self.handle_proof(socket, source, packet).await;
        }
        let Ok((session_id, _)) = decode_udp_relay_datagram(packet) else {
            return Ok(self.reject(DropReason::Malformed));
        };
        let (target, rate_limited) = {
            let mut state = self.inner.state.lock().await;
            let now = tokio::time::Instant::now();
            let stale = state.sessions.get(&session_id).is_some_and(|session| {
                if session.endpoints.iter().all(Option::is_some) {
                    now.duration_since(session.last_activity) >= SESSION_IDLE_TIMEOUT
                        || session.bytes_forwarded >= MAX_SESSION_BYTES
                } else {
                    unix_time_ms().unwrap_or(0) >= session.expires_at_ms
                        || now.duration_since(session.created_at) >= PAIR_TIMEOUT
                }
            });
            if stale {
                state.sessions.remove(&session_id);
                (None, false)
            } else if let Some(session) = state.sessions.get(&session_id) {
                let target = if session.endpoints[0] == Some(source) {
                    session.endpoints[1]
                } else if session.endpoints[1] == Some(source) {
                    session.endpoints[0]
                } else {
                    None
                };
                if let Some(target) = target {
                    let bytes = packet.len() as u64;
                    let mut session_bucket = session.session_bucket.clone();
                    let mut updates: [Option<(BandwidthScope, ByteRateBucket)>; 3] =
                        std::array::from_fn(|_| None);
                    let mut allowed = session_bucket
                        .as_mut()
                        .is_none_or(|bucket| bucket.allows(now, bytes));
                    for (index, scope) in session.bandwidth_scopes.iter().enumerate() {
                        let rate = match scope {
                            BandwidthScope::Network(_) => {
                                self.inner.config.max_network_bytes_per_second
                            }
                            BandwidthScope::Device(_, _) => {
                                self.inner.config.max_device_bytes_per_second
                            }
                        };
                        if let Some(rate) = rate {
                            let mut bucket = state
                                .bandwidth_buckets
                                .get(scope)
                                .cloned()
                                .unwrap_or_else(|| ByteRateBucket::new(rate, now));
                            allowed &= bucket.allows(now, bytes);
                            updates[index] = Some((scope.clone(), bucket));
                        }
                    }
                    if allowed {
                        if let Some(session) = state.sessions.get_mut(&session_id) {
                            session.session_bucket = session_bucket;
                            session.last_activity = now;
                            session.bytes_forwarded = session.bytes_forwarded.saturating_add(bytes);
                        }
                        for (scope, bucket) in updates.into_iter().flatten() {
                            state.bandwidth_buckets.insert(scope, bucket);
                        }
                        (Some(target), false)
                    } else {
                        (None, true)
                    }
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            }
        };
        if rate_limited {
            self.inner
                .rate_limited_datagrams
                .fetch_add(1, Ordering::Relaxed);
            self.inner
                .rate_limited_bytes
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
            return Ok(false);
        }
        let Some(target) = target else {
            return Ok(self.reject(DropReason::Session));
        };
        if !self
            .try_send_to(target, socket.send_to(packet, target))
            .await
        {
            return Ok(false);
        }
        self.inner.forwarded.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    fn reject(&self, reason: DropReason) -> bool {
        let counter = match reason {
            DropReason::Malformed => &self.inner.malformed,
            DropReason::Authentication(authentication_reason) => {
                self.inner
                    .authentication_rejected
                    .fetch_add(1, Ordering::Relaxed);
                let counter = match authentication_reason {
                    AuthenticationRejection::InvalidTicket => {
                        self.inner
                            .invalid_ticket_payloads
                            .fetch_add(1, Ordering::Relaxed);
                        &self.inner.invalid_tickets
                    }
                    AuthenticationRejection::ExpiredTicket => {
                        self.inner.expired_tickets.fetch_add(1, Ordering::Relaxed);
                        &self.inner.invalid_tickets
                    }
                    AuthenticationRejection::ExcessiveLifetimeTicket => {
                        self.inner
                            .excessive_lifetime_tickets
                            .fetch_add(1, Ordering::Relaxed);
                        &self.inner.invalid_tickets
                    }
                    AuthenticationRejection::InvalidProof => &self.inner.invalid_proofs,
                    AuthenticationRejection::StaleChallenge => &self.inner.stale_challenges,
                    AuthenticationRejection::ReplayConflict => &self.inner.replay_conflicts,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            DropReason::Session => &self.inner.session_rejected,
            DropReason::Capacity => &self.inner.capacity_rejected,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        false
    }

    async fn admit_auth_attempt(&self, source_ip: IpAddr) -> bool {
        let mut state = self.inner.state.lock().await;
        let allowed = allow_auth_attempt_with_rate(
            &mut state,
            source_ip,
            tokio::time::Instant::now(),
            self.inner.config.auth_burst,
            self.inner.config.auth_per_second,
        );
        if !allowed {
            self.inner.auth_rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    async fn handle_hello(
        &self,
        socket: &UdpSocket,
        source: SocketAddr,
        packet: &[u8],
    ) -> io::Result<bool> {
        if packet.len() < 8 + 2 + 1 + 32 || packet.get(..8) != Some(HELLO.as_slice()) {
            return Ok(self.reject(DropReason::Malformed));
        }
        let ticket_length = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
        if ticket_length == 0
            || ticket_length > MAX_TICKET_LENGTH
            || packet.len() != 10 + ticket_length + 32
        {
            return Ok(self.reject(DropReason::Malformed));
        }
        let ticket_bytes = &packet[10..10 + ticket_length];
        let Ok(ticket) = std::str::from_utf8(ticket_bytes) else {
            return Ok(self.reject(DropReason::Malformed));
        };
        let now_ms =
            unix_time_ms().ok_or_else(|| io::Error::other("system clock is before epoch"))?;
        let claims = match verify_udp_relay_ticket(&self.inner.config, ticket, now_ms) {
            Ok(claims) => claims,
            Err(mini_tunnel_protocol::RelayTicketError::Expired) => {
                return Ok(self.reject_expired_ticket(socket, source).await);
            }
            Err(mini_tunnel_protocol::RelayTicketError::Invalid) => {
                return Ok(self.reject(DropReason::Authentication(
                    AuthenticationRejection::InvalidTicket,
                )));
            }
        };
        if claims.expires_at_ms.saturating_sub(now_ms) > MAX_TICKET_LIFETIME_MS {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::ExcessiveLifetimeTicket,
            )));
        }
        let public_key: [u8; 32] = packet[10 + ticket_length..]
            .try_into()
            .map_err(|_| io::Error::other("invalid public key length"))?;
        if mini_tunnel_protocol::device_id_from_public_key(&public_key) != claims.source_device_id {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::InvalidProof,
            )));
        }
        let mut state = self.inner.state.lock().await;
        let now = tokio::time::Instant::now();
        prune_expired_state(&mut state, now, now_ms);
        if state.used_tickets.contains_key(&claims.ticket_id) {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::ReplayConflict,
            )));
        }
        if let Some(pending) = state.pending.get(&source)
            && pending.claims == claims
            && pending.public_key == public_key
            && pending.expires_at > tokio::time::Instant::now()
        {
            let mut response = Vec::with_capacity(40);
            response.extend_from_slice(CHALLENGE);
            response.extend_from_slice(&pending.challenge);
            drop(state);
            return Ok(self
                .try_send_to(source, socket.send_to(&response, source))
                .await);
        }
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(io::Error::other)?;
        if !state.pending.contains_key(&source)
            && state.pending.len() >= self.inner.config.max_pending.max(1)
        {
            return Ok(self.reject(DropReason::Capacity));
        }
        state.pending.insert(
            source,
            Pending {
                claims,
                public_key,
                challenge,
                expires_at: now + CHALLENGE_TTL,
            },
        );
        drop(state);
        let mut response = Vec::with_capacity(40);
        response.extend_from_slice(CHALLENGE);
        response.extend_from_slice(&challenge);
        Ok(self
            .try_send_to(source, socket.send_to(&response, source))
            .await)
    }

    async fn handle_proof(
        &self,
        socket: &UdpSocket,
        source: SocketAddr,
        packet: &[u8],
    ) -> io::Result<bool> {
        self.handle_proof_with_verifier(socket, source, packet, verify_udp_relay_proof)
            .await
    }

    async fn handle_proof_with_verifier<F>(
        &self,
        socket: &UdpSocket,
        source: SocketAddr,
        packet: &[u8],
        verify_proof: F,
    ) -> io::Result<bool>
    where
        F: FnOnce(&str, &[u8; 32], &[u8; 32], &[u8; 64]) -> bool + Send + 'static,
    {
        if packet.len() < 8 + 2 + 1 + 32 + 64 || packet.get(..8) != Some(PROOF.as_slice()) {
            return Ok(self.reject(DropReason::Malformed));
        }
        let ticket_length = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
        if ticket_length == 0
            || ticket_length > MAX_TICKET_LENGTH
            || packet.len() != 10 + ticket_length + 32 + 64
        {
            return Ok(self.reject(DropReason::Malformed));
        }
        let ticket = std::str::from_utf8(&packet[10..10 + ticket_length]).ok();
        let Some(ticket) = ticket else {
            return Ok(self.reject(DropReason::Malformed));
        };
        let now_ms =
            unix_time_ms().ok_or_else(|| io::Error::other("system clock is before epoch"))?;
        let claims = match verify_udp_relay_ticket(&self.inner.config, ticket, now_ms) {
            Ok(claims) => claims,
            Err(mini_tunnel_protocol::RelayTicketError::Expired) => {
                return Ok(self.reject_expired_ticket(socket, source).await);
            }
            Err(mini_tunnel_protocol::RelayTicketError::Invalid) => {
                return Ok(self.reject(DropReason::Authentication(
                    AuthenticationRejection::InvalidTicket,
                )));
            }
        };
        let ticket_id = claims.ticket_id;
        let public_key: [u8; 32] = packet[10 + ticket_length..10 + ticket_length + 32]
            .try_into()
            .map_err(|_| io::Error::other("invalid public key length"))?;
        let signature: [u8; 64] = packet[10 + ticket_length + 32..]
            .try_into()
            .map_err(|_| io::Error::other("invalid signature length"))?;
        let mut state = self.inner.state.lock().await;
        let now = tokio::time::Instant::now();
        prune_expired_state(&mut state, now, now_ms);
        match accepted_proof_retry(&state, &ticket_id, packet, &claims, source) {
            AcceptedProofRetry::NotAccepted => {}
            AcceptedProofRetry::WaitingForPeer => return Ok(true),
            AcceptedProofRetry::Ready => {
                drop(state);
                return Ok(self.send_ready(socket, source, claims.session_id).await);
            }
            AcceptedProofRetry::Rejected(reason) => return Ok(self.reject(reason)),
        }
        let Some(pending) = state.pending.get(&source).cloned() else {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::StaleChallenge,
            )));
        };
        if pending.expires_at <= tokio::time::Instant::now()
            || public_key != pending.public_key
            || state.used_tickets.contains_key(&ticket_id)
            || claims != pending.claims
        {
            let reason = if public_key != pending.public_key {
                AuthenticationRejection::InvalidProof
            } else if state.used_tickets.contains_key(&ticket_id) {
                AuthenticationRejection::ReplayConflict
            } else if claims.expires_at_ms <= now_ms {
                AuthenticationRejection::ExpiredTicket
            } else {
                AuthenticationRejection::StaleChallenge
            };
            return Ok(self.reject(DropReason::Authentication(reason)));
        }
        drop(state);
        let proof_ticket = ticket.to_owned();
        let challenge = pending.challenge;
        let signature_valid = tokio::task::spawn_blocking(move || {
            verify_proof(&proof_ticket, &challenge, &public_key, &signature)
        })
        .await
        .map_err(io::Error::other)?;
        if !signature_valid {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::InvalidProof,
            )));
        }

        let now_ms =
            unix_time_ms().ok_or_else(|| io::Error::other("system clock is before epoch"))?;
        let mut state = self.inner.state.lock().await;
        let now = tokio::time::Instant::now();
        prune_expired_state(&mut state, now, now_ms);
        match accepted_proof_retry(&state, &ticket_id, packet, &claims, source) {
            AcceptedProofRetry::NotAccepted => {}
            AcceptedProofRetry::WaitingForPeer => return Ok(true),
            AcceptedProofRetry::Ready => {
                drop(state);
                return Ok(self.send_ready(socket, source, claims.session_id).await);
            }
            AcceptedProofRetry::Rejected(reason) => return Ok(self.reject(reason)),
        }
        if !state.pending.get(&source).is_some_and(|current| {
            current.claims == pending.claims
                && current.public_key == pending.public_key
                && current.challenge == pending.challenge
                && current.expires_at == pending.expires_at
        }) || pending.expires_at <= now
            || claims.expires_at_ms <= now_ms
            || state.used_tickets.contains_key(&ticket_id)
        {
            if claims.expires_at_ms <= now_ms {
                drop(state);
                return Ok(self.reject_expired_ticket(socket, source).await);
            }
            let reason = if state.used_tickets.contains_key(&ticket_id) {
                AuthenticationRejection::ReplayConflict
            } else {
                AuthenticationRejection::StaleChallenge
            };
            return Ok(self.reject(DropReason::Authentication(reason)));
        }
        if state.used_tickets.len() >= MAX_USED_TICKETS {
            return Ok(self.reject(DropReason::Capacity));
        }
        let session_id = claims.session_id;
        let target_index = if claims.source_device_id < claims.target_device_id {
            0
        } else {
            1
        };
        if !state.sessions.contains_key(&session_id)
            && state.sessions.len() >= self.inner.config.max_sessions.max(1)
        {
            return Ok(self.reject(DropReason::Capacity));
        }
        if state
            .sessions
            .get(&session_id)
            .is_some_and(|session| session.endpoints[target_index].is_some())
        {
            return Ok(self.reject(DropReason::Authentication(
                AuthenticationRejection::ReplayConflict,
            )));
        }
        state.pending.remove(&source);
        if !state.sessions.contains_key(&session_id) {
            let network_id: Arc<str> = Arc::from(claims.network_id.as_str());
            let (first_device_id, second_device_id) =
                if claims.source_device_id < claims.target_device_id {
                    (
                        claims.source_device_id.as_str(),
                        claims.target_device_id.as_str(),
                    )
                } else {
                    (
                        claims.target_device_id.as_str(),
                        claims.source_device_id.as_str(),
                    )
                };
            let first_device_id: Arc<str> = Arc::from(first_device_id);
            let second_device_id: Arc<str> = Arc::from(second_device_id);
            let bandwidth_scopes = [
                BandwidthScope::Network(Arc::clone(&network_id)),
                BandwidthScope::Device(Arc::clone(&network_id), first_device_id),
                BandwidthScope::Device(network_id, second_device_id),
            ];
            for scope in &bandwidth_scopes {
                let rate = match scope {
                    BandwidthScope::Network(_) => self.inner.config.max_network_bytes_per_second,
                    BandwidthScope::Device(_, _) => self.inner.config.max_device_bytes_per_second,
                };
                if let Some(rate) = rate {
                    state
                        .bandwidth_buckets
                        .entry(scope.clone())
                        .or_insert_with(|| ByteRateBucket::new(rate, now));
                }
            }
            state.sessions.insert(
                session_id,
                Session {
                    expires_at_ms: claims.expires_at_ms,
                    created_at: now,
                    last_activity: now,
                    bytes_forwarded: 0,
                    endpoints: [None, None],
                    bandwidth_scopes,
                    session_bucket: self
                        .inner
                        .config
                        .max_session_bytes_per_second
                        .map(|rate| ByteRateBucket::new(rate, now)),
                },
            );
        }
        let session = state
            .sessions
            .get_mut(&session_id)
            .expect("new UDP relay session was inserted");
        session.expires_at_ms = session.expires_at_ms.min(claims.expires_at_ms);
        session.endpoints[target_index] = Some(source);
        let ready_endpoints = if session.endpoints.iter().all(Option::is_some) {
            session.endpoints
        } else {
            [None, None]
        };
        state
            .used_tickets
            .insert(claims.ticket_id, claims.expires_at_ms);
        state.accepted_proofs.insert(
            claims.ticket_id,
            AcceptedProof {
                expires_at_ms: claims.expires_at_ms,
                packet: packet.to_vec(),
            },
        );
        drop(state);
        if ready_endpoints.iter().all(Option::is_some) {
            let mut response = Vec::with_capacity(24);
            response.extend_from_slice(READY);
            response.extend_from_slice(&session_id);
            let mut all_sent = true;
            for address in ready_endpoints.into_iter().flatten() {
                all_sent &= self
                    .try_send_to(address, socket.send_to(&response, address))
                    .await;
            }
            return Ok(all_sent);
        }
        Ok(true)
    }
}

fn verify_udp_relay_ticket(
    config: &UdpRelayConfig,
    ticket: &str,
    now_ms: u64,
) -> Result<RelayTicketClaims, mini_tunnel_protocol::RelayTicketError> {
    verify_relay_ticket(&config.ticket_key, ticket, now_ms).or_else(|error| {
        config
            .previous_ticket_key
            .as_ref()
            .ok_or(error)
            .and_then(|key| verify_relay_ticket(key, ticket, now_ms))
    })
}

fn verify_udp_relay_proof(
    ticket: &str,
    challenge: &[u8; 32],
    public_key: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    verifying_key
        .verify_strict(
            &relay_auth_signing_bytes(ticket, challenge, public_key),
            &Signature::from_bytes(signature),
        )
        .is_ok()
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        IpAddr::V4(ip) => IpAddr::V4(ip),
    }
}

#[cfg(test)]
fn allow_auth_attempt(state: &mut State, source_ip: IpAddr, now: tokio::time::Instant) -> bool {
    allow_auth_attempt_with_rate(state, source_ip, now, AUTH_RATE_BURST, AUTH_RATE_PER_SECOND)
}

fn allow_auth_attempt_with_rate(
    state: &mut State,
    source_ip: IpAddr,
    now: tokio::time::Instant,
    burst: u32,
    per_second: u32,
) -> bool {
    let burst = burst.clamp(1, 1_000_000);
    let per_second = per_second.clamp(1, 1_000_000);
    state
        .auth_rate_limits
        .retain(|_, bucket| now.duration_since(bucket.last_seen) < AUTH_RATE_IDLE_TIMEOUT);
    if state
        .overflow_auth_rate_limit
        .as_ref()
        .is_some_and(|bucket| now.duration_since(bucket.last_seen) >= AUTH_RATE_IDLE_TIMEOUT)
    {
        state.overflow_auth_rate_limit = None;
    }
    let source_ip = normalize_ip(source_ip);
    let capacity_milli = burst.saturating_mul(AUTH_RATE_TOKEN_MILLI);
    if let Some(bucket) = state.auth_rate_limits.get_mut(&source_ip) {
        return consume_auth_rate_token(bucket, now, capacity_milli, per_second);
    }
    if state.auth_rate_limits.len() >= MAX_AUTH_RATE_SOURCES {
        let bucket = state
            .overflow_auth_rate_limit
            .get_or_insert_with(|| new_auth_rate_limit(now, capacity_milli));
        return consume_auth_rate_token(bucket, now, capacity_milli, per_second);
    }
    let mut bucket = new_auth_rate_limit(now, capacity_milli);
    let allowed = consume_auth_rate_token(&mut bucket, now, capacity_milli, per_second);
    state.auth_rate_limits.insert(source_ip, bucket);
    allowed
}

fn new_auth_rate_limit(now: tokio::time::Instant, capacity_milli: u32) -> AuthRateLimit {
    AuthRateLimit {
        tokens_milli: capacity_milli,
        last_refill: now,
        last_seen: now,
    }
}

fn consume_auth_rate_token(
    bucket: &mut AuthRateLimit,
    now: tokio::time::Instant,
    capacity_milli: u32,
    per_second: u32,
) -> bool {
    let elapsed_ms = now.duration_since(bucket.last_refill).as_millis();
    let refill_milli = elapsed_ms
        .saturating_mul(u128::from(per_second))
        .min(u128::from(capacity_milli)) as u32;
    bucket.tokens_milli = bucket
        .tokens_milli
        .saturating_add(refill_milli)
        .min(capacity_milli);
    bucket.last_refill = now;
    bucket.last_seen = now;
    if bucket.tokens_milli < AUTH_RATE_TOKEN_MILLI {
        return false;
    }
    bucket.tokens_milli -= AUTH_RATE_TOKEN_MILLI;
    true
}

fn unix_time_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

/// Build the UDP relay hello frame for a short-lived Coordinator ticket.
pub fn udp_relay_hello(ticket: &str, public_key: &[u8; 32]) -> io::Result<Vec<u8>> {
    if ticket.is_empty() || ticket.len() > MAX_TICKET_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relay ticket length",
        ));
    }
    let ticket_len = u16::try_from(ticket.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "relay ticket is too long"))?;
    let mut frame = Vec::with_capacity(10 + ticket.len() + public_key.len());
    frame.extend_from_slice(HELLO);
    frame.extend_from_slice(&ticket_len.to_be_bytes());
    frame.extend_from_slice(ticket.as_bytes());
    frame.extend_from_slice(public_key);
    Ok(frame)
}

/// Build an authenticated proof frame after receiving the relay challenge.
pub fn udp_relay_proof(
    ticket: &str,
    challenge: &[u8; 32],
    identity: &ed25519_dalek::SigningKey,
) -> io::Result<Vec<u8>> {
    if ticket.is_empty() || ticket.len() > MAX_TICKET_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relay ticket length",
        ));
    }
    let ticket_len = u16::try_from(ticket.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "relay ticket is too long"))?;
    let public_key = identity.verifying_key().to_bytes();
    let signature = identity.sign(&relay_auth_signing_bytes(ticket, challenge, &public_key));
    let mut frame = Vec::with_capacity(10 + ticket.len() + 32 + 64);
    frame.extend_from_slice(PROOF);
    frame.extend_from_slice(&ticket_len.to_be_bytes());
    frame.extend_from_slice(ticket.as_bytes());
    frame.extend_from_slice(&public_key);
    frame.extend_from_slice(&signature.to_bytes());
    Ok(frame)
}

/// Return whether this is a correctly sized relay payload packet.
pub fn is_udp_relay_datagram(frame: &[u8]) -> bool {
    decode_udp_relay_datagram(frame).is_ok()
        && frame.len() <= UDP_RELAY_MAX_DATAGRAM_LEN
        && UDP_RELAY_DATA_HEADER_LEN < frame.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use mini_tunnel_protocol::{
        RELAY_TICKET_VERSION, RelayTicketClaims, UDP_RELAY_DATA_MAGIC, issue_relay_ticket,
    };
    use tokio::{net::UdpSocket, time::timeout};

    fn identity(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[tokio::test]
    async fn socket_send_failure_is_counted_and_does_not_poison_later_sends() {
        let relay = UdpRelayServer::new(UdpRelayConfig::new([20; 32]));
        let destination = "127.0.0.1:43000".parse().expect("destination");

        let sent = relay
            .try_send_to(destination, async {
                Err(io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    "test failure",
                ))
            })
            .await;
        assert!(!sent);
        assert_eq!(relay.stats().await.send_errors_total, 1);

        let sent = relay
            .try_send_to(destination, async { Ok::<usize, io::Error>(24) })
            .await;
        assert!(sent);
        assert_eq!(relay.stats().await.send_errors_total, 1);
    }

    fn device_id(identity: &SigningKey) -> String {
        mini_tunnel_protocol::device_id_from_public_key(&identity.verifying_key().to_bytes())
    }

    fn seed_expired_and_live_state(server: &UdpRelayServer) {
        let now = tokio::time::Instant::now();
        let now_ms = unix_time_ms().expect("system time");
        let expired_at_ms = now_ms.saturating_sub(1);
        let stale_since = now - SESSION_IDLE_TIMEOUT - Duration::from_secs(1);
        let mut state = server.inner.state.try_lock().expect("relay state lock");
        state.sessions.insert(
            [1; 16],
            Session {
                bandwidth_scopes: empty_bandwidth_scopes(),
                session_bucket: None,
                expires_at_ms: expired_at_ms,
                created_at: stale_since,
                last_activity: stale_since,
                bytes_forwarded: 0,
                endpoints: [Some("127.0.0.1:43001".parse().unwrap()), None],
            },
        );
        state.sessions.insert(
            [2; 16],
            Session {
                bandwidth_scopes: empty_bandwidth_scopes(),
                session_bucket: None,
                expires_at_ms: expired_at_ms,
                created_at: stale_since,
                last_activity: now,
                bytes_forwarded: MAX_SESSION_BYTES,
                endpoints: [
                    Some("127.0.0.1:43002".parse().unwrap()),
                    Some("127.0.0.1:43003".parse().unwrap()),
                ],
            },
        );
        state.sessions.insert(
            [3; 16],
            Session {
                bandwidth_scopes: empty_bandwidth_scopes(),
                session_bucket: None,
                expires_at_ms: expired_at_ms,
                created_at: now,
                last_activity: now,
                bytes_forwarded: 0,
                endpoints: [
                    Some("127.0.0.1:43004".parse().unwrap()),
                    Some("127.0.0.1:43005".parse().unwrap()),
                ],
            },
        );
        state.sessions.insert(
            [4; 16],
            Session {
                bandwidth_scopes: empty_bandwidth_scopes(),
                session_bucket: None,
                expires_at_ms: now_ms + 60_000,
                created_at: now,
                last_activity: now,
                bytes_forwarded: 0,
                endpoints: [Some("127.0.0.1:43006".parse().unwrap()), None],
            },
        );
        state.sessions.insert(
            [5; 16],
            Session {
                bandwidth_scopes: empty_bandwidth_scopes(),
                session_bucket: None,
                expires_at_ms: now_ms + 60_000,
                created_at: now - PAIR_TIMEOUT - Duration::from_secs(1),
                last_activity: now,
                bytes_forwarded: 0,
                endpoints: [Some("127.0.0.1:43007".parse().unwrap()), None],
            },
        );
        state.pending.insert(
            "127.0.0.1:43001".parse().unwrap(),
            Pending {
                claims: RelayTicketClaims {
                    version: RELAY_TICKET_VERSION,
                    network_id: "expired".to_owned(),
                    source_device_id: "source".to_owned(),
                    target_device_id: "target".to_owned(),
                    session_id: [1; 16],
                    ticket_id: [1; 16],
                    expires_at_ms: expired_at_ms,
                },
                public_key: [1; 32],
                challenge: [1; 32],
                expires_at: now - Duration::from_secs(1),
            },
        );
        state.pending.insert(
            "127.0.0.1:43006".parse().unwrap(),
            Pending {
                claims: RelayTicketClaims {
                    version: RELAY_TICKET_VERSION,
                    network_id: "live".to_owned(),
                    source_device_id: "source".to_owned(),
                    target_device_id: "target".to_owned(),
                    session_id: [4; 16],
                    ticket_id: [4; 16],
                    expires_at_ms: now_ms + 60_000,
                },
                public_key: [4; 32],
                challenge: [4; 32],
                expires_at: now + CHALLENGE_TTL,
            },
        );
        state.used_tickets.insert([1; 16], expired_at_ms);
        state.used_tickets.insert([4; 16], now_ms + 60_000);
        state.accepted_proofs.insert(
            [1; 16],
            AcceptedProof {
                expires_at_ms: expired_at_ms,
                packet: b"expired".to_vec(),
            },
        );
        state.accepted_proofs.insert(
            [4; 16],
            AcceptedProof {
                expires_at_ms: now_ms + 60_000,
                packet: b"live".to_vec(),
            },
        );
        state.auth_rate_limits.insert(
            "192.0.2.1".parse().unwrap(),
            AuthRateLimit {
                tokens_milli: 0,
                last_refill: stale_since,
                last_seen: stale_since,
            },
        );
        state.auth_rate_limits.insert(
            "192.0.2.2".parse().unwrap(),
            AuthRateLimit {
                tokens_milli: AUTH_RATE_TOKEN_MILLI,
                last_refill: now,
                last_seen: now,
            },
        );
    }

    #[tokio::test]
    async fn stats_prunes_expired_state_and_keeps_live_records() {
        let relay = UdpRelayServer::new(UdpRelayConfig::new([21; 32]));
        seed_expired_and_live_state(&relay);

        let stats = relay.stats().await;
        assert_eq!(stats.active_sessions, 2);
        assert_eq!(stats.pending_authentications, 1);
        let state = relay.inner.state.lock().await;
        assert_eq!(state.used_tickets.len(), 1);
        assert_eq!(state.accepted_proofs.len(), 1);
        assert_eq!(state.auth_rate_limits.len(), 1);
    }

    #[tokio::test]
    async fn periodic_maintenance_prunes_state_without_traffic() {
        let relay = UdpRelayServer::new(UdpRelayConfig::new([22; 32]));
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let server = {
            let relay = relay.clone();
            tokio::spawn(async move {
                relay
                    .run_with_maintenance_interval(socket, Duration::from_millis(10))
                    .await
                    .expect("relay run")
            })
        };
        tokio::time::sleep(Duration::from_millis(2)).await;
        seed_expired_and_live_state(&relay);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let state = relay.inner.state.lock().await;
        assert_eq!(state.sessions.len(), 2);
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.used_tickets.len(), 1);
        assert_eq!(state.accepted_proofs.len(), 1);
        assert_eq!(state.auth_rate_limits.len(), 1);
        drop(state);

        relay.shutdown();
        server.await.expect("relay task");
    }

    #[tokio::test]
    async fn dropped_udp_packets_are_classified_into_disjoint_reasons() {
        let key = [33; 32];
        let alice = identity(11);
        let bob = identity(12);
        let valid_ticket = ticket(&key, &alice, &bob, 13, 1_000);
        let expired_ticket = ticket(&key, &alice, &bob, 14, 1);
        let excessive_lifetime_ticket = ticket(&key, &alice, &bob, 15, 180_000);
        let mut config = UdpRelayConfig::new(key);
        config.max_pending = 1;
        let relay = UdpRelayServer::new(config);
        let now = tokio::time::Instant::now();
        let now_ms = unix_time_ms().expect("current time");
        relay.inner.state.lock().await.pending.insert(
            "127.0.0.1:9".parse().expect("seed source"),
            Pending {
                claims: RelayTicketClaims {
                    version: RELAY_TICKET_VERSION,
                    network_id: "network-test".to_owned(),
                    source_device_id: "pending-source".to_owned(),
                    target_device_id: "pending-target".to_owned(),
                    session_id: [1; 16],
                    ticket_id: [2; 16],
                    expires_at_ms: now_ms + 1_000,
                },
                public_key: [3; 32],
                challenge: [4; 32],
                expires_at: now + CHALLENGE_TTL,
            },
        );
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let server = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.run(relay_socket).await.expect("relay run") })
        };
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
        tokio::time::sleep(Duration::from_millis(5)).await;
        let hello =
            udp_relay_hello(&valid_ticket, &alice.verifying_key().to_bytes()).expect("valid hello");
        let expired_hello = udp_relay_hello(&expired_ticket, &alice.verifying_key().to_bytes())
            .expect("expired hello");
        let excessive_lifetime_hello = udp_relay_hello(
            &excessive_lifetime_ticket,
            &alice.verifying_key().to_bytes(),
        )
        .expect("excessive-lifetime hello");
        let unknown_session = mini_tunnel_protocol::encode_udp_relay_datagram(&[99; 16], b"x")
            .expect("valid relay data frame");
        for packet in [
            b"malformed".to_vec(),
            udp_relay_hello("not-a-valid-ticket", &[5; 32]).expect("invalid-ticket hello"),
            expired_hello,
            excessive_lifetime_hello,
            unknown_session,
            hello,
        ] {
            client
                .send_to(&packet, relay_address)
                .await
                .expect("send rejected packet");
        }
        timeout(Duration::from_secs(1), async {
            while relay.stats().await.dropped_datagrams_total < 6 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("drop counter timeout");
        let stats = relay.stats().await;
        assert_eq!(stats.dropped_datagrams_total, 6);
        assert_eq!(stats.malformed_datagrams_total, 1);
        assert_eq!(stats.authentication_rejections_total, 3);
        assert_eq!(stats.invalid_tickets_total, 3);
        assert_eq!(stats.invalid_ticket_payloads_total, 1);
        assert_eq!(stats.expired_tickets_total, 1);
        assert_eq!(stats.excessive_lifetime_tickets_total, 1);
        assert_eq!(stats.invalid_proofs_total, 0);
        assert_eq!(stats.stale_challenges_total, 0);
        assert_eq!(stats.replay_conflicts_total, 0);
        assert_eq!(
            stats.authentication_rejections_total,
            stats.invalid_tickets_total
                + stats.invalid_proofs_total
                + stats.stale_challenges_total
                + stats.replay_conflicts_total
        );
        assert_eq!(stats.session_rejections_total, 1);
        assert_eq!(stats.capacity_rejections_total, 1);
        assert_eq!(stats.auth_rate_limited_total, 0);
        assert_eq!(
            stats.dropped_datagrams_total,
            stats.malformed_datagrams_total
                + stats.authentication_rejections_total
                + stats.session_rejections_total
                + stats.capacity_rejections_total
                + stats.auth_rate_limited_total
                + stats.rate_limited_datagrams_total
                + stats.send_errors_total
        );
        relay.shutdown();
        server.await.expect("relay task");
    }

    #[tokio::test]
    async fn expired_hello_and_proof_receive_bounded_expiration_responses() {
        let key = [92; 32];
        let alice = identity(91);
        let bob = identity(90);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
        let source = client.local_addr().expect("client address");
        let expired_ticket = ticket(&key, &alice, &bob, 89, 0);
        let hello = udp_relay_hello(&expired_ticket, &alice.verifying_key().to_bytes())
            .expect("expired hello");
        let proof = udp_relay_proof(&expired_ticket, &[7; 32], &alice).expect("expired proof");
        let mut response = [0; 64];

        assert!(
            !relay
                .handle_hello(&relay_socket, source, &hello)
                .await
                .expect("handle expired hello")
        );
        let (length, _) = timeout(Duration::from_secs(1), client.recv_from(&mut response))
            .await
            .expect("expired HELLO response timeout")
            .expect("expired HELLO response");
        assert_eq!(&response[..length], UDP_RELAY_TICKET_EXPIRED);

        assert!(
            !relay
                .handle_proof(&relay_socket, source, &proof)
                .await
                .expect("handle expired proof")
        );
        let (length, _) = timeout(Duration::from_secs(1), client.recv_from(&mut response))
            .await
            .expect("expired PROOF response timeout")
            .expect("expired PROOF response");
        assert_eq!(&response[..length], UDP_RELAY_TICKET_EXPIRED);

        let stats = relay.stats().await;
        assert_eq!(stats.expired_tickets_total, 2);
        assert_eq!(stats.send_errors_total, 0);
        assert_eq!(stats.dropped_datagrams_total, 0);
    }

    #[tokio::test]
    async fn used_udp_ticket_is_classified_as_replay_conflict() {
        let key = [34; 32];
        let alice = identity(21);
        let bob = identity(22);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
        let source = client.local_addr().expect("client address");
        let replay_ticket = ticket(&key, &alice, &bob, 23, 60_000);
        let now_ms = unix_time_ms().expect("current time");
        let claims = verify_udp_relay_ticket(&relay.inner.config, &replay_ticket, now_ms)
            .expect("valid ticket");
        relay
            .inner
            .state
            .lock()
            .await
            .used_tickets
            .insert(claims.ticket_id, claims.expires_at_ms);
        let hello = udp_relay_hello(&replay_ticket, &alice.verifying_key().to_bytes())
            .expect("replay hello");

        assert!(
            !relay
                .handle_hello(&relay_socket, source, &hello)
                .await
                .expect("handle replay hello")
        );
        let stats = relay.stats().await;
        assert_eq!(stats.authentication_rejections_total, 1);
        assert_eq!(stats.replay_conflicts_total, 1);
        assert_eq!(stats.invalid_tickets_total, 0);
        assert_eq!(stats.invalid_proofs_total, 0);
        assert_eq!(stats.stale_challenges_total, 0);
    }

    #[test]
    fn authentication_rate_limit_bounds_burst_and_refills() {
        let mut state = State::default();
        let source_ip = "192.0.2.10".parse().expect("source IP");
        let now = tokio::time::Instant::now();
        for _ in 0..AUTH_RATE_BURST {
            assert!(allow_auth_attempt(&mut state, source_ip, now));
        }
        assert!(!allow_auth_attempt(&mut state, source_ip, now));
        assert!(allow_auth_attempt(
            &mut state,
            source_ip,
            now + Duration::from_millis(100)
        ));
    }

    #[test]
    fn auth_rate_configuration_is_bounded() {
        let config = UdpRelayConfig::new([1; 32]).with_auth_rate(0, u32::MAX);
        assert_eq!(config.auth_burst, 1);
        assert_eq!(config.auth_per_second, 1_000_000);
    }

    #[test]
    fn udp_byte_rate_bucket_drops_without_accumulating_debt_and_refills() {
        let now = tokio::time::Instant::now();
        let mut bucket = ByteRateBucket::new(NonZeroU64::new(10_000).unwrap(), now);
        assert!(bucket.allows(now, 10_000));
        assert!(!bucket.allows(now, 1));
        assert!(bucket.allows(now + Duration::from_millis(1), 1));
    }

    #[test]
    fn authentication_rate_limit_normalizes_mapped_ipv4() {
        let mut state = State::default();
        let now = tokio::time::Instant::now();
        let ipv4 = "192.0.2.10".parse().expect("source IPv4");
        let mapped_ipv6 = "::ffff:192.0.2.10".parse().expect("mapped source IPv6");
        for _ in 0..AUTH_RATE_BURST {
            assert!(allow_auth_attempt(&mut state, ipv4, now));
        }
        assert!(!allow_auth_attempt(&mut state, mapped_ipv6, now));
        assert_eq!(state.auth_rate_limits.len(), 1);
    }

    #[test]
    fn authentication_rate_limit_allows_udp_retry_load_and_caps_sources() {
        let mut state = State::default();
        let source_ip = "192.0.2.10".parse().expect("source IP");
        let mut now = tokio::time::Instant::now();
        for _ in 0..140 {
            now += Duration::from_millis(250);
            assert!(allow_auth_attempt(&mut state, source_ip, now));
        }

        for index in 0..MAX_AUTH_RATE_SOURCES - 1 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(index as u32));
            assert!(allow_auth_attempt(&mut state, ip, now));
        }
        assert_eq!(state.auth_rate_limits.len(), MAX_AUTH_RATE_SOURCES);
        let new_ip = IpAddr::V4(std::net::Ipv4Addr::from(u32::MAX));
        assert!(allow_auth_attempt(&mut state, new_ip, now));
        assert_eq!(state.auth_rate_limits.len(), MAX_AUTH_RATE_SOURCES);
        assert!(state.overflow_auth_rate_limit.is_some());

        for index in 0..AUTH_RATE_BURST - 1 {
            let overflow_ip = IpAddr::V4(std::net::Ipv4Addr::from(0xffff_0000 + index));
            assert!(allow_auth_attempt(&mut state, overflow_ip, now));
        }
        let overflow_ip = IpAddr::V4(std::net::Ipv4Addr::from(0xffff_ffff - 1));
        assert!(!allow_auth_attempt(&mut state, overflow_ip, now));
        assert_eq!(state.auth_rate_limits.len(), MAX_AUTH_RATE_SOURCES);

        now += AUTH_RATE_IDLE_TIMEOUT;
        assert!(allow_auth_attempt(&mut state, new_ip, now));
        assert_eq!(state.auth_rate_limits.len(), 1);
        assert!(state.overflow_auth_rate_limit.is_none());
    }

    fn ticket(
        key: &[u8; 32],
        source: &SigningKey,
        target: &SigningKey,
        salt: u8,
        lifetime_ms: u64,
    ) -> String {
        issue_relay_ticket(
            key,
            &RelayTicketClaims {
                version: RELAY_TICKET_VERSION,
                network_id: "network-test".to_owned(),
                source_device_id: device_id(source),
                target_device_id: device_id(target),
                session_id: [9; 16],
                ticket_id: [salt; 16],
                expires_at_ms: unix_time_ms().expect("time") + lifetime_ms,
            },
        )
        .expect("issue relay ticket")
    }

    async fn authenticate(
        socket: &UdpSocket,
        relay: SocketAddr,
        ticket: &str,
        identity: &SigningKey,
    ) -> Vec<u8> {
        let hello = udp_relay_hello(ticket, &identity.verifying_key().to_bytes()).expect("hello");
        socket.send_to(&hello, relay).await.expect("send hello");
        let mut response = [0; 64];
        let length = timeout(Duration::from_secs(1), socket.recv(&mut response))
            .await
            .expect("challenge timeout")
            .expect("challenge");
        assert_eq!(&response[..8], CHALLENGE);
        let challenge: [u8; 32] = response[8..length].try_into().expect("challenge bytes");
        let proof = udp_relay_proof(ticket, &challenge, identity).expect("proof");
        socket.send_to(&proof, relay).await.expect("send proof");
        let length = timeout(Duration::from_secs(1), socket.recv(&mut response))
            .await
            .expect("ready timeout")
            .expect("ready");
        assert_eq!(
            &response[..length],
            b"MTUREADY\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09"
        );
        proof
    }

    #[tokio::test]
    async fn accepted_udp_proof_retries_wait_for_the_second_peer_without_rejection() {
        let key = [45; 32];
        let alice = identity(21);
        let bob = identity(22);
        let alice_ticket = ticket(&key, &alice, &bob, 23, 1_000);
        let bob_ticket = ticket(&key, &bob, &alice, 24, 1_000);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let runner = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.run(relay_socket).await.expect("run relay") })
        };
        let alice_socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
        let hello =
            udp_relay_hello(&alice_ticket, &alice.verifying_key().to_bytes()).expect("alice hello");
        alice_socket
            .send_to(&hello, relay_address)
            .await
            .expect("send hello");
        let mut response = [0; 64];
        let length = timeout(Duration::from_secs(1), alice_socket.recv(&mut response))
            .await
            .expect("challenge timeout")
            .expect("challenge");
        assert_eq!(&response[..8], CHALLENGE);
        let challenge: [u8; 32] = response[8..length].try_into().expect("challenge bytes");
        let proof = udp_relay_proof(&alice_ticket, &challenge, &alice).expect("alice proof");
        for _ in 0..2 {
            alice_socket
                .send_to(&proof, relay_address)
                .await
                .expect("send proof");
        }
        alice_socket
            .send_to(b"drain-test", relay_address)
            .await
            .expect("send ordering marker");
        timeout(Duration::from_secs(1), async {
            while relay.stats().await.malformed_datagrams_total != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("proof retry processing timeout");
        let stats = relay.stats().await;
        assert_eq!(stats.active_sessions, 1);
        assert_eq!(stats.dropped_datagrams_total, 1);
        assert_eq!(stats.malformed_datagrams_total, 1);
        assert_eq!(stats.authentication_rejections_total, 0);

        let bob_socket = UdpSocket::bind("127.0.0.1:0").await.expect("bob socket");
        authenticate(&bob_socket, relay_address, &bob_ticket, &bob).await;
        let length = timeout(Duration::from_secs(1), alice_socket.recv(&mut response))
            .await
            .expect("alice ready timeout")
            .expect("alice ready");
        assert_eq!(&response[..8], READY);
        assert_eq!(&response[8..length], &[9; 16]);
        relay.shutdown();
        runner.await.expect("relay task");
    }

    #[tokio::test]
    async fn invalid_udp_proof_does_not_consume_pending_challenge() {
        let key = [46; 32];
        let alice = identity(31);
        let bob = identity(32);
        let intruder = identity(33);
        let alice_ticket = ticket(&key, &alice, &bob, 34, 1_000);
        let bob_ticket = ticket(&key, &bob, &alice, 35, 1_000);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let runner = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.run(relay_socket).await.expect("run relay") })
        };

        let alice_socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
        let hello =
            udp_relay_hello(&alice_ticket, &alice.verifying_key().to_bytes()).expect("hello");
        alice_socket
            .send_to(&hello, relay_address)
            .await
            .expect("send hello");
        let mut response = [0; 64];
        let (length, _) = timeout(
            Duration::from_secs(1),
            alice_socket.recv_from(&mut response),
        )
        .await
        .expect("challenge timeout")
        .expect("challenge");
        assert_eq!(&response[..8], CHALLENGE);
        let challenge: [u8; 32] = response[8..length].try_into().expect("challenge bytes");

        let invalid_proof =
            udp_relay_proof(&alice_ticket, &challenge, &intruder).expect("intruder proof");
        alice_socket
            .send_to(&invalid_proof, relay_address)
            .await
            .expect("send invalid proof");
        timeout(Duration::from_secs(1), async {
            while relay.stats().await.authentication_rejections_total != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("invalid proof rejection timeout");
        let rejected_stats = relay.stats().await;
        assert_eq!(rejected_stats.invalid_proofs_total, 1);
        assert_eq!(rejected_stats.authentication_rejections_total, 1);
        assert_eq!(relay.stats().await.pending_authentications, 1);

        let valid_proof = udp_relay_proof(&alice_ticket, &challenge, &alice).expect("valid proof");
        alice_socket
            .send_to(&valid_proof, relay_address)
            .await
            .expect("send valid proof");
        timeout(Duration::from_secs(1), async {
            loop {
                let stats = relay.stats().await;
                if stats.active_sessions == 1 && stats.pending_authentications == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("valid proof retry timeout");

        let bob_socket = UdpSocket::bind("127.0.0.1:0").await.expect("bob socket");
        authenticate(&bob_socket, relay_address, &bob_ticket, &bob).await;
        let (length, _) = timeout(
            Duration::from_secs(1),
            alice_socket.recv_from(&mut response),
        )
        .await
        .expect("alice ready timeout")
        .expect("alice ready");
        assert_eq!(&response[..8], READY);
        assert_eq!(&response[8..length], &[9; 16]);
        assert_eq!(relay.stats().await.authentication_rejections_total, 1);

        relay.shutdown();
        runner.await.expect("relay task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_proof_signature_verification_does_not_hold_state_lock() {
        use std::sync::Barrier;

        let key = [47; 32];
        let alice = identity(41);
        let bob = identity(42);
        let alice_ticket = ticket(&key, &alice, &bob, 43, 1_000);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay socket"));
        let alice_socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
        let source = alice_socket.local_addr().expect("alice address");
        let hello =
            udp_relay_hello(&alice_ticket, &alice.verifying_key().to_bytes()).expect("alice hello");
        assert!(
            relay
                .handle_hello(&relay_socket, source, &hello)
                .await
                .expect("handle hello")
        );
        let mut response = [0; 64];
        let (length, _) = timeout(
            Duration::from_secs(1),
            alice_socket.recv_from(&mut response),
        )
        .await
        .expect("challenge timeout")
        .expect("challenge");
        let challenge: [u8; 32] = response[8..length].try_into().expect("challenge bytes");
        let proof = udp_relay_proof(&alice_ticket, &challenge, &alice).expect("proof");
        let entered = Arc::new(Barrier::new(3));
        let release = Arc::new(Barrier::new(3));
        let proof_tasks = (0..2)
            .map(|_| {
                let relay = relay.clone();
                let relay_socket = Arc::clone(&relay_socket);
                let proof = proof.clone();
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                tokio::spawn(async move {
                    relay
                        .handle_proof_with_verifier(
                            &relay_socket,
                            source,
                            &proof,
                            move |ticket, challenge, public_key, signature| {
                                entered.wait();
                                release.wait();
                                verify_udp_relay_proof(ticket, challenge, public_key, signature)
                            },
                        )
                        .await
                })
            })
            .collect::<Vec<_>>();

        let entered_wait = Arc::clone(&entered);
        tokio::task::spawn_blocking(move || entered_wait.wait())
            .await
            .expect("enter verifier");
        let state_guard = timeout(Duration::from_millis(100), relay.inner.state.lock())
            .await
            .expect("state lock remains available during signature verification");
        drop(state_guard);
        let release_wait = Arc::clone(&release);
        tokio::task::spawn_blocking(move || release_wait.wait())
            .await
            .expect("release verifier");

        for proof_task in proof_tasks {
            assert!(proof_task.await.expect("proof task").expect("handle proof"));
        }
        assert_eq!(relay.stats().await.active_sessions, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_relay_revalidates_challenge_after_proof_verification() {
        use std::sync::Barrier;

        let key = [48; 32];
        let alice = identity(51);
        let bob = identity(52);
        let first_ticket = ticket(&key, &alice, &bob, 53, 10_000);
        let replacement_ticket = ticket(&key, &alice, &bob, 54, 10_000);
        let relay = UdpRelayServer::new(UdpRelayConfig::new(key));
        let relay_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay socket"));
        let alice_socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
        let source = alice_socket.local_addr().expect("alice address");
        let first_hello =
            udp_relay_hello(&first_ticket, &alice.verifying_key().to_bytes()).expect("hello");
        assert!(
            relay
                .handle_hello(&relay_socket, source, &first_hello)
                .await
                .expect("handle first hello")
        );
        let mut response = [0; 64];
        let (length, _) = timeout(
            Duration::from_secs(1),
            alice_socket.recv_from(&mut response),
        )
        .await
        .expect("first challenge timeout")
        .expect("first challenge");
        let first_challenge: [u8; 32] = response[8..length]
            .try_into()
            .expect("first challenge bytes");
        let stale_proof =
            udp_relay_proof(&first_ticket, &first_challenge, &alice).expect("stale proof");

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let stale_proof_task = {
            let relay = relay.clone();
            let relay_socket = Arc::clone(&relay_socket);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                relay
                    .handle_proof_with_verifier(
                        &relay_socket,
                        source,
                        &stale_proof,
                        move |ticket, challenge, public_key, signature| {
                            entered.wait();
                            release.wait();
                            verify_udp_relay_proof(ticket, challenge, public_key, signature)
                        },
                    )
                    .await
            })
        };
        let entered_wait = Arc::clone(&entered);
        tokio::task::spawn_blocking(move || entered_wait.wait())
            .await
            .expect("enter verifier");

        let replacement_hello =
            udp_relay_hello(&replacement_ticket, &alice.verifying_key().to_bytes())
                .expect("replacement hello");
        assert!(
            relay
                .handle_hello(&alice_socket, source, &replacement_hello)
                .await
                .expect("handle replacement hello")
        );
        let (length, _) = timeout(
            Duration::from_secs(1),
            alice_socket.recv_from(&mut response),
        )
        .await
        .expect("replacement challenge timeout")
        .expect("replacement challenge");
        let replacement_challenge: [u8; 32] = response[8..length]
            .try_into()
            .expect("replacement challenge bytes");
        let release_wait = Arc::clone(&release);
        tokio::task::spawn_blocking(move || release_wait.wait())
            .await
            .expect("release verifier");

        assert!(
            !stale_proof_task
                .await
                .expect("stale proof task")
                .expect("handle stale proof")
        );
        let stats = relay.stats().await;
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.pending_authentications, 1);
        assert_eq!(stats.authentication_rejections_total, 1);
        assert_eq!(stats.stale_challenges_total, 1);

        let replacement_proof =
            udp_relay_proof(&replacement_ticket, &replacement_challenge, &alice)
                .expect("replacement proof");
        assert!(
            relay
                .handle_proof(&relay_socket, source, &replacement_proof)
                .await
                .expect("handle replacement proof")
        );
        let stats = relay.stats().await;
        assert_eq!(stats.active_sessions, 1);
        assert_eq!(stats.pending_authentications, 0);
        assert_eq!(stats.authentication_rejections_total, 1);
        assert_eq!(stats.stale_challenges_total, 1);
    }

    #[tokio::test]
    async fn pairs_ticketed_udp_peers_and_forwards_only_session_datagrams() {
        let key = [44; 32];
        let alice = identity(1);
        let bob = identity(2);
        let alice_ticket = ticket(&key, &alice, &bob, 3, 1_000);
        let bob_ticket = ticket(&key, &bob, &alice, 4, 1_000);
        let rate = NonZeroU64::new(64).expect("nonzero quota");
        let relay = UdpRelayServer::new(
            UdpRelayConfig::new(key)
                .with_max_session_bytes_per_second(rate)
                .with_max_network_bytes_per_second(rate)
                .with_max_device_bytes_per_second(rate),
        );
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let runner = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.run(relay_socket).await.expect("run relay") })
        };
        let alice_socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
        let bob_socket = UdpSocket::bind("127.0.0.1:0").await.expect("bob socket");
        let (alice_proof, _bob_proof) = tokio::join!(
            authenticate(&alice_socket, relay_address, &alice_ticket, &alice),
            authenticate(&bob_socket, relay_address, &bob_ticket, &bob),
        );
        alice_socket
            .send_to(&alice_proof, relay_address)
            .await
            .expect("retry alice proof");
        let mut ready = [0; 64];
        let (ready_length, _) = timeout(Duration::from_secs(1), alice_socket.recv_from(&mut ready))
            .await
            .expect("retry ready timeout")
            .expect("retry ready");
        assert_eq!(
            &ready[..ready_length],
            b"MTUREADY\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09\x09"
        );
        assert_eq!(relay.inner.state.lock().await.bandwidth_buckets.len(), 3);
        tokio::time::sleep(Duration::from_millis(1_050)).await;

        let fresh_ticket = ticket(&key, &alice, &bob, 5, 1_000);
        let fresh_hello =
            udp_relay_hello(&fresh_ticket, &alice.verifying_key().to_bytes()).expect("hello");
        alice_socket
            .send_to(&fresh_hello, relay_address)
            .await
            .expect("send fresh hello");
        let _ = timeout(Duration::from_secs(1), alice_socket.recv(&mut ready))
            .await
            .expect("fresh challenge timeout")
            .expect("fresh challenge");
        assert!(relay.inner.state.lock().await.accepted_proofs.is_empty());

        let mut datagram = Vec::from(UDP_RELAY_DATA_MAGIC.as_slice());
        datagram.extend_from_slice(&[9; 16]);
        datagram.extend_from_slice(b"opaque quic payload");
        alice_socket
            .send_to(&datagram, relay_address)
            .await
            .expect("send data");
        let mut received = [0; 1200];
        let (length, _) = timeout(Duration::from_secs(1), bob_socket.recv_from(&mut received))
            .await
            .expect("forward timeout")
            .expect("forwarded data");
        assert_eq!(&received[..length], datagram);

        for _ in 0..64 {
            alice_socket
                .send_to(&datagram, relay_address)
                .await
                .expect("send quota probe");
            if timeout(Duration::from_millis(20), bob_socket.recv(&mut received))
                .await
                .is_err()
            {
                break;
            }
        }
        let stats = relay.stats().await;
        assert!(stats.forwarded_datagrams_total > 1);
        assert_eq!(stats.rate_limited_datagrams_total, 1);
        assert_eq!(stats.rate_limited_bytes_total, datagram.len() as u64);

        let replay = UdpSocket::bind("127.0.0.1:0").await.expect("replay socket");
        let replay_hello =
            udp_relay_hello(&alice_ticket, &alice.verifying_key().to_bytes()).expect("hello");
        replay
            .send_to(&replay_hello, relay_address)
            .await
            .expect("send replay");
        let (length, _) = timeout(Duration::from_secs(1), replay.recv_from(&mut received))
            .await
            .expect("expired replay response timeout")
            .expect("expired replay response");
        assert_eq!(&received[..length], UDP_RELAY_TICKET_EXPIRED);

        let unregistered = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("unregistered socket");
        unregistered
            .send_to(&datagram, relay_address)
            .await
            .expect("send unauthorized datagram");
        assert!(
            timeout(Duration::from_millis(50), bob_socket.recv(&mut received))
                .await
                .is_err()
        );
        let stats = relay.stats().await;
        assert!(stats.forwarded_datagrams_total > 1);
        assert_eq!(
            stats.dropped_datagrams_total,
            stats.malformed_datagrams_total
                + stats.authentication_rejections_total
                + stats.session_rejections_total
                + stats.capacity_rejections_total
                + stats.auth_rate_limited_total
                + stats.rate_limited_datagrams_total
                + stats.send_errors_total
        );

        relay.shutdown();
        runner.await.expect("relay task");
    }
}

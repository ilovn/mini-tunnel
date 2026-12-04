//! Ticket-authorized opaque TCP relay for end-to-end TLS peer streams.

mod udp;

pub use udp::{
    UdpRelayConfig, UdpRelayServer, UdpRelayStats, is_udp_relay_datagram, udp_relay_hello,
    udp_relay_proof,
};

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ed25519_dalek::{Signature, VerifyingKey};
use mini_tunnel_protocol::{
    RelayTicketClaims, RelayTicketError, relay_auth_signing_bytes, verify_relay_ticket,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch},
};

pub use mini_tunnel_protocol as protocol;

const RELAY_PREFACE: &[u8; 8] = b"MTRELAY1";
const RELAY_CHALLENGE: u8 = 1;
const RELAY_READY: u8 = 2;
const MAX_TICKET_LENGTH: usize = 2048;
const MAX_CONNECTIONS: usize = 256;
const MAX_CONNECTIONS_PER_SOURCE_IP: usize = 32;
const MAX_PENDING_SESSIONS: usize = 128;
const MAX_USED_TICKETS: usize = 16_384;
const MAX_SESSION_BYTES: u64 = 1024 * 1024 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
// The peer connector may spend up to 30 seconds checking advertised TCP candidates before
// requesting a relay ticket. Keep the first authenticated relay connection pending long enough
// for the slower peer to reach Relay, while leaving 5 seconds before Coordinator's 45-second
// pairing-ticket expiry.
pub const DEFAULT_PAIR_TIMEOUT: Duration = Duration::from_secs(40);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);
const MAX_TICKET_LIFETIME_MS: u64 = 120_000;
const COPY_BUFFER_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub ticket_key: [u8; 32],
    /// Optional overlap key accepted for tickets issued before a key rotation.
    pub previous_ticket_key: Option<[u8; 32]>,
    pub max_connections: usize,
    /// Maximum accepted relay handshakes and sessions held by one source IP.
    pub max_connections_per_source_ip: usize,
    pub max_pending_sessions: usize,
    pub pair_timeout: Duration,
    /// Aggregate bytes forwarded in both directions before a paired session is closed.
    pub max_session_bytes: u64,
    /// Optional aggregate bytes-per-second limit shared by both directions of a TCP session.
    pub max_session_bytes_per_second: Option<NonZeroU64>,
    /// Optional aggregate bytes-per-second limit shared by all sessions in one network.
    pub max_network_bytes_per_second: Option<NonZeroU64>,
    /// Optional aggregate bytes-per-second limit shared by all sessions for one network device.
    pub max_device_bytes_per_second: Option<NonZeroU64>,
    /// Time to let established sessions finish after stopping new accepts.
    pub shutdown_grace: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    pub active_connections: usize,
    pub max_connections: usize,
    pub max_connections_per_source_ip: usize,
    pub active_sessions: usize,
    pub accepted_connections_total: u64,
    pub capacity_rejections_total: u64,
    /// Authenticated first-side connections closed because the opposite peer did not arrive.
    pub pairing_timeouts_total: u64,
    pub handshake_failures_total: u64,
    pub handshake_failure_classes: RelayHandshakeFailureStats,
    pub bytes_forwarded_total: u64,
    /// Configured aggregate per-session rate; zero means unlimited.
    pub max_session_bytes_per_second: u64,
    /// Configured aggregate per-network rate; zero means unlimited.
    pub max_network_bytes_per_second: u64,
    /// Configured aggregate per-device rate; zero means unlimited.
    pub max_device_bytes_per_second: u64,
    /// Bytes forwarded after waiting for any configured bandwidth quota.
    pub rate_limited_bytes_total: u64,
}

/// Low-cardinality classifications for failed TCP relay handshakes. These counters never retain
/// source addresses or any handshake material.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayHandshakeFailureStats {
    pub malformed_protocol_total: u64,
    pub ticket_rejections_total: u64,
    pub identity_rejections_total: u64,
    pub pairing_rejections_total: u64,
    pub timeouts_total: u64,
    pub client_disconnects_total: u64,
    pub io_failures_total: u64,
    pub internal_failures_total: u64,
}

impl RelayConfig {
    #[must_use]
    pub fn new(ticket_key: [u8; 32]) -> Self {
        Self {
            ticket_key,
            previous_ticket_key: None,
            max_connections: MAX_CONNECTIONS,
            max_connections_per_source_ip: MAX_CONNECTIONS_PER_SOURCE_IP,
            max_pending_sessions: MAX_PENDING_SESSIONS,
            pair_timeout: DEFAULT_PAIR_TIMEOUT,
            max_session_bytes: MAX_SESSION_BYTES,
            max_session_bytes_per_second: None,
            max_network_bytes_per_second: None,
            max_device_bytes_per_second: None,
            shutdown_grace: SHUTDOWN_GRACE,
        }
    }

    /// Accept tickets authenticated by the previous key until their short expiry.
    #[must_use]
    pub fn with_previous_ticket_key(mut self, key: [u8; 32]) -> Self {
        if key != self.ticket_key {
            self.previous_ticket_key = Some(key);
        }
        self
    }

    /// Set the aggregate bidirectional byte budget for each paired session.
    #[must_use]
    pub fn with_max_session_bytes(mut self, max_bytes: u64) -> Self {
        self.max_session_bytes = max_bytes.max(1);
        self
    }

    /// Limit aggregate bytes forwarded per second in both directions of each TCP session.
    #[must_use]
    pub fn with_max_session_bytes_per_second(mut self, bytes_per_second: NonZeroU64) -> Self {
        self.max_session_bytes_per_second = Some(bytes_per_second);
        self
    }

    /// Limit aggregate bytes forwarded per second across all sessions in each network.
    #[must_use]
    pub fn with_max_network_bytes_per_second(mut self, bytes_per_second: NonZeroU64) -> Self {
        self.max_network_bytes_per_second = Some(bytes_per_second);
        self
    }

    /// Limit aggregate bytes forwarded per second across all sessions for each network device.
    #[must_use]
    pub fn with_max_device_bytes_per_second(mut self, bytes_per_second: NonZeroU64) -> Self {
        self.max_device_bytes_per_second = Some(bytes_per_second);
        self
    }

    /// Limit how many relay handshakes and sessions one source IP can occupy.
    #[must_use]
    pub fn with_max_connections_per_source_ip(mut self, max_connections: usize) -> Self {
        self.max_connections_per_source_ip = max_connections.max(1);
        self
    }

    /// Set the global concurrent relay connection limit.
    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }
}

#[derive(Clone)]
pub struct RelayServer {
    inner: Arc<RelayInner>,
}

struct RelayInner {
    config: RelayConfig,
    state: Mutex<RelayState>,
    next_generation: AtomicU64,
    connections: Arc<Semaphore>,
    source_connections: Arc<SourceConnectionTracker>,
    max_connections: usize,
    max_connections_per_source_ip: usize,
    accepted_connections_total: AtomicU64,
    capacity_rejections_total: AtomicU64,
    pairing_timeouts_total: AtomicU64,
    handshake_failures_total: AtomicU64,
    handshake_failure_classes: RelayHandshakeFailureCounters,
    bytes_forwarded_total: AtomicU64,
    rate_limited_bytes_total: AtomicU64,
    shared_bandwidth: Arc<SharedBandwidthRegistry>,
    shutdown: watch::Sender<bool>,
}

#[derive(Default)]
struct RelayHandshakeFailureCounters {
    malformed_protocol: AtomicU64,
    ticket_rejections: AtomicU64,
    identity_rejections: AtomicU64,
    pairing_rejections: AtomicU64,
    timeouts: AtomicU64,
    client_disconnects: AtomicU64,
    io_failures: AtomicU64,
    internal_failures: AtomicU64,
}

impl RelayHandshakeFailureCounters {
    fn record(&self, class: RelayHandshakeFailureClass) {
        let counter = match class {
            RelayHandshakeFailureClass::MalformedProtocol => &self.malformed_protocol,
            RelayHandshakeFailureClass::TicketRejected => &self.ticket_rejections,
            RelayHandshakeFailureClass::IdentityRejected => &self.identity_rejections,
            RelayHandshakeFailureClass::PairingRejected => &self.pairing_rejections,
            RelayHandshakeFailureClass::Timeout => &self.timeouts,
            RelayHandshakeFailureClass::ClientDisconnect => &self.client_disconnects,
            RelayHandshakeFailureClass::IoFailure => &self.io_failures,
            RelayHandshakeFailureClass::InternalFailure => &self.internal_failures,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RelayHandshakeFailureStats {
        RelayHandshakeFailureStats {
            malformed_protocol_total: self.malformed_protocol.load(Ordering::Relaxed),
            ticket_rejections_total: self.ticket_rejections.load(Ordering::Relaxed),
            identity_rejections_total: self.identity_rejections.load(Ordering::Relaxed),
            pairing_rejections_total: self.pairing_rejections.load(Ordering::Relaxed),
            timeouts_total: self.timeouts.load(Ordering::Relaxed),
            client_disconnects_total: self.client_disconnects.load(Ordering::Relaxed),
            io_failures_total: self.io_failures.load(Ordering::Relaxed),
            internal_failures_total: self.internal_failures.load(Ordering::Relaxed),
        }
    }
}

struct SourceConnectionTracker {
    active: StdMutex<HashMap<IpAddr, usize>>,
    limit: usize,
}

struct SourceConnectionPermit {
    tracker: Arc<SourceConnectionTracker>,
    source: IpAddr,
}

impl SourceConnectionTracker {
    fn try_acquire(self: &Arc<Self>, source: IpAddr) -> Option<SourceConnectionPermit> {
        let source = normalize_source_ip(source);
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = active.entry(source).or_default();
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(SourceConnectionPermit {
            tracker: Arc::clone(self),
            source,
        })
    }
}

impl Drop for SourceConnectionPermit {
    fn drop(&mut self) {
        let mut active = self
            .tracker
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = active.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.source);
            }
        }
    }
}

fn normalize_source_ip(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        source => source,
    }
}

#[derive(Default)]
struct RelayState {
    used_tickets: HashMap<[u8; 16], u64>,
    sessions: HashMap<SessionKey, SessionEntry>,
}

struct SessionEntry {
    generation: u64,
    sender: mpsc::Sender<PendingConnection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    network_id: String,
    session_id: [u8; 16],
    first_device_id: String,
    second_device_id: String,
}

struct PendingConnection {
    claims: RelayTicketClaims,
    stream: TcpStream,
    _connection_permit: OwnedSemaphorePermit,
    _source_permit: SourceConnectionPermit,
}

enum RelaySessionEnd {
    ServerShutdown,
    PeerClosed,
    ForwardError(io::Error),
    SessionTimeout,
}

impl RelayServer {
    #[must_use]
    pub fn new(config: RelayConfig) -> Self {
        let max_connections = config.max_connections.max(1);
        let shared_bandwidth = Arc::new(SharedBandwidthRegistry::new(
            config.max_network_bytes_per_second,
            config.max_device_bytes_per_second,
        ));
        let source_limit = config
            .max_connections_per_source_ip
            .max(1)
            .min(max_connections);
        let (shutdown, _) = watch::channel(false);
        Self {
            inner: Arc::new(RelayInner {
                config,
                state: Mutex::new(RelayState::default()),
                next_generation: AtomicU64::new(1),
                connections: Arc::new(Semaphore::new(max_connections)),
                source_connections: Arc::new(SourceConnectionTracker {
                    active: StdMutex::new(HashMap::new()),
                    limit: source_limit,
                }),
                max_connections,
                max_connections_per_source_ip: source_limit,
                accepted_connections_total: AtomicU64::new(0),
                capacity_rejections_total: AtomicU64::new(0),
                pairing_timeouts_total: AtomicU64::new(0),
                handshake_failures_total: AtomicU64::new(0),
                handshake_failure_classes: RelayHandshakeFailureCounters::default(),
                bytes_forwarded_total: AtomicU64::new(0),
                rate_limited_bytes_total: AtomicU64::new(0),
                shared_bandwidth,
                shutdown,
            }),
        }
    }

    pub async fn stats(&self) -> RelayStats {
        let active_sessions = self.inner.state.lock().await.sessions.len();
        RelayStats {
            active_connections: self
                .inner
                .max_connections
                .saturating_sub(self.inner.connections.available_permits()),
            max_connections: self.inner.max_connections,
            max_connections_per_source_ip: self.inner.max_connections_per_source_ip,
            active_sessions,
            accepted_connections_total: self
                .inner
                .accepted_connections_total
                .load(Ordering::Relaxed),
            capacity_rejections_total: self.inner.capacity_rejections_total.load(Ordering::Relaxed),
            pairing_timeouts_total: self.inner.pairing_timeouts_total.load(Ordering::Relaxed),
            handshake_failures_total: self.inner.handshake_failures_total.load(Ordering::Relaxed),
            handshake_failure_classes: self.inner.handshake_failure_classes.snapshot(),
            bytes_forwarded_total: self.inner.bytes_forwarded_total.load(Ordering::Relaxed),
            max_session_bytes_per_second: self
                .inner
                .config
                .max_session_bytes_per_second
                .map_or(0, NonZeroU64::get),
            max_network_bytes_per_second: self
                .inner
                .config
                .max_network_bytes_per_second
                .map_or(0, NonZeroU64::get),
            max_device_bytes_per_second: self
                .inner
                .config
                .max_device_bytes_per_second
                .map_or(0, NonZeroU64::get),
            rate_limited_bytes_total: self.inner.rate_limited_bytes_total.load(Ordering::Relaxed),
        }
    }

    /// Serve an already-bound TCP listener. Each accepted relay handshake is bounded by a permit.
    pub async fn run(&self, listener: TcpListener) -> io::Result<()> {
        self.run_until(listener, std::future::pending::<()>()).await
    }

    /// Stop accepting when `shutdown` completes, then drain paired sessions for the configured
    /// grace period before cancelling any that remain.
    pub async fn run_until<F>(&self, listener: TcpListener, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        tokio::pin!(shutdown);
        let mut handlers = tokio::task::JoinSet::new();
        let mut accept_error = None;
        'accept: loop {
            tokio::select! {
                _ = &mut shutdown => break,
                Some(_) = handlers.join_next(), if !handlers.is_empty() => {},
                accepted = listener.accept() => {
                    let (stream, remote) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            accept_error = Some(error);
                            break 'accept;
                        }
                    };
                    self.inner.accepted_connections_total.fetch_add(1, Ordering::Relaxed);
                    let Ok(permit) = Arc::clone(&self.inner.connections).try_acquire_owned() else {
                        self.inner.capacity_rejections_total.fetch_add(1, Ordering::Relaxed);
                        drop(stream);
                        continue;
                    };
                    let Some(source_permit) = self
                        .inner
                        .source_connections
                        .try_acquire(remote.ip())
                    else {
                        self.inner.capacity_rejections_total.fetch_add(1, Ordering::Relaxed);
                        drop(stream);
                        drop(permit);
                        continue;
                    };
                    let server = self.clone();
                    handlers.spawn(async move {
                        let result = tokio::time::timeout(
                            AUTH_TIMEOUT,
                            server.handle_connection(stream, permit, source_permit),
                        )
                        .await;
                        let failure = match result {
                            Ok(Ok(())) => None,
                            Ok(Err(error)) => Some(error.failure_class()),
                            Err(_) => Some(RelayHandshakeFailureClass::Timeout),
                        };
                        if let Some(class) = failure {
                            server.inner.handshake_failures_total.fetch_add(1, Ordering::Relaxed);
                            server.inner.handshake_failure_classes.record(class);
                        }
                    });
                }
            }
        }

        let handlers_done = tokio::time::timeout(AUTH_TIMEOUT + Duration::from_secs(1), async {
            while handlers.join_next().await.is_some() {}
        })
        .await;
        if handlers_done.is_err() {
            handlers.abort_all();
        }

        let drain_deadline = tokio::time::Instant::now() + self.inner.config.shutdown_grace;
        loop {
            if self.inner.state.lock().await.sessions.is_empty()
                || tokio::time::Instant::now() >= drain_deadline
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        self.inner.shutdown.send_replace(true);
        let cancel_deadline = tokio::time::Instant::now() + AUTH_TIMEOUT;
        while !self.inner.state.lock().await.sessions.is_empty()
            && tokio::time::Instant::now() < cancel_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        accept_error.map_or(Ok(()), Err)
    }

    async fn handle_connection(
        &self,
        mut stream: TcpStream,
        connection_permit: OwnedSemaphorePermit,
        source_permit: SourceConnectionPermit,
    ) -> Result<(), RelayError> {
        stream.set_nodelay(true)?;
        let mut preface = [0; 8];
        stream.read_exact(&mut preface).await?;
        if &preface != RELAY_PREFACE {
            return Err(RelayError::Protocol);
        }
        let ticket_length = stream.read_u16().await? as usize;
        if ticket_length == 0 || ticket_length > MAX_TICKET_LENGTH {
            return Err(RelayError::Protocol);
        }
        let mut ticket_bytes = vec![0; ticket_length];
        stream.read_exact(&mut ticket_bytes).await?;
        let ticket = std::str::from_utf8(&ticket_bytes).map_err(|_| RelayError::Protocol)?;
        let now_ms = unix_time_ms().ok_or(RelayError::Protocol)?;
        let claims = verify_relay_ticket(&self.inner.config.ticket_key, ticket, now_ms).or_else(
            |current_error| {
                self.inner
                    .config
                    .previous_ticket_key
                    .as_ref()
                    .ok_or(current_error)
                    .and_then(|key| verify_relay_ticket(key, ticket, now_ms))
            },
        )?;
        if claims.expires_at_ms.saturating_sub(now_ms) > MAX_TICKET_LIFETIME_MS {
            return Err(RelayError::InvalidTicket);
        }
        let mut public_key = [0; 32];
        stream.read_exact(&mut public_key).await?;
        if mini_tunnel_protocol::device_id_from_public_key(&public_key) != claims.source_device_id {
            return Err(RelayError::Unauthorized);
        }

        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| RelayError::Entropy)?;
        stream.write_u8(RELAY_CHALLENGE).await?;
        stream.write_all(&challenge).await?;
        let mut signature = [0; 64];
        stream.read_exact(&mut signature).await?;
        let verifying_key =
            VerifyingKey::from_bytes(&public_key).map_err(|_| RelayError::Unauthorized)?;
        verifying_key
            .verify_strict(
                &relay_auth_signing_bytes(ticket, &challenge, &public_key),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| RelayError::Unauthorized)?;

        let pending = PendingConnection {
            claims,
            stream,
            _connection_permit: connection_permit,
            _source_permit: source_permit,
        };
        self.register_connection(pending).await
    }

    async fn register_connection(&self, pending: PendingConnection) -> Result<(), RelayError> {
        let now_ms = unix_time_ms().ok_or(RelayError::Protocol)?;
        let key = session_key(&pending.claims);
        let ticket_id = pending.claims.ticket_id;
        let ticket_expires_at_ms = pending.claims.expires_at_ms;
        let mut state = self.inner.state.lock().await;
        state
            .used_tickets
            .retain(|_, expires_at| *expires_at > now_ms);
        if state.used_tickets.contains_key(&ticket_id) {
            return Err(RelayError::Replay);
        }
        if state.used_tickets.len() >= MAX_USED_TICKETS {
            return Err(RelayError::Busy);
        }
        if !state.sessions.contains_key(&key)
            && state.sessions.len() >= self.inner.config.max_pending_sessions.max(1)
        {
            return Err(RelayError::Busy);
        }
        let sender = if let Some(entry) = state.sessions.get(&key) {
            entry.sender.clone()
        } else {
            let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
            let (sender, receiver) = mpsc::channel(2);
            state.sessions.insert(
                key.clone(),
                SessionEntry {
                    generation,
                    sender: sender.clone(),
                },
            );
            let inner = Arc::clone(&self.inner);
            let key = key.clone();
            tokio::spawn(async move {
                pair_session(inner, key, generation, receiver).await;
            });
            sender
        };
        sender.try_send(pending).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => RelayError::Busy,
            mpsc::error::TrySendError::Closed(_) => RelayError::Busy,
        })?;
        state.used_tickets.insert(ticket_id, ticket_expires_at_ms);
        Ok(())
    }
}

async fn pair_session(
    inner: Arc<RelayInner>,
    key: SessionKey,
    generation: u64,
    mut receiver: mpsc::Receiver<PendingConnection>,
) {
    let mut shutdown = inner.shutdown.subscribe();
    let first = tokio::select! {
        _ = wait_for_shutdown(&mut shutdown) => None,
        result = tokio::time::timeout(inner.config.pair_timeout, receiver.recv()) => result.ok().flatten(),
    };
    let mut first = match first {
        Some(first) => first,
        None => {
            remove_session(&inner, &key, generation).await;
            return;
        }
    };
    let pair_started_at = Instant::now();
    let pair_deadline = tokio::time::Instant::now() + inner.config.pair_timeout;
    let mut pairing_timed_out = false;
    let second = 'wait: loop {
        let mut probe = [0; 1];
        tokio::select! {
            candidate = receiver.recv() => {
                let Some(candidate) = candidate else { break 'wait None; };
                if are_pair_claims_inverse(&first.claims, &candidate.claims) {
                    break 'wait Some(candidate);
                }
                // A session cannot be joined by two connections claiming the same side.
                drop(candidate);
            }
            result = first.stream.peek(&mut probe) => {
                match result {
                    Ok(0) | Err(_) => break 'wait None,
                    Ok(_) => break 'wait None,
                }
            }
            _ = wait_for_shutdown(&mut shutdown) => break 'wait None,
            _ = tokio::time::sleep_until(pair_deadline) => {
                pairing_timed_out = true;
                break 'wait None;
            },
        }
    };
    let mut second = match second {
        Some(second) => second,
        None => {
            if pairing_timed_out {
                inner.pairing_timeouts_total.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    network_id = %key.network_id,
                    first_device_id = %first.claims.source_device_id,
                    second_device_id = %first.claims.target_device_id,
                    wait_ms = pair_started_at.elapsed().as_millis() as u64,
                    reason = "peer_pair_timeout",
                    "authenticated relay connection closed before its peer joined"
                );
            }
            remove_session(&inner, &key, generation).await;
            return;
        }
    };

    let ready = tokio::try_join!(
        first.stream.write_u8(RELAY_READY),
        second.stream.write_u8(RELAY_READY),
    );
    if let Err(error) = ready {
        tracing::warn!(
            network_id = %key.network_id,
            first_device_id = %key.first_device_id,
            second_device_id = %key.second_device_id,
            reason = "ready_write_error",
            error = %error,
            "relay session closed before forwarding started"
        );
    } else {
        let started_at = Instant::now();
        let total_bytes = AtomicU64::new(0);
        let bandwidth_limits = SessionBandwidthLimits::new(&inner, &first.claims, &second.claims);
        let forwarding = SessionForwarding {
            total_bytes: &total_bytes,
            max_bytes: inner.config.max_session_bytes,
            total_forwarded_bytes: &inner.bytes_forwarded_total,
            bandwidth_limits: &bandwidth_limits,
            rate_limited_bytes_total: &inner.rate_limited_bytes_total,
        };
        let copy = async {
            let (mut first_reader, mut first_writer) = tokio::io::split(&mut first.stream);
            let (mut second_reader, mut second_writer) = tokio::io::split(&mut second.stream);
            tokio::try_join!(
                copy_session_bytes(
                    &mut first_reader,
                    &mut second_writer,
                    &key.first_device_id,
                    &key.second_device_id,
                    forwarding,
                ),
                copy_session_bytes(
                    &mut second_reader,
                    &mut first_writer,
                    &key.second_device_id,
                    &key.first_device_id,
                    forwarding,
                ),
            )
        };
        let end = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => RelaySessionEnd::ServerShutdown,
            result = tokio::time::timeout(Duration::from_secs(24 * 60 * 60), copy) => {
                match result {
                    Ok(Ok(_)) => RelaySessionEnd::PeerClosed,
                    Ok(Err(error)) => RelaySessionEnd::ForwardError(error),
                    Err(_) => RelaySessionEnd::SessionTimeout,
                }
            }
        };
        let elapsed_ms = started_at.elapsed().as_millis() as u64;
        let bytes_forwarded = total_bytes.load(Ordering::Relaxed);
        match end {
            RelaySessionEnd::ServerShutdown => tracing::info!(
                network_id = %key.network_id,
                first_device_id = %key.first_device_id,
                second_device_id = %key.second_device_id,
                reason = "server_shutdown",
                elapsed_ms,
                bytes_forwarded,
                "relay session ended"
            ),
            RelaySessionEnd::PeerClosed => tracing::info!(
                network_id = %key.network_id,
                first_device_id = %key.first_device_id,
                second_device_id = %key.second_device_id,
                reason = "peer_closed",
                elapsed_ms,
                bytes_forwarded,
                "relay session ended"
            ),
            RelaySessionEnd::ForwardError(error) => tracing::warn!(
                network_id = %key.network_id,
                first_device_id = %key.first_device_id,
                second_device_id = %key.second_device_id,
                reason = "forward_error",
                error = %error,
                elapsed_ms,
                bytes_forwarded,
                "relay session ended"
            ),
            RelaySessionEnd::SessionTimeout => tracing::warn!(
                network_id = %key.network_id,
                first_device_id = %key.first_device_id,
                second_device_id = %key.second_device_id,
                reason = "session_timeout",
                elapsed_ms,
                bytes_forwarded,
                "relay session ended"
            ),
        }
    }
    remove_session(&inner, &key, generation).await;
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[derive(Clone, Copy)]
struct SessionForwarding<'a> {
    total_bytes: &'a AtomicU64,
    max_bytes: u64,
    total_forwarded_bytes: &'a AtomicU64,
    bandwidth_limits: &'a SessionBandwidthLimits,
    rate_limited_bytes_total: &'a AtomicU64,
}

async fn copy_session_bytes<R, W>(
    reader: &mut R,
    writer: &mut W,
    source_device_id: &str,
    target_device_id: &str,
    forwarding: SessionForwarding<'_>,
) -> io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    let mut copied = 0_u64;
    loop {
        let remaining = forwarding
            .max_bytes
            .saturating_sub(forwarding.total_bytes.load(Ordering::Relaxed));
        if remaining == 0 {
            return Err(io::Error::other("relay session byte limit reached"));
        }
        let read_limit = remaining.min(buffer.len() as u64) as usize;
        let length = tokio::io::AsyncReadExt::read(reader, &mut buffer[..read_limit]).await?;
        if length == 0 {
            tracing::info!(
                source_device_id = %source_device_id,
                target_device_id = %target_device_id,
                bytes_forwarded = copied,
                reason = "peer_stream_eof",
                "relay forwarding direction reached EOF"
            );
            tokio::io::AsyncWriteExt::shutdown(writer).await?;
            return Ok(copied);
        }
        let allowed =
            reserve_session_bytes(forwarding.total_bytes, length as u64, forwarding.max_bytes);
        if allowed > 0 {
            let mut reservation = forwarding
                .bandwidth_limits
                .acquire(source_device_id, target_device_id, allowed as u64)
                .await;
            let was_rate_limited = reservation.was_rate_limited();
            write_reserved(writer, &buffer[..allowed], &mut reservation).await?;
            copied = copied.saturating_add(allowed as u64);
            forwarding
                .total_forwarded_bytes
                .fetch_add(allowed as u64, Ordering::Relaxed);
            if was_rate_limited {
                forwarding
                    .rate_limited_bytes_total
                    .fetch_add(allowed as u64, Ordering::Relaxed);
            }
        }
        if allowed < length {
            return Err(io::Error::other("relay session byte limit reached"));
        }
    }
}

async fn write_reserved<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    reservation: &mut BandwidthReservation,
) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let count = writer.write(&bytes[written..]).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "relay writer accepted zero bytes",
            ));
        }
        written += count;
        reservation.record_written(written as u64);
    }
    Ok(())
}

const TOKEN_NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_RATE_BURST_BYTES: u64 = 64 * 1024;

/// Token bucket state for one independently scoped session, network, or device quota.
struct BandwidthRateLimiter {
    rate_bytes_per_second: NonZeroU64,
    bucket: Mutex<TokenBucket>,
    pending_refund_bytes: AtomicU64,
    reservation_generation: AtomicU64,
    reservation_changed: tokio::sync::Notify,
}

impl BandwidthRateLimiter {
    fn new(rate_bytes_per_second: NonZeroU64) -> Self {
        let now = Instant::now();
        let burst_bytes = rate_bytes_per_second.get().min(MAX_RATE_BURST_BYTES);
        Self {
            rate_bytes_per_second,
            bucket: Mutex::new(TokenBucket::new(rate_bytes_per_second, burst_bytes, now)),
            pending_refund_bytes: AtomicU64::new(0),
            reservation_generation: AtomicU64::new(0),
            reservation_changed: tokio::sync::Notify::new(),
        }
    }

    async fn acquire(self: &Arc<Self>, bytes: u64) -> RateReservation {
        let mut reservation = RateReservation {
            limiter: Arc::clone(self),
            bytes,
            committed_bytes: 0,
            was_rate_limited: false,
        };
        let mut observed_generation = self.reservation_generation.load(Ordering::Acquire);
        let mut wait = self.reserve(bytes).await;
        reservation.was_rate_limited = !wait.is_zero();

        loop {
            let changed = self.reservation_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();

            let latest_generation = self.reservation_generation.load(Ordering::Acquire);
            if latest_generation != observed_generation {
                observed_generation = latest_generation;
                wait = reservation.reschedule().await;
                continue;
            }

            if wait.is_zero() {
                return reservation;
            }

            tokio::select! {
                biased;
                () = changed => {
                    observed_generation = self.reservation_generation.load(Ordering::Acquire);
                    wait = reservation.reschedule().await;
                }
                () = tokio::time::sleep(wait) => return reservation,
            }
        }
    }

    async fn reserve(&self, bytes: u64) -> Duration {
        let now = Instant::now();
        let mut bucket = self.bucket.lock().await;
        let refund = self.pending_refund_bytes.swap(0, Ordering::AcqRel);
        bucket.refund_at(now, refund, self.rate_bytes_per_second);
        bucket.reserve_at(now, bytes, self.rate_bytes_per_second)
    }

    fn refund(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.pending_refund_bytes.fetch_add(bytes, Ordering::AcqRel);
        self.reservation_generation.fetch_add(1, Ordering::AcqRel);
        self.reservation_changed.notify_waiters();
    }
}

/// A token reservation is charged only for the bytes the relay successfully writes.
/// Dropping an incomplete reservation refunds its unused bytes and wakes affected waiters.
struct RateReservation {
    limiter: Arc<BandwidthRateLimiter>,
    bytes: u64,
    committed_bytes: u64,
    was_rate_limited: bool,
}

impl RateReservation {
    async fn reschedule(&mut self) -> Duration {
        // The previous reservation is already queued for refund. Mark it committed locally while
        // waiting for the bucket lock so cancellation cannot enqueue the same refund twice.
        self.committed_bytes = self.bytes;
        self.limiter.refund_without_wakeup(self.bytes);
        let wait = self.limiter.reserve(self.bytes).await;
        self.committed_bytes = 0;
        self.was_rate_limited |= !wait.is_zero();
        wait
    }
}

impl Drop for RateReservation {
    fn drop(&mut self) {
        self.limiter
            .refund(self.bytes.saturating_sub(self.committed_bytes));
    }
}

impl BandwidthRateLimiter {
    fn refund_without_wakeup(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.pending_refund_bytes.fetch_add(bytes, Ordering::AcqRel);
    }
}

struct BandwidthReservation {
    reservations: Vec<RateReservation>,
    committed_bytes: u64,
    was_rate_limited: bool,
}

impl BandwidthReservation {
    fn was_rate_limited(&self) -> bool {
        self.was_rate_limited
    }

    fn record_written(&mut self, cumulative_bytes: u64) {
        self.committed_bytes = cumulative_bytes;
        for reservation in &mut self.reservations {
            reservation.committed_bytes = cumulative_bytes.min(reservation.bytes);
        }
    }
}

/// Integer token-bucket accounting. Negative tokens represent bytes reserved by concurrent
/// directions. Refunds restore capacity and wake affected waiters to recalculate their deadlines.
struct TokenBucket {
    burst_bytes: u64,
    tokens: i128,
    last_refill: Instant,
    refill_remainder: u128,
}

impl TokenBucket {
    fn new(rate_bytes_per_second: NonZeroU64, burst_bytes: u64, now: Instant) -> Self {
        let burst_bytes = burst_bytes.max(1);
        debug_assert!(burst_bytes <= rate_bytes_per_second.get());
        Self {
            burst_bytes,
            tokens: i128::from(burst_bytes),
            last_refill: now,
            refill_remainder: 0,
        }
    }

    fn reserve_at(
        &mut self,
        now: Instant,
        requested_bytes: u64,
        rate_bytes_per_second: NonZeroU64,
    ) -> Duration {
        self.refill_at(now, rate_bytes_per_second);
        self.tokens = self.tokens.saturating_sub(i128::from(requested_bytes));
        if self.tokens >= 0 {
            return Duration::ZERO;
        }

        let debt = self.tokens.unsigned_abs();
        let numerator = debt
            .saturating_mul(TOKEN_NANOS_PER_SECOND)
            .saturating_sub(self.refill_remainder);
        let rate = u128::from(rate_bytes_per_second.get());
        let wait_nanos = numerator.saturating_add(rate - 1) / rate;
        Duration::from_nanos(u64::try_from(wait_nanos).unwrap_or(u64::MAX))
    }

    fn refund_at(&mut self, now: Instant, refund_bytes: u64, rate_bytes_per_second: NonZeroU64) {
        if refund_bytes == 0 {
            return;
        }
        self.refill_at(now, rate_bytes_per_second);
        self.tokens = self
            .tokens
            .saturating_add(i128::from(refund_bytes))
            .min(i128::from(self.burst_bytes));
        if self.tokens == i128::from(self.burst_bytes) {
            self.refill_remainder = 0;
        }
    }

    fn refill_at(&mut self, now: Instant, rate_bytes_per_second: NonZeroU64) {
        let elapsed_nanos = now.saturating_duration_since(self.last_refill).as_nanos();
        let scaled_refill = elapsed_nanos
            .saturating_mul(u128::from(rate_bytes_per_second.get()))
            .saturating_add(self.refill_remainder);
        let refill_bytes = scaled_refill / TOKEN_NANOS_PER_SECOND;
        self.refill_remainder = scaled_refill % TOKEN_NANOS_PER_SECOND;
        let refill_bytes = i128::try_from(refill_bytes).unwrap_or(i128::MAX);
        self.tokens = self
            .tokens
            .saturating_add(refill_bytes)
            .min(i128::from(self.burst_bytes));
        if self.tokens == i128::from(self.burst_bytes) {
            self.refill_remainder = 0;
        }
        self.last_refill = now;
    }
}

struct SessionBandwidthLimits {
    session: Option<Arc<BandwidthRateLimiter>>,
    shared: Option<SharedRateLimitLease>,
}

impl SessionBandwidthLimits {
    fn new(inner: &RelayInner, first: &RelayTicketClaims, second: &RelayTicketClaims) -> Self {
        Self {
            session: inner
                .config
                .max_session_bytes_per_second
                .map(|rate| Arc::new(BandwidthRateLimiter::new(rate))),
            shared: inner.shared_bandwidth.lease(first, second),
        }
    }

    async fn acquire(
        &self,
        source_device_id: &str,
        target_device_id: &str,
        bytes: u64,
    ) -> BandwidthReservation {
        let mut reservations = Vec::with_capacity(4);
        if let Some(limiter) = &self.session {
            reservations.push(limiter.acquire(bytes).await);
        }
        if let Some(shared) = &self.shared {
            let shared_reservation = shared
                .acquire(source_device_id, target_device_id, bytes)
                .await;
            reservations.extend(shared_reservation.reservations);
        }
        let was_rate_limited = reservations
            .iter()
            .any(|reservation| reservation.was_rate_limited);
        BandwidthReservation {
            reservations,
            committed_bytes: 0,
            was_rate_limited,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SharedRateLimitKey {
    Network(String),
    Device {
        network_id: String,
        device_id: String,
    },
}

struct SharedRateLimitEntry {
    limiter: Arc<BandwidthRateLimiter>,
    active_sessions: usize,
}

/// Shared rate buckets are retained only while at least one paired session uses their key.
struct SharedBandwidthRegistry {
    network_rate: Option<NonZeroU64>,
    device_rate: Option<NonZeroU64>,
    entries: StdMutex<HashMap<SharedRateLimitKey, SharedRateLimitEntry>>,
}

impl SharedBandwidthRegistry {
    fn new(network_rate: Option<NonZeroU64>, device_rate: Option<NonZeroU64>) -> Self {
        Self {
            network_rate,
            device_rate,
            entries: StdMutex::new(HashMap::new()),
        }
    }

    fn lease(
        self: &Arc<Self>,
        first: &RelayTicketClaims,
        second: &RelayTicketClaims,
    ) -> Option<SharedRateLimitLease> {
        if self.network_rate.is_none() && self.device_rate.is_none() {
            return None;
        }
        debug_assert_eq!(first.network_id, second.network_id);

        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut keys = Vec::with_capacity(3);
        let network_limiter = self.network_rate.map(|rate| {
            let key = SharedRateLimitKey::Network(first.network_id.clone());
            let limiter = acquire_shared_limiter(&mut entries, &key, rate);
            keys.push(key);
            limiter
        });
        let mut device_limiters = HashMap::with_capacity(2);
        if let Some(rate) = self.device_rate {
            for device_id in [
                first.source_device_id.as_str(),
                first.target_device_id.as_str(),
            ] {
                let key = SharedRateLimitKey::Device {
                    network_id: first.network_id.clone(),
                    device_id: device_id.to_owned(),
                };
                if keys.contains(&key) {
                    continue;
                }
                let limiter = acquire_shared_limiter(&mut entries, &key, rate);
                keys.push(key);
                device_limiters.insert(device_id.to_owned(), limiter);
            }
        }
        drop(entries);
        Some(SharedRateLimitLease {
            registry: Arc::clone(self),
            keys,
            network_limiter,
            device_limiters,
        })
    }
}

fn acquire_shared_limiter(
    entries: &mut HashMap<SharedRateLimitKey, SharedRateLimitEntry>,
    key: &SharedRateLimitKey,
    rate: NonZeroU64,
) -> Arc<BandwidthRateLimiter> {
    if let Some(entry) = entries.get_mut(key) {
        entry.active_sessions = entry.active_sessions.saturating_add(1);
        return Arc::clone(&entry.limiter);
    }
    let limiter = Arc::new(BandwidthRateLimiter::new(rate));
    entries.insert(
        key.clone(),
        SharedRateLimitEntry {
            limiter: Arc::clone(&limiter),
            active_sessions: 1,
        },
    );
    limiter
}

struct SharedRateLimitLease {
    registry: Arc<SharedBandwidthRegistry>,
    keys: Vec<SharedRateLimitKey>,
    network_limiter: Option<Arc<BandwidthRateLimiter>>,
    device_limiters: HashMap<String, Arc<BandwidthRateLimiter>>,
}

impl SharedRateLimitLease {
    async fn acquire(
        &self,
        source_device_id: &str,
        target_device_id: &str,
        bytes: u64,
    ) -> BandwidthReservation {
        let mut reservations = Vec::with_capacity(3);
        if let Some(limiter) = &self.network_limiter {
            reservations.push(limiter.acquire(bytes).await);
        }
        for device_id in [source_device_id, target_device_id] {
            if let Some(limiter) = self.device_limiters.get(device_id) {
                reservations.push(limiter.acquire(bytes).await);
            }
        }
        let was_rate_limited = reservations
            .iter()
            .any(|reservation| reservation.was_rate_limited);
        BandwidthReservation {
            reservations,
            committed_bytes: 0,
            was_rate_limited,
        }
    }
}

impl Drop for SharedRateLimitLease {
    fn drop(&mut self) {
        let mut entries = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for key in &self.keys {
            let should_remove = if let Some(entry) = entries.get_mut(key) {
                if entry.active_sessions <= 1 {
                    true
                } else {
                    entry.active_sessions -= 1;
                    false
                }
            } else {
                false
            };
            if should_remove {
                entries.remove(key);
            }
        }
    }
}

fn reserve_session_bytes(total_bytes: &AtomicU64, requested: u64, limit: u64) -> usize {
    let mut current = total_bytes.load(Ordering::Relaxed);
    loop {
        let reserved = requested.min(limit.saturating_sub(current));
        match total_bytes.compare_exchange_weak(
            current,
            current + reserved,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return reserved as usize,
            Err(actual) => current = actual,
        }
    }
}

async fn remove_session(inner: &RelayInner, key: &SessionKey, generation: u64) {
    let mut state = inner.state.lock().await;
    if state
        .sessions
        .get(key)
        .is_some_and(|entry| entry.generation == generation)
    {
        state.sessions.remove(key);
    }
}

fn session_key(claims: &RelayTicketClaims) -> SessionKey {
    let (first_device_id, second_device_id) = if claims.source_device_id < claims.target_device_id {
        (
            claims.source_device_id.clone(),
            claims.target_device_id.clone(),
        )
    } else {
        (
            claims.target_device_id.clone(),
            claims.source_device_id.clone(),
        )
    };
    SessionKey {
        network_id: claims.network_id.clone(),
        session_id: claims.session_id,
        first_device_id,
        second_device_id,
    }
}

fn are_pair_claims_inverse(left: &RelayTicketClaims, right: &RelayTicketClaims) -> bool {
    left.network_id == right.network_id
        && left.session_id == right.session_id
        && left.source_device_id == right.target_device_id
        && left.target_device_id == right.source_device_id
}

pub fn unix_time_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayHandshakeFailureClass {
    MalformedProtocol,
    TicketRejected,
    IdentityRejected,
    PairingRejected,
    Timeout,
    ClientDisconnect,
    IoFailure,
    InternalFailure,
}

#[derive(Debug, thiserror::Error)]
enum RelayError {
    #[error("invalid relay protocol preface")]
    Protocol,
    #[error("invalid or expired relay ticket")]
    InvalidTicket,
    #[error("relay ticket verification failed: {0}")]
    Ticket(#[from] RelayTicketError),
    #[error("relay client identity is not authorized by ticket")]
    Unauthorized,
    #[error("relay ticket has already been used")]
    Replay,
    #[error("relay capacity is full")]
    Busy,
    #[error("secure random generation failed")]
    Entropy,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl RelayError {
    fn failure_class(&self) -> RelayHandshakeFailureClass {
        match self {
            Self::Protocol => RelayHandshakeFailureClass::MalformedProtocol,
            Self::InvalidTicket | Self::Ticket(_) => RelayHandshakeFailureClass::TicketRejected,
            Self::Unauthorized => RelayHandshakeFailureClass::IdentityRejected,
            Self::Replay | Self::Busy => RelayHandshakeFailureClass::PairingRejected,
            Self::Entropy => RelayHandshakeFailureClass::InternalFailure,
            Self::Io(error) => match error.kind() {
                io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe => RelayHandshakeFailureClass::ClientDisconnect,
                _ => RelayHandshakeFailureClass::IoFailure,
            },
        }
    }
}

/// Bind and run a relay process.
pub async fn serve(address: SocketAddr, ticket_key: [u8; 32]) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    RelayServer::new(RelayConfig::new(ticket_key))
        .run(listener)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use mini_tunnel_protocol::{RELAY_TICKET_VERSION, RelayTicketClaims, issue_relay_ticket};
    use std::net::Ipv4Addr;

    fn identity(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn session_bandwidth_bucket_allows_burst_then_refills_at_configured_rate() {
        let started = Instant::now();
        let rate = NonZeroU64::new(10).expect("nonzero rate");
        let mut bucket = TokenBucket::new(rate, 8, started);

        assert_eq!(bucket.reserve_at(started, 8, rate), Duration::ZERO);
        assert_eq!(
            bucket.reserve_at(started, 1, rate),
            Duration::from_millis(100)
        );

        let mut fractional_refill = TokenBucket::new(rate, 8, started);
        assert_eq!(
            fractional_refill.reserve_at(started, 8, rate),
            Duration::ZERO
        );
        assert_eq!(
            fractional_refill.reserve_at(started, 1, rate),
            Duration::from_millis(100)
        );
        assert_eq!(
            fractional_refill.reserve_at(started + Duration::from_millis(50), 1, rate),
            Duration::from_millis(150)
        );

        let mut refill = TokenBucket::new(rate, 8, started);
        assert_eq!(refill.reserve_at(started, 8, rate), Duration::ZERO);
        assert_eq!(
            refill.reserve_at(started + Duration::from_millis(500), 5, rate),
            Duration::ZERO
        );
        assert_eq!(
            refill.reserve_at(started + Duration::from_millis(500), 1, rate),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn both_relay_directions_reserve_from_one_ordered_session_budget() {
        let started = Instant::now();
        let rate = NonZeroU64::new(10).expect("nonzero rate");
        let mut shared = TokenBucket::new(rate, 8, started);
        assert_eq!(shared.reserve_at(started, 8, rate), Duration::ZERO);

        // Requests from opposite directions share the same state, so the second cannot
        // receive another independent burst.
        assert_eq!(
            shared.reserve_at(started, 4, rate),
            Duration::from_millis(400)
        );
        assert_eq!(
            shared.reserve_at(started, 4, rate),
            Duration::from_millis(800)
        );
    }

    #[tokio::test]
    async fn cancelling_a_waiter_does_not_hold_the_lock_or_affect_another_session() {
        let rate = NonZeroU64::new(10).expect("nonzero rate");
        let closing_session = Arc::new(BandwidthRateLimiter::new(rate));
        let mut initial = closing_session.acquire(10).await;
        assert!(!initial.was_rate_limited);
        initial.committed_bytes = initial.bytes;
        let waiting_session = Arc::clone(&closing_session);
        let waiter = tokio::spawn(async move { waiting_session.acquire(1).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if closing_session
                    .bucket
                    .try_lock()
                    .is_ok_and(|bucket| bucket.tokens < 0)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("waiter should reserve tokens before sleeping");
        assert!(closing_session.bucket.try_lock().is_ok());
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));

        let next_session = Arc::new(BandwidthRateLimiter::new(rate));
        let mut initial = next_session.acquire(10).await;
        assert!(!initial.was_rate_limited);
        initial.committed_bytes = initial.bytes;
    }

    #[tokio::test]
    async fn cancelling_earlier_shared_quota_waiter_releases_later_waiter_deadline() {
        let rate = NonZeroU64::new(10).expect("nonzero rate");
        let limiter = Arc::new(BandwidthRateLimiter::new(rate));
        let mut initial = limiter.acquire(10).await;
        assert!(!initial.was_rate_limited, "consume initial burst");
        initial.committed_bytes = initial.bytes;

        let earlier_limiter = Arc::clone(&limiter);
        let earlier = tokio::spawn(async move { earlier_limiter.acquire(10).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if limiter.bucket.lock().await.tokens <= -10 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("earlier waiter should reserve shared quota");

        let later_limiter = Arc::clone(&limiter);
        let later = tokio::spawn(async move {
            let mut reservation = later_limiter.acquire(10).await;
            reservation.committed_bytes = reservation.bytes;
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if limiter.bucket.lock().await.tokens <= -20 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("later waiter should reserve behind the earlier waiter");

        earlier.abort();
        assert!(matches!(earlier.await, Err(error) if error.is_cancelled()));
        tokio::time::timeout(Duration::from_millis(1500), later)
            .await
            .expect("later waiter should be rescheduled after cancelled reservation")
            .expect("later waiter task should complete");
    }

    #[tokio::test]
    async fn cancelling_later_shared_quota_waiter_preserves_earlier_deadline() {
        let rate = NonZeroU64::new(10).expect("nonzero rate");
        let limiter = Arc::new(BandwidthRateLimiter::new(rate));
        let mut initial = limiter.acquire(10).await;
        initial.committed_bytes = initial.bytes;

        let earlier_limiter = Arc::clone(&limiter);
        let earlier = tokio::spawn(async move {
            let mut reservation = earlier_limiter.acquire(10).await;
            reservation.committed_bytes = reservation.bytes;
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if limiter.bucket.lock().await.tokens <= -10 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("earlier waiter should reserve shared quota");

        let later_limiter = Arc::clone(&limiter);
        let later = tokio::spawn(async move { later_limiter.acquire(10).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if limiter.bucket.lock().await.tokens <= -20 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("later waiter should reserve behind the earlier waiter");

        later.abort();
        assert!(matches!(later.await, Err(error) if error.is_cancelled()));
        tokio::time::timeout(Duration::from_millis(1500), earlier)
            .await
            .expect("cancelling later reservation must not extend earlier wait")
            .expect("earlier waiter task should complete");
    }

    #[tokio::test]
    async fn partial_relay_write_refunds_only_unwritten_bytes_across_shared_buckets() {
        let rate = NonZeroU64::new(20).expect("nonzero rate");
        let registry = Arc::new(SharedBandwidthRegistry::new(Some(rate), Some(rate)));
        let a = identity(95);
        let b = identity(96);
        let (a_to_b, b_to_a) = pair_claims(&a, &b, "partial-write-net", 8, 11);
        let lease = registry.lease(&a_to_b, &b_to_a).expect("quota lease");
        let mut reservations = lease
            .acquire(&a_to_b.source_device_id, &a_to_b.target_device_id, 12)
            .await;
        assert!(!reservations.was_rate_limited());
        reservations.record_written(5);

        let network = reservations.reservations[0].limiter.clone();
        let device_a = reservations.reservations[1].limiter.clone();
        let device_b = reservations.reservations[2].limiter.clone();
        drop(reservations);

        for limiter in [network, device_a, device_b] {
            assert_eq!(limiter.pending_refund_bytes.load(Ordering::Acquire), 7);
            let wait = limiter.reserve(15).await;
            assert_eq!(wait, Duration::ZERO, "only five bytes remain charged");
        }
    }

    #[tokio::test]
    async fn cancellation_while_waiting_for_device_quota_refunds_prior_network_reservation() {
        let network_rate = NonZeroU64::new(1_000).expect("nonzero network rate");
        let device_rate = NonZeroU64::new(1).expect("nonzero device rate");
        let registry = Arc::new(SharedBandwidthRegistry::new(
            Some(network_rate),
            Some(device_rate),
        ));
        let a = identity(97);
        let b = identity(98);
        let (a_to_b, b_to_a) = pair_claims(&a, &b, "multi-bucket-cancel-net", 9, 13);
        let lease = registry.lease(&a_to_b, &b_to_a).expect("quota lease");
        let network = Arc::clone(lease.network_limiter.as_ref().expect("network limiter"));
        let device_a = Arc::clone(
            lease
                .device_limiters
                .get(&a_to_b.source_device_id)
                .expect("source device limiter"),
        );

        let mut network_use = network.acquire(1_000).await;
        network_use.committed_bytes = 1_000;
        let mut device_use = device_a.acquire(1).await;
        device_use.committed_bytes = 1;

        let waiting_lease = lease;
        let waiting = tokio::spawn(async move {
            waiting_lease
                .acquire(&a_to_b.source_device_id, &a_to_b.target_device_id, 2_000)
                .await
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if network.bucket.lock().await.tokens <= -1_000 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("waiter should reserve network quota");

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if device_a.bucket.lock().await.tokens < -1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("waiter should advance from network quota to device quota");

        waiting.abort();
        assert!(matches!(waiting.await, Err(error) if error.is_cancelled()));
        assert_eq!(network.pending_refund_bytes.load(Ordering::Acquire), 2_000);
        assert_eq!(device_a.pending_refund_bytes.load(Ordering::Acquire), 2_000);
    }

    #[test]
    fn handshake_failures_are_classified_without_sensitive_labels() {
        assert_eq!(
            RelayError::Protocol.failure_class(),
            RelayHandshakeFailureClass::MalformedProtocol
        );
        assert_eq!(
            RelayError::InvalidTicket.failure_class(),
            RelayHandshakeFailureClass::TicketRejected
        );
        assert_eq!(
            RelayError::Unauthorized.failure_class(),
            RelayHandshakeFailureClass::IdentityRejected
        );
        assert_eq!(
            RelayError::Replay.failure_class(),
            RelayHandshakeFailureClass::PairingRejected
        );
        assert_eq!(
            RelayError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)).failure_class(),
            RelayHandshakeFailureClass::ClientDisconnect
        );
        assert_eq!(
            RelayError::Io(io::Error::other("test error")).failure_class(),
            RelayHandshakeFailureClass::IoFailure
        );

        let counters = RelayHandshakeFailureCounters::default();
        for class in [
            RelayHandshakeFailureClass::MalformedProtocol,
            RelayHandshakeFailureClass::TicketRejected,
            RelayHandshakeFailureClass::IdentityRejected,
            RelayHandshakeFailureClass::PairingRejected,
            RelayHandshakeFailureClass::Timeout,
            RelayHandshakeFailureClass::ClientDisconnect,
            RelayHandshakeFailureClass::IoFailure,
            RelayHandshakeFailureClass::InternalFailure,
        ] {
            counters.record(class);
        }
        assert_eq!(
            counters.snapshot(),
            RelayHandshakeFailureStats {
                malformed_protocol_total: 1,
                ticket_rejections_total: 1,
                identity_rejections_total: 1,
                pairing_rejections_total: 1,
                timeouts_total: 1,
                client_disconnects_total: 1,
                io_failures_total: 1,
                internal_failures_total: 1,
            }
        );
    }

    #[tokio::test]
    async fn malformed_public_handshake_increments_aggregate_and_protocol_counter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(RelayConfig::new([31; 32]));
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut client = TcpStream::connect(address).await.expect("connect relay");
        client
            .write_all(b"BADPREFX")
            .await
            .expect("send malformed preface");
        drop(client);

        tokio::time::timeout(Duration::from_secs(1), async {
            while observed_relay.stats().await.handshake_failures_total == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("malformed handshake counter timeout");
        let stats = observed_relay.stats().await;
        assert_eq!(stats.handshake_failures_total, 1);
        assert_eq!(stats.handshake_failure_classes.malformed_protocol_total, 1);
        assert_eq!(stats.handshake_failure_classes.client_disconnects_total, 0);

        relay_task.abort();
    }

    fn claims(source: &SigningKey, target: &SigningKey, ticket_id: u8) -> RelayTicketClaims {
        RelayTicketClaims {
            version: RELAY_TICKET_VERSION,
            network_id: "relay-test-net".to_owned(),
            source_device_id: mini_tunnel_protocol::device_id_from_public_key(
                &source.verifying_key().to_bytes(),
            ),
            target_device_id: mini_tunnel_protocol::device_id_from_public_key(
                &target.verifying_key().to_bytes(),
            ),
            session_id: [9; 16],
            ticket_id: [ticket_id; 16],
            expires_at_ms: unix_time_ms().unwrap() + 30_000,
        }
    }

    fn pair_claims(
        source: &SigningKey,
        target: &SigningKey,
        network_id: &str,
        session_id: u8,
        ticket_id: u8,
    ) -> (RelayTicketClaims, RelayTicketClaims) {
        let mut source_claims = claims(source, target, ticket_id);
        source_claims.network_id = network_id.to_owned();
        source_claims.session_id = [session_id; 16];
        let mut target_claims = claims(target, source, ticket_id.wrapping_add(1));
        target_claims.network_id = network_id.to_owned();
        target_claims.session_id = [session_id; 16];
        (source_claims, target_claims)
    }

    fn reserve_limiter_at(limiter: &BandwidthRateLimiter, now: Instant, bytes: u64) -> Duration {
        limiter
            .bucket
            .try_lock()
            .expect("test owns limiter bucket")
            .reserve_at(now, bytes, limiter.rate_bytes_per_second)
    }

    #[test]
    fn relay_bandwidth_quotas_are_unlimited_by_default() {
        let config = RelayConfig::new([80; 32]);
        assert_eq!(config.max_session_bytes_per_second, None);
        assert_eq!(config.max_network_bytes_per_second, None);
        assert_eq!(config.max_device_bytes_per_second, None);
    }

    #[test]
    fn shared_rate_buckets_are_aggregated_namespaced_and_released_with_sessions() {
        let rate = NonZeroU64::new(8).expect("nonzero rate");
        let registry = Arc::new(SharedBandwidthRegistry::new(Some(rate), Some(rate)));
        let a = identity(81);
        let b = identity(82);
        let c = identity(83);
        let (a_to_b, b_to_a) = pair_claims(&a, &b, "network-one", 1, 1);
        let (a_to_c, c_to_a) = pair_claims(&a, &c, "network-one", 2, 3);
        let (a_to_b_other_network, b_to_a_other_network) = pair_claims(&a, &b, "network-two", 3, 5);

        let first = registry.lease(&a_to_b, &b_to_a).expect("first quota lease");
        let second = registry
            .lease(&a_to_c, &c_to_a)
            .expect("second quota lease");
        let other_network = registry
            .lease(&a_to_b_other_network, &b_to_a_other_network)
            .expect("other-network quota lease");

        let first_network = first.network_limiter.as_ref().expect("network limiter");
        let second_network = second.network_limiter.as_ref().expect("network limiter");
        let isolated_network = other_network
            .network_limiter
            .as_ref()
            .expect("other network limiter");
        assert!(Arc::ptr_eq(first_network, second_network));
        assert!(!Arc::ptr_eq(first_network, isolated_network));

        let first_a = first.device_limiters.get(&a_to_b.source_device_id).unwrap();
        let second_a = second
            .device_limiters
            .get(&a_to_c.source_device_id)
            .unwrap();
        let first_b = first.device_limiters.get(&a_to_b.target_device_id).unwrap();
        let second_c = second
            .device_limiters
            .get(&a_to_c.target_device_id)
            .unwrap();
        let other_network_a = other_network
            .device_limiters
            .get(&a_to_b_other_network.source_device_id)
            .unwrap();
        let other_network_b = other_network
            .device_limiters
            .get(&a_to_b_other_network.target_device_id)
            .unwrap();
        assert!(Arc::ptr_eq(first_a, second_a));
        assert!(!Arc::ptr_eq(first_b, second_c));
        assert!(!Arc::ptr_eq(first_b, other_network_b));
        assert!(!Arc::ptr_eq(first_a, other_network_a));

        // A network bucket and a per-device bucket each grant only one shared burst, including
        // reservations made by another session (and thus the opposite relay copy direction).
        // Use an instant before both buckets were created so there is no fractional refill
        // between deterministic reservations.
        let now = Instant::now() - Duration::from_secs(1);
        assert_eq!(reserve_limiter_at(first_network, now, 8), Duration::ZERO);
        assert_eq!(
            reserve_limiter_at(second_network, now, 1),
            Duration::from_millis(125)
        );
        assert_eq!(reserve_limiter_at(first_a, now, 8), Duration::ZERO);
        assert_eq!(
            reserve_limiter_at(second_a, now, 1),
            Duration::from_millis(125)
        );

        assert_eq!(registry.entries.lock().unwrap().len(), 7);
        drop(first);
        let entries = registry.entries.lock().unwrap();
        assert_eq!(entries.len(), 6);
        assert!(!entries.contains_key(&SharedRateLimitKey::Device {
            network_id: "network-one".to_owned(),
            device_id: a_to_b.target_device_id.clone(),
        }));
        drop(entries);
        drop(second);
        drop(other_network);
        assert!(registry.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn shared_rate_lease_releases_registry_state_when_owner_is_cancelled() {
        let rate = NonZeroU64::new(1).expect("nonzero rate");
        let registry = Arc::new(SharedBandwidthRegistry::new(Some(rate), Some(rate)));
        let a = identity(86);
        let b = identity(87);
        let (a_to_b, b_to_a) = pair_claims(&a, &b, "network-one", 5, 9);
        let lease = registry.lease(&a_to_b, &b_to_a).expect("quota lease");
        assert_eq!(registry.entries.lock().unwrap().len(), 3);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let owner = tokio::spawn(async move {
            let _lease = lease;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.expect("lease owner started");
        owner.abort();
        assert!(owner.await.expect_err("owner was cancelled").is_cancelled());
        assert!(registry.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn shared_device_quota_applies_when_traffic_direction_reverses() {
        let rate = NonZeroU64::new(1).expect("nonzero rate");
        let registry = Arc::new(SharedBandwidthRegistry::new(None, Some(rate)));
        let a = identity(84);
        let b = identity(85);
        let (a_to_b, b_to_a) = pair_claims(&a, &b, "network-one", 4, 7);
        let lease = registry.lease(&a_to_b, &b_to_a).expect("quota lease");

        let mut first = lease
            .acquire(&a_to_b.source_device_id, &a_to_b.target_device_id, 1)
            .await;
        assert!(!first.was_rate_limited());
        first.record_written(1);
        let mut reverse = tokio::time::timeout(
            Duration::from_secs(4),
            lease.acquire(&a_to_b.target_device_id, &a_to_b.source_device_id, 1),
        )
        .await
        .expect("reverse direction remains bounded");
        assert!(reverse.was_rate_limited());
        reverse.record_written(1);
    }

    async fn connect_and_authenticate(
        relay: SocketAddr,
        ticket: &str,
        identity: &SigningKey,
    ) -> TcpStream {
        let mut stream = TcpStream::connect(relay).await.expect("connect relay");
        stream
            .write_all(RELAY_PREFACE)
            .await
            .expect("write preface");
        stream
            .write_u16(ticket.len() as u16)
            .await
            .expect("write ticket length");
        stream
            .write_all(ticket.as_bytes())
            .await
            .expect("write ticket");
        let public_key = identity.verifying_key().to_bytes();
        stream
            .write_all(&public_key)
            .await
            .expect("write public key");
        assert_eq!(
            stream.read_u8().await.expect("challenge status"),
            RELAY_CHALLENGE
        );
        let mut challenge = [0; 32];
        stream
            .read_exact(&mut challenge)
            .await
            .expect("read challenge");
        let mut message = relay_auth_signing_bytes(ticket, &challenge, &public_key);
        let signature = identity.sign(&message).to_bytes();
        message.fill(0);
        stream.write_all(&signature).await.expect("write proof");
        stream
    }

    async fn connect_pair(
        relay: SocketAddr,
        key: &[u8; 32],
        first_identity: &SigningKey,
        second_identity: &SigningKey,
        network_id: &str,
        session_id: u8,
        ticket_id: u8,
    ) -> (TcpStream, TcpStream) {
        let (first_claims, second_claims) = pair_claims(
            first_identity,
            second_identity,
            network_id,
            session_id,
            ticket_id,
        );
        let first_ticket = issue_relay_ticket(key, &first_claims).expect("first relay ticket");
        let second_ticket = issue_relay_ticket(key, &second_claims).expect("second relay ticket");
        let mut first = connect_and_authenticate(relay, &first_ticket, first_identity).await;
        let mut second = connect_and_authenticate(relay, &second_ticket, second_identity).await;
        assert_eq!(first.read_u8().await.expect("first ready"), RELAY_READY);
        assert_eq!(second.read_u8().await.expect("second ready"), RELAY_READY);
        (first, second)
    }

    #[tokio::test]
    async fn shared_network_quota_limits_concurrent_tcp_sessions() {
        let key = [88; 32];
        let rate = NonZeroU64::new(6).expect("nonzero rate");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(RelayConfig::new(key).with_max_network_bytes_per_second(rate));
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let a = identity(88);
        let b = identity(89);
        let c = identity(90);
        let d = identity(91);
        let (mut stream_a, mut stream_b) =
            connect_pair(address, &key, &a, &b, "shared-net", 1, 1).await;
        let (mut stream_c, mut stream_d) =
            connect_pair(address, &key, &c, &d, "shared-net", 2, 3).await;
        stream_a
            .write_all(b"from-a")
            .await
            .expect("write A payload");
        stream_c
            .write_all(b"from-c")
            .await
            .expect("write C payload");

        tokio::time::timeout(Duration::from_secs(4), async {
            let mut from_a = [0; 6];
            let mut from_c = [0; 6];
            tokio::try_join!(
                stream_b.read_exact(&mut from_a),
                stream_d.read_exact(&mut from_c)
            )?;
            io::Result::Ok((from_a, from_c))
        })
        .await
        .expect("both concurrent sessions should forward within the bound")
        .expect("read payloads");
        assert!(observed_relay.stats().await.rate_limited_bytes_total >= 6);
        drop((stream_a, stream_b, stream_c, stream_d));
        relay_task.abort();
    }

    #[tokio::test]
    async fn shared_device_quota_limits_concurrent_sessions_for_the_same_device() {
        let key = [92; 32];
        let rate = NonZeroU64::new(6).expect("nonzero rate");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(RelayConfig::new(key).with_max_device_bytes_per_second(rate));
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let a = identity(92);
        let b = identity(93);
        let c = identity(94);
        let (mut stream_a, mut stream_b) =
            connect_pair(address, &key, &a, &b, "shared-net", 3, 5).await;
        let (mut stream_c, mut stream_b2) =
            connect_pair(address, &key, &c, &b, "shared-net", 4, 7).await;
        stream_a
            .write_all(b"from-a")
            .await
            .expect("write A payload");
        stream_c
            .write_all(b"from-c")
            .await
            .expect("write C payload");

        tokio::time::timeout(Duration::from_secs(4), async {
            let mut from_a = [0; 6];
            let mut from_c = [0; 6];
            tokio::try_join!(
                stream_b.read_exact(&mut from_a),
                stream_b2.read_exact(&mut from_c)
            )?;
            io::Result::Ok((from_a, from_c))
        })
        .await
        .expect("both concurrent sessions should forward within the bound")
        .expect("read payloads");
        assert!(observed_relay.stats().await.rate_limited_bytes_total >= 6);
        drop((stream_a, stream_b, stream_c, stream_b2));
        relay_task.abort();
    }

    async fn pending_connection(
        relay: &RelayServer,
        claims: RelayTicketClaims,
    ) -> PendingConnection {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind pending socket");
        let client = TcpStream::connect(listener.local_addr().expect("pending address"))
            .await
            .expect("connect pending socket");
        let (stream, _) = listener.accept().await.expect("accept pending socket");
        drop(client);
        PendingConnection {
            claims,
            stream,
            _connection_permit: Arc::clone(&relay.inner.connections)
                .try_acquire_owned()
                .expect("connection permit"),
            _source_permit: relay
                .inner
                .source_connections
                .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("source permit"),
        }
    }

    #[tokio::test]
    async fn full_pairing_queue_does_not_consume_relay_ticket() {
        let key = [12; 32];
        let a = identity(12);
        let b = identity(13);
        let first_claims = claims(&a, &b, 60);
        let second_claims = claims(&a, &b, 61);
        let retry_claims = claims(&a, &b, 62);
        let relay = RelayServer::new(RelayConfig::new(key));
        let key = session_key(&first_claims);
        let (sender, mut receiver) = mpsc::channel(2);
        assert!(
            sender
                .try_send(pending_connection(&relay, first_claims).await)
                .is_ok()
        );
        assert!(
            sender
                .try_send(pending_connection(&relay, second_claims).await)
                .is_ok()
        );
        relay.inner.state.lock().await.sessions.insert(
            key,
            SessionEntry {
                generation: 1,
                sender,
            },
        );

        let ticket_id = retry_claims.ticket_id;
        let ticket_expires_at_ms = retry_claims.expires_at_ms;
        let rejected = relay
            .register_connection(pending_connection(&relay, retry_claims.clone()).await)
            .await;
        assert!(matches!(rejected, Err(RelayError::Busy)));
        assert!(
            !relay
                .inner
                .state
                .lock()
                .await
                .used_tickets
                .contains_key(&ticket_id)
        );

        drop(receiver.recv().await.expect("dequeue pending connection"));
        relay
            .register_connection(pending_connection(&relay, retry_claims).await)
            .await
            .expect("retry after queue capacity is available");
        assert_eq!(
            relay.inner.state.lock().await.used_tickets.get(&ticket_id),
            Some(&ticket_expires_at_ms)
        );
    }

    #[tokio::test]
    async fn pairs_only_ticketed_members_and_forwards_opaque_bytes_bidirectionally() {
        let old_key = [4; 32];
        let current_key = [6; 32];
        let a = identity(1);
        let b = identity(2);
        let claims_a = claims(&a, &b, 10);
        let claims_b = claims(&b, &a, 11);
        let ticket_a = issue_relay_ticket(&old_key, &claims_a).expect("ticket A");
        let ticket_b = issue_relay_ticket(&old_key, &claims_b).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(current_key).with_previous_ticket_key(old_key);
        config.pair_timeout = Duration::from_secs(2);
        let relay = RelayServer::new(config);
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(stream_a.read_u8().await.expect("A ready"), RELAY_READY);
        assert_eq!(stream_b.read_u8().await.expect("B ready"), RELAY_READY);
        stream_a.write_all(b"opaque-from-A").await.expect("write A");
        let mut from_a = [0; 13];
        stream_b.read_exact(&mut from_a).await.expect("read A");
        assert_eq!(&from_a, b"opaque-from-A");
        stream_b.write_all(b"opaque-from-B").await.expect("write B");
        let mut from_b = [0; 13];
        stream_a.read_exact(&mut from_b).await.expect("read B");
        assert_eq!(&from_b, b"opaque-from-B");
        stream_a.shutdown().await.expect("half-close A write side");
        let mut eof = [0; 1];
        assert_eq!(stream_b.read(&mut eof).await.expect("observe A EOF"), 0);
        stream_b
            .write_all(b"response-after-half-close")
            .await
            .expect("B can still send after A half-close");
        let mut response = [0; 25];
        stream_a
            .read_exact(&mut response)
            .await
            .expect("A receives response after half-close");
        assert_eq!(&response, b"response-after-half-close");
        let stats = observed_relay.stats().await;
        assert_eq!(stats.active_connections, 2);
        assert_eq!(stats.active_sessions, 1);
        assert_eq!(stats.accepted_connections_total, 2);
        assert_eq!(stats.capacity_rejections_total, 0);
        assert_eq!(stats.handshake_failures_total, 0);
        assert_eq!(stats.bytes_forwarded_total, 51);
        drop(stream_a);
        drop(stream_b);
        relay_task.abort();
    }

    #[tokio::test]
    async fn default_pair_window_covers_a_slow_peer_candidate_sweep() {
        let key = [12; 32];
        let a = identity(6);
        let b = identity(7);
        let mut claims_a = claims(&a, &b, 22);
        let mut claims_b = claims(&b, &a, 23);
        let expires_at_ms = unix_time_ms().unwrap() + 90_000;
        claims_a.expires_at_ms = expires_at_ms;
        claims_b.expires_at_ms = expires_at_ms;
        let ticket_a = issue_relay_ticket(&key, &claims_a).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims_b).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(RelayConfig::new(key));
        let relay_task = {
            let relay = relay.clone();
            tokio::spawn(async move { relay.run(listener).await })
        };

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        // connect_peer_candidates has a 30-second total budget. Hold the first peer
        // while the other side exhausts its advertised TCP candidates before using Relay.
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stream_a.read_u8())
                .await
                .expect("A relay pair timeout")
                .expect("A relay ready"),
            RELAY_READY
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stream_b.read_u8())
                .await
                .expect("B relay pair timeout")
                .expect("B relay ready"),
            RELAY_READY
        );
        stream_a.write_all(b"after-slow-candidates").await.unwrap();
        let mut payload = [0; 21];
        stream_b.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"after-slow-candidates");

        drop(stream_a);
        drop(stream_b);
        relay_task.abort();
    }

    #[tokio::test]
    async fn unpaired_authenticated_connection_records_pairing_timeout_not_handshake_failure() {
        let key = [34; 32];
        let a = identity(34);
        let b = identity(35);
        let ticket = issue_relay_ticket(&key, &claims(&a, &b, 34)).expect("relay ticket");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(key);
        config.pair_timeout = Duration::from_millis(50);
        let relay = RelayServer::new(config);
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut waiting_peer = connect_and_authenticate(address, &ticket, &a).await;
        let ready = tokio::time::timeout(Duration::from_secs(1), waiting_peer.read_u8())
            .await
            .expect("unpaired peer should be closed within the pairing timeout");
        assert_eq!(
            ready
                .expect_err("Relay must not mark an unpaired stream ready")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );

        let stats = observed_relay.stats().await;
        assert_eq!(stats.pairing_timeouts_total, 1);
        assert_eq!(stats.handshake_failures_total, 0);
        assert_eq!(stats.handshake_failure_classes.timeouts_total, 0);
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.active_connections, 0);

        relay_task.abort();
    }

    #[tokio::test]
    async fn rejects_replayed_tickets_and_a_key_that_does_not_match_ticket_source() {
        let key = [5; 32];
        let a = identity(3);
        let b = identity(4);
        let wrong = identity(5);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 20)).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims(&b, &a, 21)).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(key);
        config.pair_timeout = Duration::from_secs(2);
        let relay = RelayServer::new(config);
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut first = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut unauthorized = TcpStream::connect(address)
            .await
            .expect("connect unauthorized client");
        unauthorized
            .write_all(RELAY_PREFACE)
            .await
            .expect("write preface");
        unauthorized
            .write_u16(ticket_b.len() as u16)
            .await
            .expect("write ticket length");
        unauthorized
            .write_all(ticket_b.as_bytes())
            .await
            .expect("write ticket");
        unauthorized
            .write_all(&wrong.verifying_key().to_bytes())
            .await
            .expect("write wrong public key");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), unauthorized.read_u8())
                .await
                .expect("unauthorized peer rejected promptly")
                .is_err()
        );

        let mut legitimate_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(legitimate_b.read_u8().await.expect("B ready"), RELAY_READY);
        assert_eq!(first.read_u8().await.expect("A ready"), RELAY_READY);
        let mut replay = connect_and_authenticate(address, &ticket_a, &a).await;
        assert!(
            tokio::time::timeout(Duration::from_secs(1), replay.read_u8())
                .await
                .expect("replay rejected promptly")
                .is_err()
        );
        drop(legitimate_b);
        relay_task.abort();
    }

    #[test]
    fn source_connection_permits_recover_a_poisoned_tracker_lock() {
        let tracker = Arc::new(SourceConnectionTracker {
            active: StdMutex::new(HashMap::new()),
            limit: 1,
        });
        let poison_tracker = Arc::clone(&tracker);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = poison_tracker.active.lock().expect("initial source lock");
            panic!("simulate panic while source tracker lock is held");
        }));
        assert!(panic.is_err());

        let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40));
        let permit = tracker
            .try_acquire(source)
            .expect("poisoned tracker should recover and admit a connection");
        assert!(tracker.try_acquire(source).is_none());
        drop(permit);
        let replacement = tracker
            .try_acquire(source)
            .expect("dropping a permit should release its recovered source slot");
        drop(replacement);
        assert!(
            tracker
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        );
    }

    #[tokio::test]
    async fn source_connection_limit_rejects_excess_and_releases_slots() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(
            RelayConfig::new([11; 32])
                .with_max_connections(4)
                .with_max_connections_per_source_ip(1),
        );
        let observed_relay = relay.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let relay_task = tokio::spawn(async move {
            relay
                .run_until(listener, async {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let mut first = TcpStream::connect(address).await.expect("first connection");
        first.write_all(b"M").await.expect("hold first handshake");
        let source = normalize_source_ip(address.ip());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if observed_relay
                    .inner
                    .source_connections
                    .active
                    .lock()
                    .expect("source lock")
                    .get(&source)
                    == Some(&1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("first connection should hold the source slot");

        let mut excess = TcpStream::connect(address)
            .await
            .expect("excess connection");
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), excess.read(&mut byte))
                .await
                .expect("excess source should be rejected promptly")
                .expect("read excess close"),
            0
        );

        drop(first);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if !observed_relay
                    .inner
                    .source_connections
                    .active
                    .lock()
                    .expect("source lock")
                    .contains_key(&source)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("source slot should be released after disconnect");

        let mut replacement = TcpStream::connect(address)
            .await
            .expect("replacement connection");
        replacement
            .write_all(b"M")
            .await
            .expect("replacement handshake");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if observed_relay
                    .inner
                    .source_connections
                    .active
                    .lock()
                    .expect("source lock")
                    .get(&source)
                    == Some(&1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("source should be able to reconnect after release");

        drop(replacement);
        let _ = shutdown_tx.send(());
        relay_task
            .await
            .expect("relay task")
            .expect("relay shutdown");
    }

    #[tokio::test]
    async fn global_and_source_permits_cover_established_sessions() {
        let key = [12; 32];
        let a = identity(10);
        let b = identity(11);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 50)).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims(&b, &a, 51)).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let relay = RelayServer::new(
            RelayConfig::new(key)
                .with_max_connections(4)
                .with_max_connections_per_source_ip(2),
        );
        let observed_relay = relay.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let relay_task = tokio::spawn(async move {
            relay
                .run_until(listener, async {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(stream_a.read_u8().await.expect("A ready"), RELAY_READY);
        assert_eq!(stream_b.read_u8().await.expect("B ready"), RELAY_READY);
        let source = normalize_source_ip(address.ip());
        assert_eq!(
            observed_relay
                .inner
                .source_connections
                .active
                .lock()
                .expect("source lock")
                .get(&source),
            Some(&2),
            "paired sessions retain both connection permits"
        );

        let mut excess = TcpStream::connect(address)
            .await
            .expect("excess connection");
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), excess.read(&mut byte))
                .await
                .expect("source cap applies to established sessions")
                .expect("read rejected connection"),
            0
        );

        drop(stream_a);
        drop(stream_b);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if !observed_relay
                    .inner
                    .source_connections
                    .active
                    .lock()
                    .expect("source lock")
                    .contains_key(&source)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session closure releases source slots");

        let mut replacement = TcpStream::connect(address)
            .await
            .expect("replacement connection");
        replacement
            .write_all(b"M")
            .await
            .expect("replacement accepted");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if observed_relay
                    .inner
                    .source_connections
                    .active
                    .lock()
                    .expect("source lock")
                    .get(&source)
                    == Some(&1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("released source can reconnect");

        drop(replacement);
        let _ = shutdown_tx.send(());
        relay_task
            .await
            .expect("relay task")
            .expect("relay shutdown");
    }

    #[tokio::test]
    async fn enforces_one_aggregate_byte_budget_across_both_directions() {
        let key = [7; 32];
        let a = identity(6);
        let b = identity(7);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 30)).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims(&b, &a, 31)).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(key).with_max_session_bytes(8);
        config.pair_timeout = Duration::from_secs(2);
        let relay = RelayServer::new(config);
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(stream_a.read_u8().await.expect("A ready"), RELAY_READY);
        assert_eq!(stream_b.read_u8().await.expect("B ready"), RELAY_READY);
        stream_a.write_all(b"four").await.expect("A writes four");
        let mut from_a = [0; 4];
        stream_b
            .read_exact(&mut from_a)
            .await
            .expect("B reads four");
        assert_eq!(&from_a, b"four");
        stream_b.write_all(b"also").await.expect("B writes four");
        let mut from_b = [0; 4];
        stream_a
            .read_exact(&mut from_b)
            .await
            .expect("A reads four");
        assert_eq!(&from_b, b"also");

        stream_a.write_all(b"x").await.expect("A writes over limit");
        let mut over_limit = [0; 1];
        let result =
            tokio::time::timeout(Duration::from_secs(1), stream_b.read_exact(&mut over_limit))
                .await
                .expect("relay should close when shared budget is exhausted");
        assert!(result.is_err());
        relay_task.abort();
    }

    #[tokio::test]
    async fn configured_session_rate_is_shared_by_both_forwarding_directions() {
        let key = [29; 32];
        let a = identity(28);
        let b = identity(29);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 60)).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims(&b, &a, 61)).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(key)
            .with_max_session_bytes_per_second(NonZeroU64::new(4).expect("nonzero rate"));
        config.pair_timeout = Duration::from_secs(2);
        let relay = RelayServer::new(config);
        let observed_relay = relay.clone();
        let relay_task = tokio::spawn(async move { relay.run(listener).await });

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(stream_a.read_u8().await.expect("A ready"), RELAY_READY);
        assert_eq!(stream_b.read_u8().await.expect("B ready"), RELAY_READY);
        stream_a.write_all(b"from-a").await.expect("write from A");
        stream_b.write_all(b"from-b").await.expect("write from B");

        let (from_a, from_b) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut from_a = [0; 6];
            let mut from_b = [0; 6];
            tokio::try_join!(
                stream_b.read_exact(&mut from_a),
                stream_a.read_exact(&mut from_b)
            )?;
            io::Result::Ok((from_a, from_b))
        })
        .await
        .expect("rate-limited session should forward within the bound")
        .expect("read both relay directions");
        assert_eq!(&from_a, b"from-a");
        assert_eq!(&from_b, b"from-b");

        let stats = observed_relay.stats().await;
        assert_eq!(stats.max_session_bytes_per_second, 4);
        assert!(stats.rate_limited_bytes_total >= 6);
        assert_eq!(stats.bytes_forwarded_total, 12);
        drop(stream_a);
        drop(stream_b);
        relay_task.abort();
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_but_drains_established_sessions() {
        let key = [8; 32];
        let a = identity(8);
        let b = identity(9);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 40)).expect("ticket A");
        let ticket_b = issue_relay_ticket(&key, &claims(&b, &a, 41)).expect("ticket B");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let mut config = RelayConfig::new(key);
        config.shutdown_grace = Duration::from_secs(2);
        config.pair_timeout = Duration::from_secs(2);
        let relay = RelayServer::new(config);
        let relay_for_task = relay.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_task = tokio::spawn(async move {
            relay_for_task
                .run_until(listener, async {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let mut stream_a = connect_and_authenticate(address, &ticket_a, &a).await;
        let mut stream_b = connect_and_authenticate(address, &ticket_b, &b).await;
        assert_eq!(stream_a.read_u8().await.expect("A ready"), RELAY_READY);
        assert_eq!(stream_b.read_u8().await.expect("B ready"), RELAY_READY);
        shutdown_tx.send(()).expect("signal shutdown");
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!relay_task.is_finished(), "active session is being drained");

        stream_a
            .write_all(b"draining-session")
            .await
            .expect("session remains usable during drain");
        let mut forwarded = [0; 16];
        stream_b
            .read_exact(&mut forwarded)
            .await
            .expect("draining session forwards data");
        assert_eq!(&forwarded, b"draining-session");
        drop(stream_a);
        drop(stream_b);
        tokio::time::timeout(Duration::from_secs(1), relay_task)
            .await
            .expect("server exits after session drain")
            .expect("relay task")
            .expect("clean shutdown");

        assert!(TcpStream::connect(address).await.is_err());
    }

    #[tokio::test]
    async fn shutdown_cancels_unpaired_sessions_after_grace() {
        let key = [10; 32];
        let a = identity(10);
        let b = identity(11);
        let ticket_a = issue_relay_ticket(&key, &claims(&a, &b, 50)).expect("ticket A");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let config = RelayConfig {
            shutdown_grace: Duration::ZERO,
            ..RelayConfig::new(key)
        };
        let relay = RelayServer::new(config);
        let relay_for_task = relay.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_task = tokio::spawn(async move {
            relay_for_task
                .run_until(listener, async {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        let mut stream = connect_and_authenticate(address, &ticket_a, &a).await;
        shutdown_tx.send(()).expect("signal shutdown");
        tokio::time::timeout(Duration::from_secs(1), relay_task)
            .await
            .expect("unpaired session is cancelled")
            .expect("relay task")
            .expect("clean shutdown");
        let mut byte = [0; 1];
        let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .expect("client observes shutdown");
        assert!(result.is_err() || result.as_ref().is_ok_and(|bytes| *bytes == 0));
    }
}

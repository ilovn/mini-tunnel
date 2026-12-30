//! Local device identity and signing helpers used by the CLI and tunnel agent.

pub mod candidate;
pub mod ice;
pub mod membership;
pub mod routing;
pub mod status;
pub mod stun;
pub mod subnet;
pub mod tun_device;
pub mod tunnel;
mod udp_relay;

pub use udp_relay::connect_udp_relay_peer;

use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Connection, Endpoint};
use rcgen::{CertificateParams, PKCS_ED25519};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("no per-user configuration directory is available")]
    NoConfigDirectory,
    #[error("identity file has unsafe permissions; restrict it to the current user")]
    UnsafePermissions,
    #[error("identity file path must be a regular file, not a symbolic link or reparse point")]
    UnsafePath,
    #[error("identity file must contain exactly 32 bytes")]
    InvalidKey,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("secure random generation failed")]
    Random,
    #[error("peer identity does not match the authorized key")]
    UnauthorizedPeer,
    #[error("peer sent an invalid, oversized, or replayed frame")]
    InvalidFrame,
    #[error("candidate path probe timed out")]
    CandidateProbeTimeout,
    #[error("UDP relay ticket expired")]
    RelayTicketExpired,
    #[error("peer transport failed: {0}")]
    Transport(String),
}

impl IdentityError {
    /// Whether the error represents a failed transport operation.
    #[must_use]
    pub fn is_transport_failure(&self) -> bool {
        matches!(self, Self::CandidateProbeTimeout | Self::Transport(_))
    }
}

#[derive(Debug, Error)]
pub enum CandidateConnectError {
    #[error("peer has no advertised candidate addresses")]
    NoCandidates,
    #[error("peer has no usable candidate addresses")]
    NoUsableCandidates,
    #[error("peer advertised more than {MAX_PEER_CANDIDATES} candidate addresses")]
    TooManyCandidates,
    #[error("peer identity did not match the authorized identity")]
    UnauthorizedPeer,
    #[error("all peer candidate addresses were unreachable: {0}")]
    Unreachable(String),
}

pub struct Identity {
    signing_key: SigningKey,
    public_key: [u8; 32],
}

impl Identity {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            public_key,
        }
    }

    /// Load the stable local identity or create it with user-only Unix permissions.
    pub fn load_or_create() -> Result<Self, IdentityError> {
        let path = identity_path()
            .or_else(default_identity_path)
            .ok_or(IdentityError::NoConfigDirectory)?;
        Self::load_or_create_at(path)
    }

    pub fn load_or_create_at(path: PathBuf) -> Result<Self, IdentityError> {
        let parent = path.parent().ok_or(IdentityError::NoConfigDirectory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).recursive(true).create(parent)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)?;

        match read_identity_seed(&path) {
            Ok(seed) => return Ok(Self::from_seed(&seed)),
            Err(IdentityError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdentityError::Random)?;
        match create_identity_no_clobber(&path, &seed) {
            Ok(()) => Ok(Self::from_seed(&seed)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let winner = read_identity_seed(&path)?;
                Ok(Self::from_seed(&winner))
            }
            Err(error) => Err(error.into()),
        }
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    #[must_use]
    pub fn device_id(&self) -> String {
        mini_tunnel_protocol::device_id_from_public_key(&self.public_key())
    }

    #[must_use]
    pub fn public_key_encoded(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_key())
    }

    #[must_use]
    pub fn sign(&self, message: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.sign(message).to_bytes())
    }

    fn pkcs8_seed(&self) -> Vec<u8> {
        // RFC 8410 PKCS#8 wrapper for an Ed25519 32-byte seed.
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&self.signing_key.to_bytes());
        der
    }
}

fn read_identity_seed(path: &std::path::Path) -> Result<[u8; 32], IdentityError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    configure_identity_no_follow(&mut options);
    let file = options.open(path).map_err(normalize_identity_open_error)?;
    let metadata = file.metadata()?;
    reject_identity_reparse_point(&metadata)?;
    if !metadata.is_file() {
        return Err(IdentityError::UnsafePath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(IdentityError::UnsafePermissions);
        }
    }
    let mut bytes = Vec::with_capacity(33);
    file.take(33).read_to_end(&mut bytes)?;
    bytes.try_into().map_err(|_| IdentityError::InvalidKey)
}

fn create_identity_no_clobber(path: &std::path::Path, seed: &[u8; 32]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "identity path has no filename")
    })?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let temporary = path.with_file_name(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(seed)?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&temporary, path)?;
        // The final link is the no-clobber commit point. Directory sync is best effort once it
        // becomes visible so callers never report failure after a valid identity was published.
        sync_identity_parent(parent);
        Ok(())
    })();
    let _ = fs::remove_file(temporary);
    result
}

fn sync_identity_parent(parent: &std::path::Path) {
    #[cfg(unix)]
    {
        let _ = fs::File::open(parent).and_then(|directory| directory.sync_all());
    }
    #[cfg(not(unix))]
    let _ = parent;
}

#[cfg(unix)]
fn configure_identity_no_follow(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
}

#[cfg(windows)]
fn configure_identity_no_follow(options: &mut fs::OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(not(any(unix, windows)))]
fn configure_identity_no_follow(_options: &mut fs::OpenOptions) {}

fn reject_identity_reparse_point(metadata: &fs::Metadata) -> Result<(), IdentityError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(IdentityError::UnsafePath);
        }
    }
    let _ = metadata;
    Ok(())
}

fn normalize_identity_open_error(error: io::Error) -> IdentityError {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return IdentityError::UnsafePath;
    }
    IdentityError::Io(error)
}

struct IdentityCertificateKey<'a>(&'a Identity);

impl rcgen::PublicKeyData for IdentityCertificateKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        &self.0.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl rcgen::SigningKey for IdentityCertificateKey<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.0.signing_key.sign(message).to_bytes().to_vec())
    }
}

const MAX_PACKET_PAYLOAD: usize = 1175;
const MAX_TUN_PACKET: usize = 9000;
const MAX_PENDING_PROBE_PACKETS: usize = 64;
const MAX_PENDING_PROBE_BYTES: usize = 512 * 1024;
const FRAME_HEADER_LEN: usize = 25;
const FRAGMENT_HEADER_LEN: usize = 16;
const MAX_PACKET_FRAGMENTS: usize = 64;
const MAX_INCOMPLETE_PACKETS: usize = 4;
const MAX_FRAGMENT_BUFFER_BYTES: usize = MAX_INCOMPLETE_PACKETS * MAX_TUN_PACKET;
const FRAGMENT_TTL: Duration = Duration::from_secs(5);
const PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_PAIR_READY_TIMEOUT: Duration = Duration::from_secs(4);
const TCP_PEER_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_PEER_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PENDING_QUIC_HANDSHAKES: usize = 32;
const MAX_PENDING_TCP_HANDSHAKES: usize = 32;
const UDP_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const CANDIDATE_CONNECT_BUDGET: Duration = Duration::from_secs(30);
const UDP_CANDIDATE_PARALLELISM: usize = 4;
const MAX_PEER_CANDIDATES: usize = 8;
static NEXT_PEER_CHANNEL_ID: AtomicU64 = AtomicU64::new(1);

fn next_peer_channel_id() -> u64 {
    NEXT_PEER_CHANNEL_ID.fetch_add(1, Ordering::Relaxed)
}

/// Return a full-jitter reconnect delay with exponential growth and a 30-second cap.
#[must_use]
pub fn reconnect_delay(attempt: u32) -> Duration {
    let exponent = attempt.min(6);
    let ceiling_ms = (500_u64.saturating_mul(1_u64 << exponent)).min(30_000);
    let mut random = [0_u8; 8];
    if getrandom::fill(&mut random).is_err() {
        return Duration::from_millis(ceiling_ms);
    }
    let sample = u64::from_be_bytes(random);
    Duration::from_millis(sample % (ceiling_ms + 1))
}

/// Bound the idle time between mesh redials while preserving jitter.
#[must_use]
pub fn mesh_reconnect_delay(attempt: u32) -> Duration {
    reconnect_delay(attempt.min(4))
}

trait AsyncPeerIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncPeerIo for T {}

type BoxedPeerIo = Box<dyn AsyncPeerIo>;

struct TcpPeerTransport {
    sender: tokio::sync::Mutex<WriteHalf<BoxedPeerIo>>,
    receiver: tokio::sync::Mutex<ReadHalf<BoxedPeerIo>>,
    remote_address: SocketAddr,
}

enum PeerTransport {
    Quic(Connection),
    Tcp(TcpPeerTransport),
}

/// Authenticated QUIC or TLS/TCP connection to one authorized peer.
pub struct PeerChannel {
    channel_id: u64,
    transport: PeerTransport,
    relay: bool,
    network_tag: [u8; 16],
    next_packet: Mutex<u64>,
    send_lock: tokio::sync::Mutex<()>,
    replay_window: Mutex<ReplayWindow>,
    fragments: Mutex<FragmentReassembler>,
    pending_probe_packets: Mutex<PendingProbePackets>,
    health: Mutex<PeerHealth>,
    path_promotion: Mutex<PathPromotionState>,
    path_promotion_changed: tokio::sync::Notify,
    candidate_binding_changed: tokio::sync::Notify,
    #[cfg(test)]
    test_drop_path_controls: Mutex<HashMap<u8, usize>>,
    ice_consent: Option<ice::IceConsentMonitor>,
    _relay_endpoint: Option<Endpoint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerChannelCloseReason {
    LocalShutdown,
    PathNotSelected,
    DuplicatePath,
    PathProbationFailed,
}

impl PeerChannelCloseReason {
    /// Stable QUIC application error code for this local channel-close decision.
    ///
    /// Values use an application-specific range and are safe to extend without changing the
    /// overlay frame format. Remote peers may still send any QUIC application error code.
    #[must_use]
    pub const fn application_error_code(self) -> u32 {
        match self {
            Self::LocalShutdown => 0x4d54_0001,
            Self::PathNotSelected => 0x4d54_0002,
            Self::DuplicatePath => 0x4d54_0003,
            Self::PathProbationFailed => 0x4d54_0004,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalShutdown => "peer channel closed",
            Self::PathNotSelected => "peer path not selected",
            Self::DuplicatePath => "duplicate mesh path",
            Self::PathProbationFailed => "path probation failed",
        }
    }
}

const HEALTH_PING: u8 = 0xf0;
const HEALTH_PONG: u8 = 0xf1;
const PATH_CONTROL_PREFIX: [u8; 8] = *b"MT-PATH1";
const PATH_PROMOTION_OFFER: u8 = 1;
const PATH_PROMOTION_ACK: u8 = 2;
const PATH_CANDIDATE_BINDING_OFFER: u8 = 3;
const PATH_CANDIDATE_BINDING_ACK: u8 = 4;
const PATH_CONTROL_RETRY_INTERVAL: Duration = Duration::from_millis(150);
const PATH_PROMOTION_OFFER_TTL: Duration = Duration::from_secs(3);
const PATH_CANDIDATE_BINDING_TTL: Duration = Duration::from_secs(15);
const PATH_CANDIDATE_BINDING_TIMEOUT: Duration = Duration::from_secs(2);
pub const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, Default)]
pub struct PeerHealthSnapshot {
    pub rtt: Option<Duration>,
    pub probes_succeeded: u64,
    pub probes_missed: u64,
}

#[derive(Default)]
struct PeerHealth {
    rtt: Option<Duration>,
    outstanding: HashMap<u64, Instant>,
    probes_succeeded: u64,
    probes_missed: u64,
    probe_requests_received: u64,
}

#[derive(Default)]
struct PathPromotionState {
    local_ready: bool,
    local_binding: Option<[u8; 32]>,
    pending_remote_offers: VecDeque<(u64, [u8; 32], Instant)>,
    acknowledged_offers: std::collections::HashSet<u64>,
    pending_candidate_offers: VecDeque<([u8; 16], Instant)>,
    pending_candidate_acks: VecDeque<([u8; 16], Instant)>,
}

#[derive(Default)]
struct PendingProbePackets {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl PendingProbePackets {
    fn push(&mut self, packet: Vec<u8>) -> Result<(), IdentityError> {
        if self.packets.len() >= MAX_PENDING_PROBE_PACKETS
            || self.bytes.saturating_add(packet.len()) > MAX_PENDING_PROBE_BYTES
        {
            return Err(IdentityError::Transport(
                "candidate probe packet buffer is full".to_owned(),
            ));
        }
        self.bytes += packet.len();
        self.packets.push_back(packet);
        Ok(())
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let packet = self.packets.pop_front()?;
        self.bytes = self.bytes.saturating_sub(packet.len());
        Some(packet)
    }
}

#[derive(Default)]
struct FragmentReassembler {
    packets: HashMap<u64, FragmentAssembly>,
    buffered_bytes: usize,
}

struct FragmentAssembly {
    created: Instant,
    total_len: usize,
    chunk_size: usize,
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
}

struct DecodedFrame<'a> {
    sequence: u64,
    payload: &'a [u8],
    fragment: Option<DecodedFragment<'a>>,
}

#[derive(Clone, Copy)]
struct DecodedFragment<'a> {
    packet_id: u64,
    index: usize,
    count: usize,
    total_len: usize,
    chunk_size: usize,
    payload: &'a [u8],
}

impl FragmentReassembler {
    fn accept(&mut self, fragment: DecodedFragment<'_>) -> Result<Option<Vec<u8>>, IdentityError> {
        let mut expired_bytes = 0_usize;
        self.packets.retain(|_, packet| {
            let keep = packet.created.elapsed() < FRAGMENT_TTL;
            if !keep {
                expired_bytes = expired_bytes.saturating_add(packet.received);
            }
            keep
        });
        self.buffered_bytes = self.buffered_bytes.saturating_sub(expired_bytes);
        let expected_count = fragment.total_len.div_ceil(fragment.chunk_size.max(1));
        let expected_len = if fragment.index + 1 == fragment.count {
            fragment
                .total_len
                .saturating_sub(fragment.chunk_size * fragment.index)
        } else {
            fragment.chunk_size
        };
        if fragment.count < 2
            || fragment.count > MAX_PACKET_FRAGMENTS
            || fragment.index >= fragment.count
            || fragment.total_len == 0
            || fragment.total_len > MAX_TUN_PACKET
            || fragment.chunk_size == 0
            || expected_count != fragment.count
            || fragment.payload.len() != expected_len
        {
            self.remove(fragment.packet_id);
            return Err(IdentityError::InvalidFrame);
        }
        if !self.packets.contains_key(&fragment.packet_id)
            && self.packets.len() >= MAX_INCOMPLETE_PACKETS
            && let Some(oldest) = self
                .packets
                .iter()
                .min_by_key(|(_, packet)| packet.created)
                .map(|(id, _)| *id)
        {
            self.remove(oldest);
        }
        if self.buffered_bytes.saturating_add(fragment.payload.len()) > MAX_FRAGMENT_BUFFER_BYTES {
            self.remove(fragment.packet_id);
            return Err(IdentityError::InvalidFrame);
        }
        let assembly = self
            .packets
            .entry(fragment.packet_id)
            .or_insert_with(|| FragmentAssembly {
                created: Instant::now(),
                total_len: fragment.total_len,
                chunk_size: fragment.chunk_size,
                chunks: vec![None; fragment.count],
                received: 0,
            });
        if assembly.total_len != fragment.total_len
            || assembly.chunk_size != fragment.chunk_size
            || assembly.chunks.len() != fragment.count
            || assembly.chunks[fragment.index].is_some()
        {
            self.remove(fragment.packet_id);
            return Err(IdentityError::InvalidFrame);
        }
        assembly.received += fragment.payload.len();
        assembly.chunks[fragment.index] = Some(fragment.payload.to_vec());
        self.buffered_bytes += fragment.payload.len();
        if assembly.chunks.iter().any(Option::is_none) {
            return Ok(None);
        }
        let mut assembly = self
            .packets
            .remove(&fragment.packet_id)
            .ok_or(IdentityError::InvalidFrame)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(assembly.received);
        let mut packet = Vec::with_capacity(assembly.total_len);
        for chunk in assembly.chunks.drain(..) {
            packet.extend_from_slice(&chunk.ok_or(IdentityError::InvalidFrame)?);
        }
        if packet.len() != assembly.total_len || assembly.received != assembly.total_len {
            return Err(IdentityError::InvalidFrame);
        }
        Ok(Some(packet))
    }

    fn remove(&mut self, packet_id: u64) {
        if let Some(packet) = self.packets.remove(&packet_id) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.received);
        }
    }
}

impl PeerChannel {
    /// Coordinate promotion over the active channel and bind it to the same candidate channel
    /// at both peers. The candidate must already have completed local health/consent probation.
    pub async fn negotiate_direct_path_promotion(
        &self,
        candidate: &PeerChannel,
        timeout: Duration,
    ) -> bool {
        if timeout.is_zero() || timeout > Duration::from_secs(10) {
            return false;
        }
        if self.network_tag != candidate.network_tag {
            return false;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let binding_timeout = timeout.min(PATH_CANDIDATE_BINDING_TIMEOUT * 2) / 2;
        let binding =
            match tokio::time::timeout(binding_timeout, candidate.exchange_direct_path_binding())
                .await
            {
                Ok(Some(binding)) => binding,
                Ok(None) | Err(_) => return false,
            };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        self.negotiate_path_promotion_with_binding(binding, remaining)
            .await
    }

    async fn exchange_direct_path_binding(&self) -> Option<[u8; 32]> {
        let mut local_nonce = [0_u8; 16];
        getrandom::fill(&mut local_nonce).ok()?;
        let mut offer = [0_u8; 25];
        offer[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
        offer[8] = PATH_CANDIDATE_BINDING_OFFER;
        offer[9..].copy_from_slice(&local_nonce);
        let deadline = tokio::time::Instant::now() + PATH_CANDIDATE_BINDING_TIMEOUT;
        let mut next_retry = tokio::time::Instant::now();
        let mut completed: Option<([u8; 32], tokio::time::Instant)> = None;
        loop {
            let notified = self.candidate_binding_changed.notified();
            tokio::pin!(notified);
            let (remote_nonce, local_acknowledged) = {
                let mut state = self.path_promotion.lock().ok()?;
                let now = Instant::now();
                state.pending_candidate_offers.retain(|(_, received_at)| {
                    now.duration_since(*received_at) < PATH_CANDIDATE_BINDING_TTL
                });
                state.pending_candidate_acks.retain(|(_, received_at)| {
                    now.duration_since(*received_at) < PATH_CANDIDATE_BINDING_TTL
                });
                let acknowledged = state
                    .pending_candidate_acks
                    .iter()
                    .any(|(nonce, _)| *nonce == local_nonce);
                let remote = if acknowledged {
                    state
                        .pending_candidate_offers
                        .back()
                        .map(|(nonce, _)| *nonce)
                } else {
                    None
                };
                (remote, acknowledged)
            };
            if let (Some(remote_nonce), true) = (remote_nonce, local_acknowledged) {
                let binding = if let Some((binding, _)) = completed {
                    binding
                } else {
                    let (first, second) = if local_nonce <= remote_nonce {
                        (local_nonce, remote_nonce)
                    } else {
                        (remote_nonce, local_nonce)
                    };
                    let mut digest = Sha256::new();
                    digest.update(b"mini-tunnel/direct-path-binding/v1");
                    digest.update(first);
                    digest.update(second);
                    let binding = digest.finalize().into();
                    completed = Some((binding, tokio::time::Instant::now()));
                    binding
                };
                if completed.is_some_and(|(_, at)| {
                    tokio::time::Instant::now().duration_since(at)
                        >= PATH_CONTROL_RETRY_INTERVAL * 4
                }) {
                    return Some(binding);
                }
            }

            if tokio::time::Instant::now() >= next_retry {
                if self.send_path_control_packet(&offer).await.is_err() {
                    return None;
                }
                next_retry = tokio::time::Instant::now() + PATH_CONTROL_RETRY_INTERVAL;
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(next_retry) => {}
                _ = &mut notified => {}
                result = self.recv_packet_from_transport() => {
                    let payload = result.ok()?;
                    if payload.len() == 25 && payload[..8] == PATH_CONTROL_PREFIX {
                        match payload[8] {
                            PATH_CANDIDATE_BINDING_OFFER => {
                                let nonce: [u8; 16] = payload[9..].try_into().ok()?;
                                if let Ok(mut state) = self.path_promotion.lock() {
                                    let now = Instant::now();
                                    if !state.pending_candidate_offers.iter().any(|(seen, _)| *seen == nonce) {
                                        if state.pending_candidate_offers.len() >= 8 { state.pending_candidate_offers.pop_front(); }
                                        state.pending_candidate_offers.push_back((nonce, now));
                                    }
                                }
                                let mut ack = [0_u8; 25];
                                ack[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
                                ack[8] = PATH_CANDIDATE_BINDING_ACK;
                                ack[9..].copy_from_slice(&nonce);
                                let _ = self.send_path_control_packet(&ack).await;
                                self.candidate_binding_changed.notify_one();
                            }
                            PATH_CANDIDATE_BINDING_ACK => {
                                let nonce: [u8; 16] = payload[9..].try_into().ok()?;
                                if let Ok(mut state) = self.path_promotion.lock()
                                    && !state.pending_candidate_acks.iter().any(|(seen, _)| *seen == nonce) {
                                    if state.pending_candidate_acks.len() >= 8 { state.pending_candidate_acks.pop_front(); }
                                    state.pending_candidate_acks.push_back((nonce, Instant::now()));
                                }
                                self.candidate_binding_changed.notify_one();
                            }
                            _ => return None,
                        }
                    } else if !payload.is_empty()
                        && self.pending_probe_packets.lock().ok()?.push(payload).is_err() {
                        return None;
                    }
                }
            }
        }
    }

    async fn negotiate_path_promotion_with_binding(
        &self,
        binding: [u8; 32],
        timeout: Duration,
    ) -> bool {
        if timeout.is_zero() || timeout > Duration::from_secs(10) {
            return false;
        }
        let mut nonce_bytes = [0_u8; 8];
        if getrandom::fill(&mut nonce_bytes).is_err() {
            return false;
        }
        let nonce = u64::from_be_bytes(nonce_bytes);
        let pending_acks = {
            let Ok(mut state) = self.path_promotion.lock() else {
                return false;
            };
            let now = Instant::now();
            let pending_acks = state
                .pending_remote_offers
                .drain(..)
                .filter_map(|(offer, remote_binding, received_at)| {
                    (now.duration_since(received_at) < PATH_PROMOTION_OFFER_TTL
                        && remote_binding == binding)
                        .then_some(offer)
                })
                .collect::<Vec<_>>();
            state.local_ready = true;
            state.local_binding = Some(binding);
            pending_acks
        };
        let mut offer = [0_u8; 49];
        offer[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
        offer[8] = PATH_PROMOTION_OFFER;
        offer[9..17].copy_from_slice(&nonce_bytes);
        offer[17..].copy_from_slice(&binding);
        let sent = true;
        for remote_nonce in pending_acks {
            let _ = self.send_path_promotion_ack(remote_nonce).await;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let result = if sent {
            let mut next_retry = tokio::time::Instant::now();
            loop {
                let notified = self.path_promotion_changed.notified();
                tokio::pin!(notified);
                let acknowledged = self
                    .path_promotion
                    .lock()
                    .is_ok_and(|mut state| state.acknowledged_offers.remove(&nonce));
                if acknowledged {
                    break true;
                }
                if tokio::time::Instant::now() >= deadline {
                    break false;
                }
                if tokio::time::Instant::now() >= next_retry {
                    let _ = self.send_path_control_packet(&offer).await;
                    next_retry = tokio::time::Instant::now() + PATH_CONTROL_RETRY_INTERVAL;
                }
                if tokio::time::timeout_at(deadline.min(next_retry), &mut notified)
                    .await
                    .is_err()
                    && tokio::time::Instant::now() >= deadline
                {
                    break false;
                }
            }
        } else {
            false
        };
        if result {
            // Stay ready long enough to answer the peer's retransmission if our ACK was lost.
            tokio::time::sleep(PATH_CONTROL_RETRY_INTERVAL * 4).await;
        }
        if let Ok(mut state) = self.path_promotion.lock() {
            state.local_ready = false;
            state.local_binding = None;
            state.acknowledged_offers.remove(&nonce);
        }
        result
    }

    async fn send_path_promotion_ack(&self, nonce: u64) -> Result<(), IdentityError> {
        let mut ack = [0_u8; 17];
        ack[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
        ack[8] = PATH_PROMOTION_ACK;
        ack[9..].copy_from_slice(&nonce.to_be_bytes());
        self.send_path_control_packet(&ack).await
    }

    async fn send_path_control_packet(&self, payload: &[u8]) -> Result<(), IdentityError> {
        #[cfg(test)]
        if payload.len() > 8 && payload[..8] == PATH_CONTROL_PREFIX {
            let mut drops = self
                .test_drop_path_controls
                .lock()
                .map_err(|_| IdentityError::InvalidFrame)?;
            if let Some(count) = drops.get_mut(&payload[8])
                && *count > 0
            {
                *count -= 1;
                return Ok(());
            }
        }
        self.send_packet(payload).await
    }

    #[cfg(test)]
    fn drop_next_path_control(&self, kind: u8) {
        if let Ok(mut drops) = self.test_drop_path_controls.lock() {
            *drops.entry(kind).or_default() += 1;
        }
    }

    pub(crate) fn retain_relay_endpoint(&mut self, endpoint: Endpoint) {
        self._relay_endpoint = Some(endpoint);
    }

    /// Attach the nominated ICE session whose consent lifetime follows this channel.
    pub fn set_ice_consent_monitor(&mut self, monitor: ice::IceConsentMonitor) {
        self.ice_consent = Some(monitor);
    }

    /// Return whether this channel is protected by an active ICE consent monitor.
    #[must_use]
    pub fn has_ice_consent_monitor(&self) -> bool {
        self.ice_consent.is_some()
    }

    /// Move this channel's nominated ICE session to another channel for the same peer path.
    ///
    /// This is used when an authenticated simultaneous-connect probe owns the ICE driver but
    /// loses the mesh connection election to the peer's accepted inbound channel.
    pub fn take_ice_consent_monitor(&mut self) -> Option<ice::IceConsentMonitor> {
        self.ice_consent.take()
    }

    /// Resolve when ICE consent expires; channels without ICE consent remain pending.
    pub async fn wait_ice_consent_failure(&self) {
        let Some(monitor) = &self.ice_consent else {
            std::future::pending::<()>().await;
            return;
        };
        let mut failed = monitor.failure_receiver();
        loop {
            if *failed.borrow() {
                return;
            }
            if failed.changed().await.is_err() {
                return;
            }
        }
    }

    pub(crate) fn ice_consent_degraded_receiver(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        self.ice_consent
            .as_ref()
            .map(ice::IceConsentMonitor::degraded_receiver)
    }

    pub(crate) fn ice_consent_failure_receiver(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        self.ice_consent
            .as_ref()
            .map(ice::IceConsentMonitor::failure_receiver)
    }

    /// Stop this channel's ICE driver and wait for its router registration to be released.
    pub async fn stop_ice_consent_monitor(&self) {
        if let Some(monitor) = &self.ice_consent {
            monitor.stop().await;
        }
    }

    #[must_use]
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        match &self.transport {
            PeerTransport::Quic(connection) => connection.remote_address(),
            PeerTransport::Tcp(transport) => transport.remote_address,
        }
    }

    #[must_use]
    pub fn transport_name(&self) -> &'static str {
        match &self.transport {
            PeerTransport::Quic(_) if self.relay => "Relay/QUIC/UDP",
            PeerTransport::Tcp(_) if self.relay => "Relay/TLS",
            PeerTransport::Quic(_) => "QUIC/UDP",
            PeerTransport::Tcp(_) => "TLS/TCP",
        }
    }

    /// Close the transport with a generic local shutdown reason.
    ///
    /// This does not wait for an attached ICE consent monitor. Use [`Self::close_async`] when
    /// the caller must wait for ICE session cleanup before retrying the same peer credentials.
    pub fn close(&self) {
        self.close_with_reason(PeerChannelCloseReason::LocalShutdown);
    }

    /// Close a QUIC transport with a reason that identifies the local decision.
    ///
    /// Use `peer path not selected` only when deterministic connection election rejects this
    /// channel. Other cleanup paths should use a distinct reason or [`Self::close`].
    pub fn close_with_reason(&self, reason: PeerChannelCloseReason) {
        let reason_text = reason.as_str();
        if let PeerTransport::Quic(connection) = &self.transport {
            tracing::debug!(
                channel_id = self.channel_id,
                remote = %connection.remote_address(),
                application_error_code = reason.application_error_code(),
                close_reason = reason_text,
                "closing QUIC peer channel locally"
            );
            connection.close(
                reason.application_error_code().into(),
                reason_text.as_bytes(),
            );
        }
    }

    /// Stop and await ICE consent cleanup, then close the peer transport.
    ///
    /// For TLS/TCP this also shuts down the local write half.
    pub async fn close_async(&self) {
        self.close_async_with_reason(PeerChannelCloseReason::LocalShutdown)
            .await;
    }

    /// Stop consent tracking and close with a decision-specific reason.
    pub async fn close_async_with_reason(&self, reason: PeerChannelCloseReason) {
        self.stop_ice_consent_monitor().await;
        self.close_with_reason(reason);
        if let PeerTransport::Tcp(transport) = &self.transport {
            let mut sender = transport.sender.lock().await;
            let _ = sender.shutdown().await;
        }
    }

    /// Send one bounded packet, fragmenting it when the transport frame cannot carry it whole.
    pub async fn send_packet(&self, payload: &[u8]) -> Result<(), IdentityError> {
        let _send_guard = self.send_lock.lock().await;
        if payload.len() > MAX_TUN_PACKET {
            return Err(IdentityError::InvalidFrame);
        }
        let transport_limit = match &self.transport {
            PeerTransport::Quic(connection) => connection
                .max_datagram_size()
                .ok_or(IdentityError::InvalidFrame)?,
            PeerTransport::Tcp(_) => FRAME_HEADER_LEN + MAX_PACKET_PAYLOAD,
        };
        let single_capacity = single_frame_payload_limit(transport_limit);
        if payload.len() <= single_capacity {
            let sequence = self.reserve_sequences(1)?;
            let frame = encode_frame(self.network_tag, sequence, payload);
            return self.send_frame(frame).await;
        }
        let fragment_capacity = fragment_payload_limit(transport_limit);
        if fragment_capacity == 0 {
            return Err(IdentityError::InvalidFrame);
        }
        let count = payload.len().div_ceil(fragment_capacity);
        if count > MAX_PACKET_FRAGMENTS {
            return Err(IdentityError::InvalidFrame);
        }
        let first_sequence = self.reserve_sequences(count)?;
        let total_len = u16::try_from(payload.len()).map_err(|_| IdentityError::InvalidFrame)?;
        let chunk_size =
            u16::try_from(fragment_capacity).map_err(|_| IdentityError::InvalidFrame)?;
        for (index, chunk) in payload.chunks(fragment_capacity).enumerate() {
            let sequence = first_sequence + index as u64;
            let frame = encode_fragment_frame(
                self.network_tag,
                sequence,
                first_sequence,
                index,
                count,
                total_len,
                chunk_size,
                chunk,
            );
            self.send_frame(frame).await?;
        }
        Ok(())
    }

    fn reserve_sequences(&self, count: usize) -> Result<u64, IdentityError> {
        let mut next_packet = self
            .next_packet
            .lock()
            .map_err(|_| IdentityError::InvalidFrame)?;
        let first = *next_packet;
        *next_packet = next_packet
            .checked_add(count as u64)
            .ok_or(IdentityError::InvalidFrame)?;
        Ok(first)
    }

    async fn send_frame(&self, frame: Vec<u8>) -> Result<(), IdentityError> {
        match &self.transport {
            PeerTransport::Quic(connection) => {
                if connection
                    .max_datagram_size()
                    .is_none_or(|max| frame.len() > max)
                {
                    return Err(IdentityError::InvalidFrame);
                }
                connection
                    .send_datagram(Bytes::from(frame))
                    .map_err(|error| IdentityError::Transport(error.to_string()))
            }
            PeerTransport::Tcp(transport) => {
                write_tcp_peer_frame(transport, &frame, TCP_PEER_FRAME_WRITE_TIMEOUT).await
            }
        }
    }

    /// Send an authenticated transport keepalive; receivers consume it without exposing it to TUN.
    pub async fn send_keepalive(&self) -> Result<(), IdentityError> {
        let mut nonce_bytes = [0_u8; 8];
        getrandom::fill(&mut nonce_bytes).map_err(|_| IdentityError::Random)?;
        let nonce = u64::from_be_bytes(nonce_bytes);
        {
            let mut health = self
                .health
                .lock()
                .map_err(|_| IdentityError::InvalidFrame)?;
            let expired = health
                .outstanding
                .iter()
                .filter(|(_, sent_at)| sent_at.elapsed() >= HEALTH_PROBE_TIMEOUT)
                .map(|(nonce, _)| *nonce)
                .collect::<Vec<_>>();
            for expired_nonce in expired {
                health.outstanding.remove(&expired_nonce);
                health.probes_missed = health.probes_missed.saturating_add(1);
            }
            while health.outstanding.len() >= 8 {
                if let Some(oldest) = health
                    .outstanding
                    .iter()
                    .min_by_key(|(_, sent_at)| **sent_at)
                    .map(|(id, _)| *id)
                {
                    health.outstanding.remove(&oldest);
                    health.probes_missed = health.probes_missed.saturating_add(1);
                }
            }
            health.outstanding.insert(nonce, Instant::now());
        }
        let mut payload = [0_u8; 9];
        payload[0] = HEALTH_PING;
        payload[1..].copy_from_slice(&nonce_bytes);
        if let Err(error) = self.send_packet(&payload).await {
            if let Ok(mut health) = self.health.lock() {
                health.outstanding.remove(&nonce);
                health.probes_missed = health.probes_missed.saturating_add(1);
            }
            return Err(error);
        }
        Ok(())
    }

    #[must_use]
    pub fn health_snapshot(&self) -> PeerHealthSnapshot {
        self.health
            .lock()
            .map(|health| PeerHealthSnapshot {
                rtt: health.rtt,
                probes_succeeded: health.probes_succeeded,
                probes_missed: health.probes_missed,
            })
            .unwrap_or_default()
    }

    /// Number of authenticated health pings received on this channel.
    #[must_use]
    pub fn health_probe_requests_received(&self) -> u64 {
        self.health
            .lock()
            .map(|health| health.probe_requests_received)
            .unwrap_or_default()
    }

    /// Respond to a peer's initial health probation while mesh election is settling.
    ///
    /// The accepted side may need to keep reading the selected channel while the
    /// deterministic outbound owner validates it. `response_grace` keeps the
    /// receive pump alive through the owner's consent probation after the minimum
    /// request count has arrived. Non-health packets are buffered for the normal
    /// tunnel reader.
    pub async fn serve_health_probe_requests(
        &self,
        minimum_requests: u64,
        request_timeout: Duration,
        response_grace: Duration,
    ) -> Result<(), IdentityError> {
        if minimum_requests == 0
            || minimum_requests > 8
            || request_timeout.is_zero()
            || request_timeout > Duration::from_secs(30)
            || response_grace > Duration::from_secs(30)
        {
            return Err(IdentityError::InvalidFrame);
        }
        let target = self
            .health_probe_requests_received()
            .saturating_add(minimum_requests);
        let request_deadline = tokio::time::Instant::now() + request_timeout;
        while self.health_probe_requests_received() < target {
            let packet =
                tokio::time::timeout_at(request_deadline, self.recv_packet_from_transport())
                    .await
                    .map_err(|_| {
                        IdentityError::Transport("timed out waiting for peer health probes".into())
                    })??;
            if !packet.is_empty() {
                self.pending_probe_packets
                    .lock()
                    .map_err(|_| IdentityError::InvalidFrame)?
                    .push(packet)?;
            }
        }

        let grace_deadline = tokio::time::Instant::now() + response_grace;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(grace_deadline) => return Ok(()),
                packet = self.recv_packet_from_transport() => {
                    let packet = packet?;
                    if !packet.is_empty() {
                        self.pending_probe_packets
                            .lock()
                            .map_err(|_| IdentityError::InvalidFrame)?
                            .push(packet)?;
                    }
                }
            }
        }
    }

    /// Validate a candidate path with authenticated ping/pong exchanges before it replaces a live path.
    pub async fn probe_health(
        &self,
        probes: u8,
        per_probe_timeout: Duration,
    ) -> Result<Duration, IdentityError> {
        if probes == 0 || probes > 8 || per_probe_timeout.is_zero() {
            return Err(IdentityError::InvalidFrame);
        }
        let mut maximum_rtt = Duration::ZERO;
        for _ in 0..probes {
            let succeeded_before = self.health_snapshot().probes_succeeded;
            self.send_keepalive().await?;
            let deadline = tokio::time::Instant::now() + per_probe_timeout;
            let retry_udp_probe = matches!(self.transport, PeerTransport::Quic(_));
            let mut next_retry = tokio::time::Instant::now() + Duration::from_millis(250);
            loop {
                let packet = if retry_udp_probe {
                    tokio::select! {
                        packet = self.recv_packet_from_transport() => packet?,
                        _ = tokio::time::sleep_until(next_retry), if next_retry < deadline => {
                            self.send_keepalive().await?;
                            next_retry = (tokio::time::Instant::now() + Duration::from_millis(250)).min(deadline);
                            continue;
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            return Err(IdentityError::CandidateProbeTimeout);
                        }
                    }
                } else {
                    tokio::time::timeout_at(deadline, self.recv_packet_from_transport())
                        .await
                        .map_err(|_| IdentityError::CandidateProbeTimeout)??
                };
                if !packet.is_empty() {
                    self.pending_probe_packets
                        .lock()
                        .map_err(|_| IdentityError::InvalidFrame)?
                        .push(packet)?;
                }
                let health = self.health_snapshot();
                if health.probes_succeeded > succeeded_before {
                    maximum_rtt = maximum_rtt.max(health.rtt.unwrap_or_default());
                    break;
                }
            }
        }
        Ok(maximum_rtt)
    }

    /// Receive one authenticated packet, reassembling bounded transport fragments as needed.
    pub async fn recv_packet(&self) -> Result<Vec<u8>, IdentityError> {
        if let Some(packet) = self
            .pending_probe_packets
            .lock()
            .map_err(|_| IdentityError::InvalidFrame)?
            .pop()
        {
            return Ok(packet);
        }
        self.recv_packet_from_transport().await
    }

    async fn recv_packet_from_transport(&self) -> Result<Vec<u8>, IdentityError> {
        loop {
            let frame = match &self.transport {
                PeerTransport::Quic(connection) => match connection.read_datagram().await {
                    Ok(frame) => frame.to_vec(),
                    Err(error) => {
                        let close_class = quic_connection_error_class(&error);
                        let application_close = quic_application_close_details(&error);
                        let application_error_code =
                            application_close.as_ref().map(|details| details.error_code);
                        let application_close_reason = application_close
                            .as_ref()
                            .map_or("", |details| details.reason.as_str());
                        let diagnostic =
                            quic_connection_error_diagnostic(&error, application_close.as_ref());
                        tracing::warn!(
                            channel_id = self.channel_id,
                            remote = %connection.remote_address(),
                            close_class,
                            application_error_code = ?application_error_code,
                            application_close_reason,
                            error = %diagnostic,
                            "QUIC peer datagram receive failed"
                        );
                        return Err(IdentityError::Transport(diagnostic));
                    }
                },
                PeerTransport::Tcp(transport) => {
                    read_tcp_peer_frame(transport, TCP_PEER_FRAME_READ_TIMEOUT).await?
                }
            };
            let decoded =
                decode_any_frame(&frame, self.network_tag).ok_or(IdentityError::InvalidFrame)?;
            let sequence = decoded.sequence;
            if !self
                .replay_window
                .lock()
                .map_err(|_| IdentityError::InvalidFrame)?
                .accept(sequence)
            {
                return Err(IdentityError::InvalidFrame);
            }
            let payload = match decoded.fragment {
                Some(fragment) => {
                    let packet = self
                        .fragments
                        .lock()
                        .map_err(|_| IdentityError::InvalidFrame)?
                        .accept(fragment)?;
                    let Some(packet) = packet else { continue };
                    packet
                }
                None => decoded.payload.to_vec(),
            };
            if payload.len() >= 9 && payload[..8] == PATH_CONTROL_PREFIX {
                match payload[8] {
                    PATH_PROMOTION_OFFER => {
                        // Older peers send the 17-byte nonce-only offer. Ignore it without
                        // acknowledging or closing the reliable channel so mixed-version
                        // sessions remain usable while direct promotion stays disabled.
                        if payload.len() == 17 {
                            return Ok(Vec::new());
                        }
                        if payload.len() != 49 {
                            return Err(IdentityError::InvalidFrame);
                        }
                        let nonce = u64::from_be_bytes(
                            payload[9..17]
                                .try_into()
                                .map_err(|_| IdentityError::InvalidFrame)?,
                        );
                        let binding: [u8; 32] = payload[17..]
                            .try_into()
                            .map_err(|_| IdentityError::InvalidFrame)?;
                        let ack_now = if let Ok(mut state) = self.path_promotion.lock() {
                            let now = Instant::now();
                            state.pending_remote_offers.retain(|(_, _, received_at)| {
                                now.duration_since(*received_at) < PATH_PROMOTION_OFFER_TTL
                            });
                            if state.local_ready && state.local_binding == Some(binding) {
                                true
                            } else if state.local_ready {
                                false
                            } else {
                                if let Some(existing) = state.pending_remote_offers.iter_mut().find(
                                    |(seen_nonce, seen_binding, _)| {
                                        *seen_nonce == nonce && *seen_binding == binding
                                    },
                                ) {
                                    existing.2 = now;
                                } else if state.pending_remote_offers.len() >= 8 {
                                    state.pending_remote_offers.pop_front();
                                    state.pending_remote_offers.push_back((nonce, binding, now));
                                } else {
                                    state.pending_remote_offers.push_back((nonce, binding, now));
                                }
                                false
                            }
                        } else {
                            false
                        };
                        if ack_now && let Err(error) = self.send_path_promotion_ack(nonce).await {
                            tracing::debug!(%error, "path promotion acknowledgment send failed; waiting for retry");
                        }
                    }
                    PATH_PROMOTION_ACK => {
                        if payload.len() != 17 {
                            return Err(IdentityError::InvalidFrame);
                        }
                        let nonce = u64::from_be_bytes(
                            payload[9..17]
                                .try_into()
                                .map_err(|_| IdentityError::InvalidFrame)?,
                        );
                        if let Ok(mut state) = self.path_promotion.lock() {
                            if state.acknowledged_offers.len() >= 8 {
                                state.acknowledged_offers.clear();
                            }
                            state.acknowledged_offers.insert(nonce);
                        }
                        self.path_promotion_changed.notify_one();
                    }
                    PATH_CANDIDATE_BINDING_OFFER => {
                        if payload.len() != 25 {
                            return Err(IdentityError::InvalidFrame);
                        }
                        let nonce: [u8; 16] = payload[9..]
                            .try_into()
                            .map_err(|_| IdentityError::InvalidFrame)?;
                        if let Ok(mut state) = self.path_promotion.lock() {
                            let now = Instant::now();
                            state.pending_candidate_offers.retain(|(_, received_at)| {
                                now.duration_since(*received_at) < PATH_CANDIDATE_BINDING_TTL
                            });
                            if let Some(existing) = state
                                .pending_candidate_offers
                                .iter_mut()
                                .find(|(existing, _)| *existing == nonce)
                            {
                                existing.1 = now;
                            } else if state.pending_candidate_offers.len() >= 8 {
                                state.pending_candidate_offers.pop_front();
                                state.pending_candidate_offers.push_back((nonce, now));
                            } else {
                                state.pending_candidate_offers.push_back((nonce, now));
                            }
                        }
                        let mut ack = [0_u8; 25];
                        ack[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
                        ack[8] = PATH_CANDIDATE_BINDING_ACK;
                        ack[9..].copy_from_slice(&nonce);
                        if let Err(error) = self.send_path_control_packet(&ack).await {
                            tracing::debug!(%error, "candidate binding acknowledgment send failed; waiting for retry");
                        }
                        self.candidate_binding_changed.notify_one();
                    }
                    PATH_CANDIDATE_BINDING_ACK => {
                        if payload.len() != 25 {
                            return Err(IdentityError::InvalidFrame);
                        }
                        let nonce: [u8; 16] = payload[9..]
                            .try_into()
                            .map_err(|_| IdentityError::InvalidFrame)?;
                        if let Ok(mut state) = self.path_promotion.lock() {
                            let now = Instant::now();
                            state.pending_candidate_acks.retain(|(_, received_at)| {
                                now.duration_since(*received_at) < PATH_CANDIDATE_BINDING_TTL
                            });
                            if !state
                                .pending_candidate_acks
                                .iter()
                                .any(|(existing, _)| *existing == nonce)
                            {
                                if state.pending_candidate_acks.len() >= 8 {
                                    state.pending_candidate_acks.pop_front();
                                }
                                state.pending_candidate_acks.push_back((nonce, now));
                            }
                        }
                        self.candidate_binding_changed.notify_one();
                    }
                    _ => return Err(IdentityError::InvalidFrame),
                }
                return Ok(Vec::new());
            }
            if payload.len() == 9 && matches!(payload[0], HEALTH_PING | HEALTH_PONG) {
                let nonce = u64::from_be_bytes(
                    payload[1..9]
                        .try_into()
                        .map_err(|_| IdentityError::InvalidFrame)?,
                );
                if payload[0] == HEALTH_PING {
                    if let Ok(mut health) = self.health.lock() {
                        health.probe_requests_received =
                            health.probe_requests_received.saturating_add(1);
                    }
                    let mut pong = payload.to_vec();
                    pong[0] = HEALTH_PONG;
                    self.send_packet(&pong).await?;
                } else if let Ok(mut health) = self.health.lock()
                    && let Some(sent_at) = health.outstanding.remove(&nonce)
                {
                    health.rtt = Some(sent_at.elapsed());
                    health.probes_succeeded = health.probes_succeeded.saturating_add(1);
                }
                return Ok(Vec::new());
            }
            return Ok(payload);
        }
    }
}

fn quic_connection_error_class(error: &quinn::ConnectionError) -> &'static str {
    match error {
        quinn::ConnectionError::VersionMismatch => "version_mismatch",
        quinn::ConnectionError::TransportError(_) => "transport_error",
        quinn::ConnectionError::ConnectionClosed(_) => "peer_transport_close",
        quinn::ConnectionError::ApplicationClosed(_) => "peer_application_close",
        quinn::ConnectionError::Reset => "peer_reset",
        quinn::ConnectionError::TimedOut => "timeout",
        quinn::ConnectionError::LocallyClosed => "local_close",
        quinn::ConnectionError::CidsExhausted => "cid_exhaustion",
    }
}

#[derive(Debug, PartialEq, Eq)]
struct QuicApplicationCloseDetails {
    error_code: u64,
    reason: String,
}

fn quic_application_close_details(
    error: &quinn::ConnectionError,
) -> Option<QuicApplicationCloseDetails> {
    let quinn::ConnectionError::ApplicationClosed(close) = error else {
        return None;
    };
    Some(QuicApplicationCloseDetails {
        error_code: close.error_code.into_inner(),
        reason: sanitize_quic_close_reason(&close.reason),
    })
}

fn sanitize_quic_close_reason(reason: &[u8]) -> String {
    String::from_utf8_lossy(reason)
        .chars()
        .take(128)
        .map(|character| {
            if character.is_control() {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect()
}

fn quic_connection_error_diagnostic(
    error: &quinn::ConnectionError,
    application_close: Option<&QuicApplicationCloseDetails>,
) -> String {
    if let Some(close) = application_close {
        if close.reason.is_empty() {
            format!(
                "peer closed QUIC channel with application error {}",
                close.error_code
            )
        } else {
            format!(
                "peer closed QUIC channel with application error {}: {}",
                close.error_code, close.reason
            )
        }
    } else {
        error.to_string()
    }
}

async fn write_tcp_peer_frame(
    transport: &TcpPeerTransport,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), IdentityError> {
    let write_result = tokio::time::timeout(timeout, async {
        let mut sender = transport.sender.lock().await;
        sender.write_u32(frame.len() as u32).await?;
        sender.write_all(frame).await
    })
    .await;
    match write_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            let mut sender = transport.sender.lock().await;
            let _ = sender.shutdown().await;
            Err(IdentityError::Transport(error.to_string()))
        }
        Err(error) => {
            let mut sender = transport.sender.lock().await;
            let _ = sender.shutdown().await;
            Err(IdentityError::Transport(error.to_string()))
        }
    }
}

async fn read_tcp_peer_frame(
    transport: &TcpPeerTransport,
    timeout: Duration,
) -> Result<Vec<u8>, IdentityError> {
    let read_result = tokio::time::timeout(timeout, async {
        let mut receiver = transport.receiver.lock().await;
        let frame_len = receiver.read_u32().await? as usize;
        if !(FRAME_HEADER_LEN..=FRAME_HEADER_LEN + MAX_PACKET_PAYLOAD).contains(&frame_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer frame length",
            ));
        }
        let mut frame = vec![0; frame_len];
        receiver.read_exact(&mut frame).await?;
        Ok(frame)
    })
    .await;
    match read_result {
        Ok(Ok(frame)) => Ok(frame),
        Ok(Err(error)) => {
            let mut sender = transport.sender.lock().await;
            let _ = sender.shutdown().await;
            if error.kind() == io::ErrorKind::InvalidData {
                Err(IdentityError::InvalidFrame)
            } else {
                Err(IdentityError::Transport(error.to_string()))
            }
        }
        Err(error) => {
            let mut sender = transport.sender.lock().await;
            let _ = sender.shutdown().await;
            Err(IdentityError::Transport(error.to_string()))
        }
    }
}

/// Bind one QUIC endpoint. Its TLS certificate is derived from the stable device key.
pub fn peer_endpoint(
    identity: &Identity,
    bind_addr: SocketAddr,
) -> Result<Endpoint, IdentityError> {
    Endpoint::server(peer_server_config(identity)?, bind_addr)
        .map_err(|error| IdentityError::Transport(error.to_string()))
}

/// Discover the mapped address and pass the same bound UDP socket to the QUIC endpoint.
pub async fn peer_endpoint_with_stun(
    identity: &Identity,
    bind_addr: SocketAddr,
    stun_server: SocketAddr,
) -> Result<(Endpoint, SocketAddr), IdentityError> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mapped_address = stun::discover_mapped_address(&socket, stun_server)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let socket = socket
        .into_std()
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| IdentityError::Transport("no QUIC runtime is available".to_owned()))?;
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(peer_server_config(identity)?),
        socket,
        runtime,
    )
    .map_err(|error| IdentityError::Transport(error.to_string()))?;
    Ok((endpoint, mapped_address))
}

fn peer_server_config(identity: &Identity) -> Result<quinn::ServerConfig, IdentityError> {
    let params = CertificateParams::new(vec!["mini-tunnel".to_owned()])
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let certificate = params
        .self_signed(&IdentityCertificateKey(identity))
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let certificate_der = CertificateDer::from(certificate.der().to_vec());
    let mut pkcs8 = identity.pkcs8_seed();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.clone()));
    pkcs8.fill(0);
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![certificate_der], server_key)
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    server_tls.alpn_protocols = vec![b"mini-tunnel-peer/2".to_vec()];
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(server_crypto));
    server_config.transport = std::sync::Arc::new(peer_transport_config());
    Ok(server_config)
}

fn peer_client_config(
    expected_key: [u8; 32],
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
) -> Result<quinn::ClientConfig, IdentityError> {
    peer_client_config_with_transport(
        expected_key,
        provider,
        std::sync::Arc::new(peer_transport_config()),
    )
}

fn peer_client_config_with_transport(
    expected_key: [u8; 32],
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    transport: std::sync::Arc<quinn::TransportConfig>,
) -> Result<quinn::ClientConfig, IdentityError> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(PinnedPeerVerifier {
            provider,
            expected_key,
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"mini-tunnel-peer/2".to_vec()];
    let mut config = quinn::ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|error| IdentityError::Transport(error.to_string()))?,
    ));
    config.transport_config(transport);
    Ok(config)
}

fn peer_tcp_server_config(
    identity: &Identity,
) -> Result<std::sync::Arc<rustls::ServerConfig>, IdentityError> {
    let params = CertificateParams::new(vec!["mini-tunnel".to_owned()])
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let certificate = params
        .self_signed(&IdentityCertificateKey(identity))
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let certificate_der = CertificateDer::from(certificate.der().to_vec());
    let mut pkcs8 = identity.pkcs8_seed();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.clone()));
    pkcs8.fill(0);
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![certificate_der], server_key)
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    config.alpn_protocols = vec![b"mini-tunnel-peer-tcp/1".to_vec()];
    Ok(std::sync::Arc::new(config))
}

fn peer_tcp_client_config(
    expected_key: [u8; 32],
) -> Result<std::sync::Arc<rustls::ClientConfig>, IdentityError> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(PinnedPeerVerifier {
            provider,
            expected_key,
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"mini-tunnel-peer-tcp/1".to_vec()];
    Ok(std::sync::Arc::new(config))
}

fn peer_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(64 * 1024));
    transport.datagram_send_buffer_size(64 * 1024);
    transport
}

/// Connect to a peer and pin its TLS certificate to the expected Ed25519 identity.
pub async fn connect_peer(
    endpoint: &Endpoint,
    remote_addr: SocketAddr,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = peer_client_config(expected_peer_key, provider)?;
    connect_peer_with_client_config(
        endpoint,
        remote_addr,
        network_id,
        identity,
        expected_peer_id,
        expected_peer_key,
        config,
    )
    .await
}

async fn connect_peer_with_client_config(
    endpoint: &Endpoint,
    remote_addr: SocketAddr,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
    config: quinn::ClientConfig,
) -> Result<PeerChannel, IdentityError> {
    connect_peer_with_client_config_timeout(
        endpoint,
        PeerConnectAttempt {
            remote_addr,
            network_id,
            identity,
            expected_peer_id,
            expected_peer_key,
            config,
            timeout: PEER_HANDSHAKE_TIMEOUT,
        },
    )
    .await
}

struct PeerConnectAttempt<'a> {
    remote_addr: SocketAddr,
    network_id: &'a str,
    identity: &'a Identity,
    expected_peer_id: &'a str,
    expected_peer_key: [u8; 32],
    config: quinn::ClientConfig,
    timeout: Duration,
}

async fn connect_peer_with_client_config_timeout(
    endpoint: &Endpoint,
    attempt: PeerConnectAttempt<'_>,
) -> Result<PeerChannel, IdentityError> {
    let PeerConnectAttempt {
        remote_addr,
        network_id,
        identity,
        expected_peer_id,
        expected_peer_key,
        config,
        timeout,
    } = attempt;
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key) {
        return Err(IdentityError::UnauthorizedPeer);
    }
    tokio::time::timeout(timeout, async {
        let connection = endpoint
            .connect_with(config, remote_addr, "mini-tunnel")
            .map_err(|error| IdentityError::Transport(error.to_string()))?
            .await
            .map_err(|error| IdentityError::Transport(error.to_string()))?;
        verify_connection_identity(&connection, &expected_peer_key)?;
        client_authenticate(&connection, network_id, identity, expected_peer_id).await?;
        Ok(new_channel(connection, network_id))
    })
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))?
}

fn peer_udp_relay_transport_config() -> quinn::TransportConfig {
    let mut transport = peer_transport_config();
    let payload_limit = (mini_tunnel_protocol::UDP_RELAY_MAX_DATAGRAM_LEN
        - mini_tunnel_protocol::UDP_RELAY_DATA_HEADER_LEN) as u16;
    transport.initial_mtu(payload_limit);
    transport.min_mtu(payload_limit);
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(payload_limit);
    transport.mtu_discovery_config(Some(discovery));
    transport
}

fn peer_server_config_with_udp_relay(
    identity: &Identity,
) -> Result<quinn::ServerConfig, IdentityError> {
    let mut config = peer_server_config(identity)?;
    config.transport = std::sync::Arc::new(peer_udp_relay_transport_config());
    Ok(config)
}

async fn connect_peer_with_udp_relay_transport(
    endpoint: &Endpoint,
    remote_addr: SocketAddr,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = peer_client_config_with_transport(
        expected_peer_key,
        provider,
        std::sync::Arc::new(peer_udp_relay_transport_config()),
    )?;
    connect_peer_with_client_config(
        endpoint,
        remote_addr,
        network_id,
        identity,
        expected_peer_id,
        expected_peer_key,
        config,
    )
    .await
}

/// Connect to a peer using a TLS-pinned TCP stream for reliable fallback transport.
pub async fn connect_tcp_peer(
    remote_addr: SocketAddr,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key) {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let socket = tokio::time::timeout(
        PEER_HANDSHAKE_TIMEOUT,
        tokio::net::TcpStream::connect(remote_addr),
    )
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))?
    .map_err(|error| IdentityError::Transport(error.to_string()))?;
    connect_tcp_peer_over_stream(
        socket,
        remote_addr,
        network_id,
        identity,
        expected_peer_id,
        expected_peer_key,
    )
    .await
}

/// Establish the existing pinned TLS peer protocol over an already-connected stream.
pub async fn connect_tcp_peer_over_stream(
    socket: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key) {
        return Err(IdentityError::UnauthorizedPeer);
    }
    set_tcp_nodelay(&socket)?;
    let server_name = ServerName::try_from("mini-tunnel")
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let connector = tokio_rustls::TlsConnector::from(peer_tcp_client_config(expected_peer_key)?);
    let mut stream = tokio::time::timeout(
        PEER_HANDSHAKE_TIMEOUT,
        connector.connect(server_name, socket),
    )
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))?
    .map_err(|error| IdentityError::Transport(error.to_string()))?;
    if stream.get_ref().1.alpn_protocol() != Some(b"mini-tunnel-peer-tcp/1") {
        return Err(IdentityError::UnauthorizedPeer);
    }
    tokio::time::timeout(
        PEER_HANDSHAKE_TIMEOUT,
        tcp_client_authenticate(&mut stream, network_id, identity, expected_peer_id),
    )
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))??;
    Ok(new_tcp_channel(Box::new(stream), remote_addr, network_id))
}

/// Connect through an authorized relay ticket, then negotiate pinned end-to-end peer TLS.
pub async fn connect_relay_peer(
    relay_addr: SocketAddr,
    ticket: &str,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key)
        || ticket.is_empty()
        || ticket.len() > 2048
    {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let mut socket = tokio::time::timeout(
        PEER_HANDSHAKE_TIMEOUT,
        tokio::net::TcpStream::connect(relay_addr),
    )
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))?
    .map_err(|error| IdentityError::Transport(error.to_string()))?;
    set_tcp_nodelay(&socket)?;
    let ticket_len: u16 = ticket
        .len()
        .try_into()
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    socket.write_all(b"MTRELAY1").await?;
    socket.write_u16(ticket_len).await?;
    socket.write_all(ticket.as_bytes()).await?;
    let public_key = identity.public_key();
    socket.write_all(&public_key).await?;
    if socket.read_u8().await? != 1 {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let mut challenge = [0_u8; 32];
    socket.read_exact(&mut challenge).await?;
    let proof = identity.sign(&mini_tunnel_protocol::relay_auth_signing_bytes(
        ticket,
        &challenge,
        &public_key,
    ));
    let proof = URL_SAFE_NO_PAD
        .decode(proof)
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    socket.write_all(&proof).await?;
    let ready = tokio::time::timeout(RELAY_PAIR_READY_TIMEOUT, socket.read_u8())
        .await
        .map_err(|_| {
            IdentityError::Transport("Relay peer pairing did not complete before timeout".into())
        })??;
    if ready != 2 {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let remote = socket.peer_addr()?;
    if identity.device_id().as_str() < expected_peer_id {
        let mut channel = connect_tcp_peer_over_stream(
            socket,
            remote,
            network_id,
            identity,
            expected_peer_id,
            expected_peer_key,
        )
        .await?;
        channel.relay = true;
        Ok(channel)
    } else {
        let acceptor = tokio_rustls::TlsAcceptor::from(peer_tcp_server_config(identity)?);
        let mut stream = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, acceptor.accept(socket))
            .await
            .map_err(|error| IdentityError::Transport(error.to_string()))?
            .map_err(|error| IdentityError::Transport(error.to_string()))?;
        if stream.get_ref().1.alpn_protocol() != Some(b"mini-tunnel-peer-tcp/1") {
            return Err(IdentityError::UnauthorizedPeer);
        }
        tokio::time::timeout(
            PEER_HANDSHAKE_TIMEOUT,
            tcp_server_authenticate(
                &mut stream,
                network_id,
                identity,
                &[(expected_peer_id.to_owned(), expected_peer_key)],
            ),
        )
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))??;
        let mut channel = new_tcp_channel(Box::new(stream), remote, network_id);
        channel.relay = true;
        Ok(channel)
    }
}

fn set_tcp_nodelay(socket: &tokio::net::TcpStream) -> Result<(), IdentityError> {
    socket
        .set_nodelay(true)
        .map_err(|error| IdentityError::Transport(error.to_string()))
}

/// Bind a TCP listener for authenticated TCP fallback sessions.
pub async fn peer_tcp_listener(
    bind_addr: SocketAddr,
) -> Result<tokio::net::TcpListener, IdentityError> {
    tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))
}

/// Accept and authenticate the next TCP member whose device identity is in the allowlist.
pub async fn accept_tcp_peer_any(
    listener: &tokio::net::TcpListener,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
) -> Result<(String, PeerChannel), IdentityError> {
    if allowed_peers.is_empty()
        || allowed_peers.iter().any(|(device_id, public_key)| {
            device_id != &mini_tunnel_protocol::device_id_from_public_key(public_key)
        })
    {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(peer_tcp_server_config(identity)?);
    let mut handshakes = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if handshakes.len() < MAX_PENDING_TCP_HANDSHAKES => {
                let (socket, remote_addr) = accepted?;
                let _ = socket.set_nodelay(true);
                handshakes.push(authenticate_tcp_candidate(
                    socket,
                    remote_addr,
                    acceptor.clone(),
                    network_id,
                    identity,
                    allowed_peers,
                ));
            }
            result = handshakes.next(), if !handshakes.is_empty() => {
                if let Some(Some(peer)) = result {
                    return Ok(peer);
                }
            }
        }
    }
}

/// Accept authenticated TLS/TCP peers using a runtime-refreshed allowlist.
pub async fn accept_tcp_peer_any_dynamic(
    listener: &tokio::net::TcpListener,
    network_id: &str,
    identity: &Identity,
    allowed_peers: tokio::sync::watch::Receiver<Vec<(String, [u8; 32])>>,
) -> Result<(String, PeerChannel), IdentityError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(peer_tcp_server_config(identity)?);
    let mut handshakes = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if handshakes.len() < MAX_PENDING_TCP_HANDSHAKES => {
                let (socket, remote_addr) = accepted?;
                let _ = socket.set_nodelay(true);
                let network_id = network_id.to_owned();
                let acceptor = acceptor.clone();
                let allowed_peers = allowed_peers.clone();
                handshakes.push(async move {
                    authenticate_tcp_candidate_dynamic(
                        socket,
                        remote_addr,
                        acceptor,
                        &network_id,
                        identity,
                        &allowed_peers,
                    )
                    .await
                });
            }
            result = handshakes.next(), if !handshakes.is_empty() => {
                if let Some(Some(peer)) = result {
                    return Ok(peer);
                }
            }
        }
    }
}

async fn authenticate_tcp_candidate(
    socket: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
) -> Option<(String, PeerChannel)> {
    authenticate_tcp_candidate_with_timeout(
        socket,
        remote_addr,
        acceptor,
        network_id,
        identity,
        allowed_peers,
        PEER_HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn authenticate_tcp_candidate_with_timeout(
    socket: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
    timeout: Duration,
) -> Option<(String, PeerChannel)> {
    tokio::time::timeout(timeout, async {
        let mut stream = acceptor.accept(socket).await.ok()?;
        if stream.get_ref().1.alpn_protocol() != Some(b"mini-tunnel-peer-tcp/1") {
            return None;
        }
        let device_id = tcp_server_authenticate(&mut stream, network_id, identity, allowed_peers)
            .await
            .ok()?;
        Some((
            device_id,
            new_tcp_channel(Box::new(stream), remote_addr, network_id),
        ))
    })
    .await
    .ok()?
}

async fn authenticate_tcp_candidate_dynamic(
    socket: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &tokio::sync::watch::Receiver<Vec<(String, [u8; 32])>>,
) -> Option<(String, PeerChannel)> {
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, async {
        let mut stream = acceptor.accept(socket).await.ok()?;
        if stream.get_ref().1.alpn_protocol() != Some(b"mini-tunnel-peer-tcp/1") {
            return None;
        }
        let current = allowed_peers.borrow().clone();
        if current.is_empty() || !valid_peer_allowlist(&current) {
            return None;
        }
        let device_id = tcp_server_authenticate(&mut stream, network_id, identity, &current)
            .await
            .ok()?;
        let latest = allowed_peers.borrow().clone();
        if !valid_peer_allowlist(&latest)
            || !latest
                .iter()
                .any(|(allowed_id, _)| allowed_id == &device_id)
        {
            return None;
        }
        Some((
            device_id,
            new_tcp_channel(Box::new(stream), remote_addr, network_id),
        ))
    })
    .await
    .ok()?
}

/// Race bounded batches of signed UDP candidates, then try TCP with a bounded fallback.
pub async fn connect_peer_candidates(
    endpoint: &Endpoint,
    candidates: &[String],
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<(PeerChannel, SocketAddr), CandidateConnectError> {
    if candidates.is_empty() {
        return Err(CandidateConnectError::NoCandidates);
    }
    if candidates.len() > MAX_PEER_CANDIDATES {
        return Err(CandidateConnectError::TooManyCandidates);
    }
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key) {
        return Err(CandidateConnectError::UnauthorizedPeer);
    }

    let mut checklist =
        candidate::CandidateChecklist::from_signaled(candidates, MAX_PEER_CANDIDATES)
            .ok_or(CandidateConnectError::TooManyCandidates)?;
    if checklist.checks().is_empty() {
        return Err(CandidateConnectError::NoUsableCandidates);
    }
    let mut last_error = None;
    let deadline = tokio::time::Instant::now() + CANDIDATE_CONNECT_BUDGET;
    let udp_candidates: Vec<_> = checklist
        .checks()
        .iter()
        .enumerate()
        .filter(|(_, check)| check.transport == candidate::CandidateTransport::Udp)
        .map(|(index, check)| (index, check.address))
        .collect();
    for batch in udp_candidates.chunks(UDP_CANDIDATE_PARALLELISM) {
        let mut attempts = FuturesUnordered::new();
        for &(index, address) in batch {
            checklist.mark_in_progress(index);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let attempt_timeout = UDP_CANDIDATE_TIMEOUT.min(remaining);
            attempts.push(async move {
                let result = tokio::time::timeout(
                    attempt_timeout,
                    connect_peer(
                        endpoint,
                        address,
                        network_id,
                        identity,
                        expected_peer_id,
                        expected_peer_key,
                    ),
                )
                .await;
                (index, address, result)
            });
        }
        while let Some((index, address, connection)) = attempts.next().await {
            match connection {
                Ok(Ok(channel)) => {
                    checklist.finish(index, true);
                    return Ok((channel, address));
                }
                Ok(Err(error @ IdentityError::UnauthorizedPeer)) => {
                    checklist.finish(index, false);
                    last_error = Some(error.to_string());
                }
                Ok(Err(error)) => {
                    checklist.finish(index, false);
                    last_error = Some(error.to_string());
                }
                Err(_) => {
                    checklist.finish(index, false);
                    last_error = Some(format!("connection to {address} timed out"));
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }

    while let Some(index) = checklist.next_waiting() {
        checklist.mark_in_progress(index);
        let candidate = checklist.checks()[index].clone();
        let address = candidate.address;
        debug_assert_eq!(candidate.transport, candidate::CandidateTransport::Tcp);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            checklist.finish(index, false);
            break;
        }
        let attempt_timeout = TCP_CANDIDATE_TIMEOUT.min(remaining);
        let connection = tokio::time::timeout(
            attempt_timeout,
            connect_tcp_peer(
                address,
                network_id,
                identity,
                expected_peer_id,
                expected_peer_key,
            ),
        )
        .await;
        match connection {
            Ok(Ok(channel)) => {
                checklist.finish(index, true);
                return Ok((channel, address));
            }
            Ok(Err(error @ IdentityError::UnauthorizedPeer)) => {
                checklist.finish(index, false);
                last_error = Some(error.to_string());
            }
            Ok(Err(error)) => {
                checklist.finish(index, false);
                last_error = Some(error.to_string());
            }
            Err(_) => {
                checklist.finish(index, false);
                last_error = Some(format!("connection to {address} timed out"));
            }
        }
    }
    Err(CandidateConnectError::Unreachable(
        last_error.unwrap_or_else(|| "no connection attempt completed".to_owned()),
    ))
}

/// Accept exactly one configured peer; its Ed25519 challenge proof is checked before returning.
pub async fn accept_peer(
    endpoint: &Endpoint,
    network_id: &str,
    identity: &Identity,
    expected_peer_id: &str,
    expected_peer_key: [u8; 32],
) -> Result<PeerChannel, IdentityError> {
    if expected_peer_id != mini_tunnel_protocol::device_id_from_public_key(&expected_peer_key) {
        return Err(IdentityError::UnauthorizedPeer);
    }
    accept_peer_with_timeout(
        endpoint,
        network_id,
        identity,
        Some((expected_peer_id, expected_peer_key)),
        PEER_HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn accept_peer_with_timeout(
    endpoint: &Endpoint,
    network_id: &str,
    identity: &Identity,
    expected_peer: Option<(&str, [u8; 32])>,
    timeout: Duration,
) -> Result<PeerChannel, IdentityError> {
    tokio::time::timeout(timeout, async {
        let incoming = endpoint
            .accept()
            .await
            .ok_or_else(|| IdentityError::Transport("endpoint closed".to_owned()))?;
        let connection = incoming
            .await
            .map_err(|error| IdentityError::Transport(error.to_string()))?;
        server_authenticate(&connection, network_id, identity, expected_peer, None).await?;
        Ok(new_channel(connection, network_id))
    })
    .await
    .map_err(|error| IdentityError::Transport(error.to_string()))?
}

/// Accept the next authenticated member from an allowlist, returning its identity for demux.
pub async fn accept_peer_any(
    endpoint: &Endpoint,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
) -> Result<(String, PeerChannel), IdentityError> {
    if allowed_peers.is_empty()
        || allowed_peers.iter().any(|(device_id, public_key)| {
            device_id != &mini_tunnel_protocol::device_id_from_public_key(public_key)
        })
    {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let mut handshakes = FuturesUnordered::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept(), if handshakes.len() < MAX_PENDING_QUIC_HANDSHAKES => {
                let Some(incoming) = incoming else {
                    return Err(IdentityError::Transport("endpoint closed".to_owned()));
                };
                handshakes.push(authenticate_quic_candidate(
                    incoming,
                    network_id,
                    identity,
                    allowed_peers,
                ));
            }
            result = handshakes.next(), if !handshakes.is_empty() => {
                if let Some(Some(peer)) = result {
                    return Ok(peer);
                }
            }
        }
    }
}

/// Accept authenticated peers using an allowlist that can be refreshed at runtime.
pub async fn accept_peer_any_dynamic(
    endpoint: &Endpoint,
    network_id: &str,
    identity: &Identity,
    allowed_peers: tokio::sync::watch::Receiver<Vec<(String, [u8; 32])>>,
) -> Result<(String, PeerChannel), IdentityError> {
    let mut handshakes = FuturesUnordered::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept(), if handshakes.len() < MAX_PENDING_QUIC_HANDSHAKES => {
                let Some(incoming) = incoming else {
                    return Err(IdentityError::Transport("endpoint closed".to_owned()));
                };
                let network_id = network_id.to_owned();
                let allowed_peers = allowed_peers.clone();
                handshakes.push(async move {
                    authenticate_quic_candidate_dynamic(
                        incoming,
                        &network_id,
                        identity,
                        &allowed_peers,
                    )
                    .await
                });
            }
            result = handshakes.next(), if !handshakes.is_empty() => {
                if let Some(Some(peer)) = result {
                    return Ok(peer);
                }
            }
        }
    }
}

async fn authenticate_quic_candidate(
    incoming: quinn::Incoming,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
) -> Option<(String, PeerChannel)> {
    authenticate_quic_candidate_with_timeout(
        incoming,
        network_id,
        identity,
        allowed_peers,
        PEER_HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn authenticate_quic_candidate_with_timeout(
    incoming: quinn::Incoming,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
    timeout: Duration,
) -> Option<(String, PeerChannel)> {
    tokio::time::timeout(timeout, async {
        let connection = incoming.await.ok()?;
        match server_authenticate(&connection, network_id, identity, None, Some(allowed_peers))
            .await
        {
            Ok((device_id, _)) => Some((device_id, new_channel(connection, network_id))),
            Err(_) => {
                connection.close(0_u32.into(), b"peer authentication rejected");
                None
            }
        }
    })
    .await
    .ok()?
}

async fn authenticate_quic_candidate_dynamic(
    incoming: quinn::Incoming,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &tokio::sync::watch::Receiver<Vec<(String, [u8; 32])>>,
) -> Option<(String, PeerChannel)> {
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, async {
        let connection = incoming.await.ok()?;
        let current = allowed_peers.borrow().clone();
        if current.is_empty() || !valid_peer_allowlist(&current) {
            connection.close(0_u32.into(), b"peer is not currently authorized");
            return None;
        }
        match server_authenticate(&connection, network_id, identity, None, Some(&current)).await {
            Ok((device_id, public_key)) => {
                let latest = allowed_peers.borrow().clone();
                if !valid_peer_allowlist(&latest)
                    || !latest.iter().any(|(allowed_id, allowed_key)| {
                        allowed_id == &device_id && allowed_key == &public_key
                    })
                {
                    connection.close(0_u32.into(), b"peer is not currently authorized");
                    None
                } else {
                    Some((device_id, new_channel(connection, network_id)))
                }
            }
            Err(_) => {
                connection.close(0_u32.into(), b"peer authentication rejected");
                None
            }
        }
    })
    .await
    .ok()?
}

fn valid_peer_allowlist(allowed_peers: &[(String, [u8; 32])]) -> bool {
    allowed_peers.iter().all(|(device_id, public_key)| {
        device_id == &mini_tunnel_protocol::device_id_from_public_key(public_key)
    })
}

fn new_channel(connection: Connection, network_id: &str) -> PeerChannel {
    let hash = Sha256::digest(network_id.as_bytes());
    let mut network_tag = [0_u8; 16];
    network_tag.copy_from_slice(&hash[..16]);
    PeerChannel {
        channel_id: next_peer_channel_id(),
        transport: PeerTransport::Quic(connection),
        relay: false,
        network_tag,
        next_packet: Mutex::new(0),
        send_lock: tokio::sync::Mutex::new(()),
        replay_window: Mutex::new(ReplayWindow::default()),
        fragments: Mutex::new(FragmentReassembler::default()),
        pending_probe_packets: Mutex::new(PendingProbePackets::default()),
        health: Mutex::new(PeerHealth::default()),
        path_promotion: Mutex::new(PathPromotionState::default()),
        path_promotion_changed: tokio::sync::Notify::new(),
        candidate_binding_changed: tokio::sync::Notify::new(),
        #[cfg(test)]
        test_drop_path_controls: Mutex::new(HashMap::new()),
        ice_consent: None,
        _relay_endpoint: None,
    }
}

fn new_tcp_channel(
    stream: BoxedPeerIo,
    remote_address: SocketAddr,
    network_id: &str,
) -> PeerChannel {
    let hash = Sha256::digest(network_id.as_bytes());
    let mut network_tag = [0_u8; 16];
    network_tag.copy_from_slice(&hash[..16]);
    let (receiver, sender) = tokio::io::split(stream);
    PeerChannel {
        channel_id: next_peer_channel_id(),
        transport: PeerTransport::Tcp(TcpPeerTransport {
            sender: tokio::sync::Mutex::new(sender),
            receiver: tokio::sync::Mutex::new(receiver),
            remote_address,
        }),
        relay: false,
        network_tag,
        next_packet: Mutex::new(0),
        send_lock: tokio::sync::Mutex::new(()),
        replay_window: Mutex::new(ReplayWindow::default()),
        fragments: Mutex::new(FragmentReassembler::default()),
        pending_probe_packets: Mutex::new(PendingProbePackets::default()),
        health: Mutex::new(PeerHealth::default()),
        path_promotion: Mutex::new(PathPromotionState::default()),
        path_promotion_changed: tokio::sync::Notify::new(),
        candidate_binding_changed: tokio::sync::Notify::new(),
        #[cfg(test)]
        test_drop_path_controls: Mutex::new(HashMap::new()),
        ice_consent: None,
        _relay_endpoint: None,
    }
}

fn verify_connection_identity(
    connection: &Connection,
    expected_key: &[u8; 32],
) -> Result<(), IdentityError> {
    let identity = connection
        .peer_identity()
        .ok_or(IdentityError::UnauthorizedPeer)?;
    let certificates = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    let certificate = certificates
        .first()
        .ok_or(IdentityError::UnauthorizedPeer)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    if parsed
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .as_ref()
        != expected_key
    {
        return Err(IdentityError::UnauthorizedPeer);
    }
    Ok(())
}

#[derive(Debug)]
struct PinnedPeerVerifier {
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    expected_key: [u8; 32],
}

impl ServerCertVerifier for PinnedPeerVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let public_key = &parsed.tbs_certificate.subject_pki.subject_public_key.data;
        if public_key.len() != 32 || public_key.as_ref() != self.expected_key {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn client_authenticate(
    connection: &Connection,
    network_id: &str,
    identity: &Identity,
    server_id: &str,
) -> Result<(), IdentityError> {
    let (mut send, mut recv) = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, connection.open_bi())
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| IdentityError::Random)?;
    // Announce the signing key so a multi-peer listener can demultiplex incoming connections.
    send.write_all(&identity.public_key())
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    send.write_all(&nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut server_nonce = [0_u8; 32];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, recv.read_exact(&mut server_nonce))
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let proof = auth_bytes(
        network_id,
        &identity.device_id(),
        server_id,
        &nonce,
        &server_nonce,
    );
    let signature = URL_SAFE_NO_PAD
        .decode(identity.sign(&proof))
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    send.write_all(&signature)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut accepted = [0_u8; 1];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, recv.read_exact(&mut accepted))
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    if accepted[0] != 1 {
        return Err(IdentityError::UnauthorizedPeer);
    }
    Ok(())
}

async fn server_authenticate(
    connection: &Connection,
    network_id: &str,
    identity: &Identity,
    expected_peer: Option<(&str, [u8; 32])>,
    allowed_peers: Option<&[(String, [u8; 32])]>,
) -> Result<(String, [u8; 32]), IdentityError> {
    let (mut send, mut recv) = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, connection.accept_bi())
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut client_key = [0_u8; 32];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, recv.read_exact(&mut client_key))
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let client_id = mini_tunnel_protocol::device_id_from_public_key(&client_key);
    if expected_peer.is_some_and(|(expected_id, expected_key)| {
        expected_id != client_id || expected_key != client_key
    }) || allowed_peers.is_some_and(|allowed| {
        !allowed
            .iter()
            .any(|(allowed_id, allowed_key)| allowed_id == &client_id && allowed_key == &client_key)
    }) {
        let _ = send.write_all(&[0]).await;
        return Err(IdentityError::UnauthorizedPeer);
    }
    let mut client_nonce = [0_u8; 32];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, recv.read_exact(&mut client_nonce))
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut server_nonce = [0_u8; 32];
    getrandom::fill(&mut server_nonce).map_err(|_| IdentityError::Random)?;
    send.write_all(&server_nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut signature = [0_u8; 64];
    tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, recv.read_exact(&mut signature))
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let proof = auth_bytes(
        network_id,
        &client_id,
        &identity.device_id(),
        &client_nonce,
        &server_nonce,
    );
    let key = VerifyingKey::from_bytes(&client_key).map_err(|_| IdentityError::UnauthorizedPeer)?;
    key.verify_strict(&proof, &Signature::from_bytes(&signature))
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    send.write_all(&[1])
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    Ok((client_id, client_key))
}

async fn tcp_client_authenticate<S>(
    stream: &mut S,
    network_id: &str,
    identity: &Identity,
    server_id: &str,
) -> Result<(), IdentityError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| IdentityError::Random)?;
    stream
        .write_all(&identity.public_key())
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    stream
        .write_all(&nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut server_nonce = [0_u8; 32];
    stream
        .read_exact(&mut server_nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let proof = auth_bytes(
        network_id,
        &identity.device_id(),
        server_id,
        &nonce,
        &server_nonce,
    );
    let signature = identity.signing_key.sign(&proof).to_bytes();
    stream
        .write_all(&signature)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut accepted = [0_u8; 1];
    stream
        .read_exact(&mut accepted)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    if accepted[0] != 1 {
        return Err(IdentityError::UnauthorizedPeer);
    }
    Ok(())
}

async fn tcp_server_authenticate<S>(
    stream: &mut S,
    network_id: &str,
    identity: &Identity,
    allowed_peers: &[(String, [u8; 32])],
) -> Result<String, IdentityError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_key = [0_u8; 32];
    stream
        .read_exact(&mut client_key)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let client_id = mini_tunnel_protocol::device_id_from_public_key(&client_key);
    if !allowed_peers
        .iter()
        .any(|(device_id, public_key)| device_id == &client_id && public_key == &client_key)
    {
        return Err(IdentityError::UnauthorizedPeer);
    }
    let mut client_nonce = [0_u8; 32];
    stream
        .read_exact(&mut client_nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut server_nonce = [0_u8; 32];
    getrandom::fill(&mut server_nonce).map_err(|_| IdentityError::Random)?;
    stream
        .write_all(&server_nonce)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let mut signature = [0_u8; 64];
    stream
        .read_exact(&mut signature)
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    let proof = auth_bytes(
        network_id,
        &client_id,
        &identity.device_id(),
        &client_nonce,
        &server_nonce,
    );
    let key = VerifyingKey::from_bytes(&client_key).map_err(|_| IdentityError::UnauthorizedPeer)?;
    key.verify_strict(&proof, &Signature::from_bytes(&signature))
        .map_err(|_| IdentityError::UnauthorizedPeer)?;
    stream
        .write_all(&[1])
        .await
        .map_err(|error| IdentityError::Transport(error.to_string()))?;
    Ok(client_id)
}

fn auth_bytes(
    network_id: &str,
    client_id: &str,
    server_id: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = b"mini-tunnel/quic-peer-auth/v1\0".to_vec();
    for part in [
        network_id.as_bytes(),
        client_id.as_bytes(),
        server_id.as_bytes(),
        client_nonce,
        server_nonce,
    ] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn encode_frame(network_tag: [u8; 16], sequence: u64, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.push(1);
    frame.extend_from_slice(&network_tag);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn single_frame_payload_limit(transport_limit: usize) -> usize {
    transport_limit
        .saturating_sub(FRAME_HEADER_LEN)
        .min(MAX_PACKET_PAYLOAD)
}

fn fragment_payload_limit(transport_limit: usize) -> usize {
    transport_limit
        .saturating_sub(FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN)
        .min(MAX_PACKET_PAYLOAD - FRAGMENT_HEADER_LEN)
}

#[allow(clippy::too_many_arguments)]
fn encode_fragment_frame(
    network_tag: [u8; 16],
    sequence: u64,
    packet_id: u64,
    index: usize,
    count: usize,
    total_len: u16,
    chunk_size: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN + payload.len());
    frame.push(2);
    frame.extend_from_slice(&network_tag);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&packet_id.to_be_bytes());
    frame.extend_from_slice(&(index as u16).to_be_bytes());
    frame.extend_from_slice(&(count as u16).to_be_bytes());
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&chunk_size.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn decode_any_frame(frame: &[u8], network_tag: [u8; 16]) -> Option<DecodedFrame<'_>> {
    if frame.len() < FRAME_HEADER_LEN || frame[1..17] != network_tag {
        return None;
    }
    let sequence = u64::from_be_bytes(frame[17..25].try_into().ok()?);
    match frame[0] {
        1 if frame.len() <= FRAME_HEADER_LEN + MAX_PACKET_PAYLOAD => Some(DecodedFrame {
            sequence,
            payload: &frame[FRAME_HEADER_LEN..],
            fragment: None,
        }),
        2 if frame.len() > FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN
            && frame.len() <= FRAME_HEADER_LEN + MAX_PACKET_PAYLOAD =>
        {
            let packet_id = u64::from_be_bytes(frame[25..33].try_into().ok()?);
            let index = usize::from(u16::from_be_bytes(frame[33..35].try_into().ok()?));
            let count = usize::from(u16::from_be_bytes(frame[35..37].try_into().ok()?));
            let total_len = usize::from(u16::from_be_bytes(frame[37..39].try_into().ok()?));
            let chunk_size = usize::from(u16::from_be_bytes(frame[39..41].try_into().ok()?));
            if packet_id.checked_add(index as u64)? != sequence {
                return None;
            }
            Some(DecodedFrame {
                sequence,
                payload: &[],
                fragment: Some(DecodedFragment {
                    packet_id,
                    index,
                    count,
                    total_len,
                    chunk_size,
                    payload: &frame[FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN..],
                }),
            })
        }
        _ => None,
    }
}

#[derive(Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bits: u64,
}

impl ReplayWindow {
    fn accept(&mut self, sequence: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bits = 1;
                true
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.bits = if shift >= 64 {
                    1
                } else {
                    (self.bits << shift) | 1
                };
                self.highest = Some(sequence);
                true
            }
            Some(highest) => {
                let offset = highest - sequence;
                if offset >= 64 {
                    return false;
                }
                let bit = 1_u64 << offset;
                if self.bits & bit != 0 {
                    false
                } else {
                    self.bits |= bit;
                    true
                }
            }
        }
    }
}

#[must_use]
pub fn identity_path() -> Option<PathBuf> {
    let state_dir = std::env::var_os("MINI_TUNNEL_STATE_DIR")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    identity_path_for_state_dir(state_dir.as_deref())
}

fn identity_path_for_state_dir(state_dir: Option<&Path>) -> Option<PathBuf> {
    state_dir.map(|root| root.join("device.key"))
}

#[must_use]
pub fn default_identity_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("org", "ilovn", "mini-tunnel")
        .map(|dirs| dirs.config_dir().join("device.key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_v0_3_0_single_frame(network_tag: [u8; 16], sequence: u64, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(25 + payload.len());
        frame.push(1);
        frame.extend_from_slice(&network_tag);
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn decode_v0_3_0_single_frame(frame: &[u8], network_tag: [u8; 16]) -> Option<(u64, &[u8])> {
        if frame.len() < 25 || frame[0] != 1 || frame[1..17] != network_tag {
            return None;
        }
        Some((
            u64::from_be_bytes(frame[17..25].try_into().ok()?),
            &frame[25..],
        ))
    }

    fn auth_bytes_v0_3_0(
        network_id: &str,
        client_id: &str,
        server_id: &str,
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
    ) -> Vec<u8> {
        let mut bytes = b"mini-tunnel/quic-peer-auth/v1\0".to_vec();
        for part in [
            network_id.as_bytes(),
            client_id.as_bytes(),
            server_id.as_bytes(),
            client_nonce,
            server_nonce,
        ] {
            bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        bytes
    }

    fn peer_client_config_v0_3_0(
        expected_key: [u8; 32],
    ) -> Result<quinn::ClientConfig, IdentityError> {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|error| IdentityError::Transport(error.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(PinnedPeerVerifier {
                provider,
                expected_key,
            }))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"mini-tunnel-peer/2".to_vec()];
        let mut config = quinn::ClientConfig::new(std::sync::Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)
                .map_err(|error| IdentityError::Transport(error.to_string()))?,
        ));
        config.transport_config(std::sync::Arc::new(peer_transport_config()));
        Ok(config)
    }

    fn peer_tcp_client_config_v0_3_0(
        expected_key: [u8; 32],
    ) -> Result<std::sync::Arc<rustls::ClientConfig>, IdentityError> {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|error| IdentityError::Transport(error.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(PinnedPeerVerifier {
                provider,
                expected_key,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"mini-tunnel-peer-tcp/1".to_vec()];
        Ok(std::sync::Arc::new(config))
    }

    #[test]
    fn explicit_state_directory_places_identity_in_root() {
        let root = Path::new("/var/lib/mini-tunnel");
        assert_eq!(
            identity_path_for_state_dir(Some(root)),
            Some(root.join("device.key"))
        );
        assert_eq!(identity_path_for_state_dir(None), None);
    }

    #[test]
    fn quic_connection_errors_have_distinct_diagnostic_classes() {
        assert_eq!(
            quic_connection_error_class(&quinn::ConnectionError::LocallyClosed),
            "local_close"
        );
        assert_eq!(
            quic_connection_error_class(&quinn::ConnectionError::TimedOut),
            "timeout"
        );
        assert_eq!(
            quic_connection_error_class(&quinn::ConnectionError::Reset),
            "peer_reset"
        );
        assert_eq!(
            quic_connection_error_class(&quinn::ConnectionError::VersionMismatch),
            "version_mismatch"
        );
    }

    #[test]
    fn peer_channel_close_reasons_keep_election_distinct_from_shutdown() {
        assert_ne!(
            PeerChannelCloseReason::LocalShutdown.as_str(),
            PeerChannelCloseReason::PathNotSelected.as_str()
        );
        assert_eq!(
            PeerChannelCloseReason::DuplicatePath.as_str(),
            "duplicate mesh path"
        );
        assert_eq!(
            PeerChannelCloseReason::PathProbationFailed.as_str(),
            "path probation failed"
        );
        assert_eq!(
            PeerChannelCloseReason::LocalShutdown.application_error_code(),
            0x4d54_0001
        );
        assert_eq!(
            PeerChannelCloseReason::PathNotSelected.application_error_code(),
            0x4d54_0002
        );
        assert_eq!(
            PeerChannelCloseReason::DuplicatePath.application_error_code(),
            0x4d54_0003
        );
        assert_eq!(
            PeerChannelCloseReason::PathProbationFailed.application_error_code(),
            0x4d54_0004
        );
    }

    #[test]
    fn quic_application_close_diagnostics_preserve_code_and_sanitize_reason() {
        let error = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: PeerChannelCloseReason::PathNotSelected
                .application_error_code()
                .into(),
            reason: Bytes::from_static(b"peer path not selected\n\0"),
        });
        let details = quic_application_close_details(&error).expect("application close details");
        assert_eq!(details.error_code, 0x4d54_0002);
        assert_eq!(details.reason, "peer path not selected\u{fffd}\u{fffd}");

        let diagnostic = quic_connection_error_diagnostic(&error, Some(&details));
        assert_eq!(
            diagnostic,
            format!(
                "peer closed QUIC channel with application error {}: peer path not selected\u{fffd}\u{fffd}",
                PeerChannelCloseReason::PathNotSelected.application_error_code()
            )
        );
        assert_eq!(
            sanitize_quic_close_reason(&vec![b'x'; 256]).chars().count(),
            128,
            "untrusted remote close reason is bounded"
        );
    }

    #[tokio::test]
    async fn close_async_waits_for_ice_monitor_and_releases_registration() {
        let router = ice::IceDatagramRouterHandle::default();
        let local_ufrag = "closeAsyncLocal".to_owned();
        let remote_ufrag = "closeAsyncRemote".to_owned();
        let (_datagrams, registration) = router
            .register_guarded(local_ufrag.clone(), remote_ufrag.clone(), 8)
            .expect("register ICE session owned by channel monitor");
        let (monitor, mut cancelled, _) = ice::IceConsentMonitor::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (stop_requested_tx, stop_requested_rx) = tokio::sync::oneshot::channel();
        let (allow_stop_tx, allow_stop_rx) = tokio::sync::oneshot::channel();
        let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _registration = registration;
            started_tx.send(()).expect("test waits for monitor startup");
            let _ = cancelled.changed().await;
            stop_requested_tx
                .send(())
                .expect("test observes monitor stop request");
            let _ = allow_stop_rx.await;
            let _ = stopped_tx.send(());
        });
        monitor.set_task(task).await;

        let (stream, _remote_stream) = tokio::io::duplex(1024);
        let mut channel = new_tcp_channel(
            Box::new(stream),
            "127.0.0.1:42000".parse().expect("test remote address"),
            "close-async-test",
        );
        channel.set_ice_consent_monitor(monitor);
        started_rx.await.expect("monitor owns the ICE registration");

        let close = tokio::spawn(async move { channel.close_async().await });
        stop_requested_rx
            .await
            .expect("close_async signals its ICE monitor");
        assert!(
            !close.is_finished(),
            "close_async must await monitor task completion before returning"
        );
        allow_stop_tx
            .send(())
            .expect("allow monitor to release its ICE registration");
        close.await.expect("join asynchronous channel close");
        stopped_rx
            .await
            .expect("monitor task stopped before close_async returned");

        let (_datagrams, registration) = router
            .register_guarded(local_ufrag, remote_ufrag, 8)
            .expect("same ICE session can be registered after channel close completes");
        drop(registration);
    }

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn pending_probe_packet_buffer_is_ordered_and_bounded() {
        let mut pending = PendingProbePackets::default();
        pending.push(vec![1; MAX_TUN_PACKET]).expect("first packet");
        pending
            .push(vec![2; MAX_TUN_PACKET])
            .expect("second packet");
        assert_eq!(pending.bytes, 2 * MAX_TUN_PACKET);
        assert_eq!(pending.pop(), Some(vec![1; MAX_TUN_PACKET]));
        assert_eq!(pending.bytes, MAX_TUN_PACKET);
        assert_eq!(pending.pop(), Some(vec![2; MAX_TUN_PACKET]));

        for _ in 0..MAX_PENDING_PROBE_PACKETS {
            pending.push(vec![0]).expect("packet within item limit");
        }
        assert!(pending.push(vec![3]).is_err());

        let mut oversized = PendingProbePackets::default();
        assert!(
            oversized
                .push(vec![0; MAX_PENDING_PROBE_BYTES + 1])
                .is_err()
        );
    }

    #[test]
    fn reconnect_backoff_is_bounded() {
        for attempt in 0..100 {
            assert!(reconnect_delay(attempt) <= Duration::from_secs(30));
            assert!(mesh_reconnect_delay(attempt) <= Duration::from_secs(8));
        }
    }

    #[test]
    fn relay_pair_window_covers_candidate_dial_budget_with_headroom() {
        assert!(
            mini_tunnel_relay::DEFAULT_PAIR_TIMEOUT
                >= CANDIDATE_CONNECT_BUDGET + Duration::from_secs(5),
            "relay pairing must stay open while the slower peer checks signed TCP candidates"
        );
    }

    #[test]
    fn identity_is_stable_across_loads_and_private_file_is_created() {
        let dir =
            std::env::temp_dir().join(format!("mini-tunnel-identity-{}", uuid::Uuid::new_v4()));
        let path = dir.join("device.key");
        let first = Identity::load_or_create_at(path.clone()).expect("create identity");
        let id = first.device_id();
        drop(first);
        let second = Identity::load_or_create_at(path.clone()).expect("load identity");
        assert_eq!(id, second.device_id());
        assert_eq!(fs::metadata(&path).expect("key metadata").len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path)
                    .expect("key metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[test]
    fn identity_creation_does_not_change_existing_parent_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "mini-tunnel-identity-parent-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create parent directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
                .expect("set existing parent permissions");
        }
        let path = dir.join("device.key");
        Identity::load_or_create_at(path).expect("create identity in existing parent");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir)
                    .expect("parent metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
        fs::remove_dir_all(dir).expect("remove parent directory");
    }

    #[cfg(unix)]
    #[test]
    fn identity_loader_rejects_symbolic_links_without_reading_the_target() {
        let dir = std::env::temp_dir().join(format!(
            "mini-tunnel-identity-symlink-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        let target = dir.join("target.key");
        fs::write(&target, [17_u8; 32]).expect("write target seed");
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
            .expect("set target permissions");
        let path = dir.join("device.key");
        symlink(&target, &path).expect("create identity symlink");
        assert!(matches!(
            Identity::load_or_create_at(path),
            Err(IdentityError::UnsafePath)
        ));
        assert_eq!(
            fs::read(&target).expect("target remains intact"),
            [17_u8; 32]
        );
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[test]
    fn concurrent_identity_creation_publishes_one_stable_seed_without_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "mini-tunnel-identity-race-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("device.key");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let workers = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    Identity::load_or_create_at(path)
                        .expect("concurrent identity load or create")
                        .device_id()
                })
            })
            .collect::<Vec<_>>();
        let ids = workers
            .into_iter()
            .map(|worker| worker.join().expect("identity worker"))
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(ids.len(), 1);
        assert_eq!(fs::metadata(&path).expect("identity file").len(), 32);
        assert_eq!(
            fs::read_dir(&dir).expect("identity directory").count(),
            1,
            "temporary seed links are cleaned after publication"
        );
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[tokio::test]
    async fn async_peer_close_terminates_a_tcp_peer_read_loop() {
        let (stream_a, stream_b) = tokio::io::duplex(128);
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000);
        let channel_a = new_tcp_channel(Box::new(stream_a), address, "office");
        let channel_b = new_tcp_channel(Box::new(stream_b), address, "office");
        channel_a.close_async().await;
        assert!(
            tokio::time::timeout(Duration::from_secs(1), channel_b.recv_packet())
                .await
                .expect("TCP close reaches the peer")
                .is_err()
        );
    }

    #[test]
    fn rejects_malformed_identity_file() {
        let dir =
            std::env::temp_dir().join(format!("mini-tunnel-identity-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp directory");
        let path = dir.join("device.key");
        fs::write(&path, b"short").expect("write malformed key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("set safe test-key permissions");
        }
        assert!(matches!(
            Identity::load_or_create_at(path),
            Err(IdentityError::InvalidKey)
        ));
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[tokio::test]
    async fn quic_peer_channel_authenticates_and_transfers_bounded_datagrams() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-quic-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let addr_b = endpoint_b.local_addr().expect("endpoint B address");
        let b_id = b.device_id();
        let b_key = b.public_key();
        let a_id = a.device_id();
        let a_key = a.public_key();
        let server_endpoint = endpoint_b.clone();
        let accept =
            tokio::spawn(
                async move { accept_peer(&server_endpoint, "office", &b, &a_id, a_key).await },
            );
        let candidates = vec![
            "not-an-address".to_owned(),
            "127.0.0.1:0".to_owned(),
            addr_b.to_string(),
        ];
        let (channel_a, connected_addr) =
            connect_peer_candidates(&endpoint_a, &candidates, "office", &a, &b_id, b_key)
                .await
                .expect("authenticated QUIC peer from candidate list");
        assert_eq!(connected_addr, addr_b);
        let channel_b = accept
            .await
            .expect("accept task")
            .expect("accepted QUIC peer");
        assert_eq!(channel_a.transport_name(), "QUIC/UDP");
        assert_ne!(
            channel_a.channel_id(),
            channel_b.channel_id(),
            "each authenticated connection gets its own local correlation ID"
        );
        channel_a
            .send_packet(b"overlay-ip-packet")
            .await
            .expect("send packet");
        assert_eq!(
            channel_b.recv_packet().await.expect("receive packet"),
            b"overlay-ip-packet"
        );
        let large_packet = (0..4096).map(|byte| (byte % 251) as u8).collect::<Vec<_>>();
        channel_a
            .send_packet(&large_packet)
            .await
            .expect("send fragmented IPv6-sized packet");
        assert_eq!(
            channel_b.recv_packet().await.expect("reassemble packet"),
            large_packet
        );
        assert!(matches!(
            channel_a.send_packet(&vec![0; MAX_TUN_PACKET + 1]).await,
            Err(IdentityError::InvalidFrame)
        ));
        channel_a.close_with_reason(PeerChannelCloseReason::PathNotSelected);
        let peer_close = tokio::time::timeout(Duration::from_secs(1), channel_b.recv_packet())
            .await
            .expect("peer receives the election close")
            .expect_err("closed QUIC channel cannot deliver another frame");
        assert!(
            peer_close.to_string().contains("peer path not selected"),
            "peer-side close diagnostics preserve the election decision: {peer_close}"
        );
        assert!(
            peer_close.to_string().contains(&format!(
                "application error {}",
                PeerChannelCloseReason::PathNotSelected.application_error_code()
            )),
            "peer-side diagnostics preserve the QUIC application error code: {peer_close}"
        );
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn candidate_health_probe_preserves_payloads_for_the_tunnel_receiver() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-probe-buffer-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let remote = endpoint_b.local_addr().expect("endpoint B address");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let accept = tokio::spawn(async move {
            accept_peer(&server_endpoint, "probe-buffer", &b, &a_id, a_key).await
        });
        let channel_a = tokio::time::timeout(
            Duration::from_secs(3),
            connect_peer(&endpoint_a, remote, "probe-buffer", &a, &b_id, b_key),
        )
        .await
        .expect("connection handshake timed out")
        .expect("authenticated QUIC peer");
        let channel_b = accept.await.expect("accept task").expect("accepted peer");

        let payload = b"packet received while the candidate is being probed";
        channel_b
            .send_packet(payload)
            .await
            .expect("queue peer payload before health probe");
        let (release_server_tx, release_server_rx) = tokio::sync::oneshot::channel();
        let respond_to_probe = tokio::spawn(async move {
            let response = channel_b.recv_packet().await;
            let _ = release_server_rx.await;
            response
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            channel_a.probe_health(1, Duration::from_secs(2)),
        )
        .await
        .expect("candidate health probe did not finish")
        .expect("candidate path health probe");
        release_server_tx
            .send(())
            .expect("release probe server after client completes");
        assert!(
            respond_to_probe
                .await
                .expect("probe response task")
                .expect("receive probe ping")
                .is_empty()
        );
        assert_eq!(
            channel_a.recv_packet().await.expect("buffered payload"),
            payload,
            "candidate probing must not consume peer data"
        );

        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn direct_path_promotion_retries_dropped_controls_after_peer_delay() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-path-promotion-{}",
            uuid::Uuid::new_v4()
        ));
        let a =
            std::sync::Arc::new(Identity::load_or_create_at(temp.join("a/device.key")).unwrap());
        let b =
            std::sync::Arc::new(Identity::load_or_create_at(temp.join("b/device.key")).unwrap());
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let allowed = vec![(a.device_id(), a.public_key())];
        let accept = accept_tcp_peer_any(&listener, "path-promotion", &b, &allowed);
        let b_id = b.device_id();
        let connect = connect_tcp_peer(
            listener.local_addr().unwrap(),
            "path-promotion",
            &a,
            &b_id,
            b.public_key(),
        );
        let (accepted, connected) = tokio::join!(accept, connect);
        let channel_a = std::sync::Arc::new(connected.unwrap());
        let channel_b = std::sync::Arc::new(accepted.unwrap().1);
        let candidate_listener =
            peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
        let candidate_accept =
            accept_tcp_peer_any(&candidate_listener, "path-promotion", &b, &allowed);
        let candidate_connect = connect_tcp_peer(
            candidate_listener.local_addr().unwrap(),
            "path-promotion",
            &a,
            &b_id,
            b.public_key(),
        );
        let (candidate_accepted, candidate_connected) =
            tokio::join!(candidate_accept, candidate_connect);
        let candidate_a = candidate_connected.unwrap();
        let candidate_b = candidate_accepted.unwrap().1;
        candidate_a.drop_next_path_control(PATH_CANDIDATE_BINDING_OFFER);
        candidate_b.drop_next_path_control(PATH_CANDIDATE_BINDING_ACK);
        channel_a.drop_next_path_control(PATH_PROMOTION_OFFER);
        channel_b.drop_next_path_control(PATH_PROMOTION_ACK);
        let reader_a = std::sync::Arc::clone(&channel_a);
        let reader_b = std::sync::Arc::clone(&channel_b);
        let task_a = tokio::spawn(async move { while reader_a.recv_packet().await.is_ok() {} });
        let task_b = tokio::spawn(async move { while reader_b.recv_packet().await.is_ok() {} });
        let (ready_a, ready_b) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                channel_a.negotiate_direct_path_promotion(&candidate_a, Duration::from_secs(5)),
                async {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    channel_b
                        .negotiate_direct_path_promotion(&candidate_b, Duration::from_secs(5))
                        .await
                }
            )
        })
        .await
        .expect("promotion negotiation completes after a bounded peer delay");
        assert!(
            ready_a && ready_b,
            "both locally healthy peers confirm promotion after dropped frames and a delayed peer (a={ready_a}, b={ready_b}, candidate_a={:?}, candidate_b={:?})",
            candidate_a
                .path_promotion
                .lock()
                .unwrap()
                .pending_candidate_acks,
            candidate_b
                .path_promotion
                .lock()
                .unwrap()
                .pending_candidate_acks,
        );
        assert!(
            channel_a
                .test_drop_path_controls
                .lock()
                .unwrap()
                .values()
                .all(|count| *count == 0)
        );
        assert!(
            channel_b
                .test_drop_path_controls
                .lock()
                .unwrap()
                .values()
                .all(|count| *count == 0)
        );
        assert!(
            candidate_a
                .test_drop_path_controls
                .lock()
                .unwrap()
                .values()
                .all(|count| *count == 0)
        );
        assert!(
            candidate_b
                .test_drop_path_controls
                .lock()
                .unwrap()
                .values()
                .all(|count| *count == 0)
        );
        task_a.abort();
        task_b.abort();
        candidate_a.close_async().await;
        candidate_b.close_async().await;
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn direct_path_promotion_rejects_different_candidate_channels() {
        async fn tcp_pair(a: &Identity, b: &Identity, network: &str) -> (PeerChannel, PeerChannel) {
            let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let allowed = vec![(a.device_id(), a.public_key())];
            let accept = accept_tcp_peer_any(&listener, network, b, &allowed);
            let peer_id = b.device_id();
            let connect = connect_tcp_peer(
                listener.local_addr().unwrap(),
                network,
                a,
                &peer_id,
                b.public_key(),
            );
            let (accepted, connected) = tokio::join!(accept, connect);
            (connected.unwrap(), accepted.unwrap().1)
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-path-promotion-mismatch-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).unwrap();
        let b = Identity::load_or_create_at(temp.join("b/device.key")).unwrap();
        let (active_a, active_b) = tcp_pair(&a, &b, "path-promotion-mismatch").await;
        let (candidate_a, unselected_b) = tcp_pair(&a, &b, "path-promotion-mismatch").await;
        let (unselected_a, candidate_b) = tcp_pair(&a, &b, "path-promotion-mismatch").await;

        let mut legacy_offer = [0_u8; 17];
        legacy_offer[..8].copy_from_slice(&PATH_CONTROL_PREFIX);
        legacy_offer[8] = PATH_PROMOTION_OFFER;
        active_a.send_packet(&legacy_offer).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), active_b.recv_packet())
                .await
                .unwrap()
                .unwrap()
                .is_empty()
        );
        active_a
            .send_packet(b"reliable path remains open")
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), active_b.recv_packet())
                .await
                .unwrap()
                .unwrap(),
            b"reliable path remains open"
        );

        let active_reader_a = std::sync::Arc::new(active_a);
        let active_reader_b = std::sync::Arc::new(active_b);
        let reader_a = std::sync::Arc::clone(&active_reader_a);
        let reader_b = std::sync::Arc::clone(&active_reader_b);
        let active_task_a =
            tokio::spawn(async move { while reader_a.recv_packet().await.is_ok() {} });
        let active_task_b =
            tokio::spawn(async move { while reader_b.recv_packet().await.is_ok() {} });
        let read_unselected_b = std::sync::Arc::new(unselected_b);
        let read_unselected_a = std::sync::Arc::new(unselected_a);
        let reader_unselected_b = std::sync::Arc::clone(&read_unselected_b);
        let reader_unselected_a = std::sync::Arc::clone(&read_unselected_a);
        let unselected_task_b =
            tokio::spawn(async move { while reader_unselected_b.recv_packet().await.is_ok() {} });
        let unselected_task_a =
            tokio::spawn(async move { while reader_unselected_a.recv_packet().await.is_ok() {} });

        let (ready_a, ready_b) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                active_reader_a
                    .negotiate_direct_path_promotion(&candidate_a, Duration::from_millis(100)),
                active_reader_b
                    .negotiate_direct_path_promotion(&candidate_b, Duration::from_millis(100))
            )
        })
        .await
        .expect("mismatched candidate binding stays bounded");
        assert!(!ready_a && !ready_b);

        let (ready_a, ready_b) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                active_reader_a
                    .negotiate_path_promotion_with_binding([0x11; 32], Duration::from_millis(100)),
                active_reader_b
                    .negotiate_path_promotion_with_binding([0x22; 32], Duration::from_millis(100))
            )
        })
        .await
        .expect("mismatched promotion identities stay bounded");
        assert!(!ready_a && !ready_b);

        active_task_a.abort();
        active_task_b.abort();
        unselected_task_a.abort();
        unselected_task_b.abort();
        candidate_a.close_async().await;
        candidate_b.close_async().await;
        read_unselected_a.close_async().await;
        read_unselected_b.close_async().await;
        active_reader_a.close_async().await;
        active_reader_b.close_async().await;
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn elected_mesh_responder_answers_initial_probes_and_buffers_peer_data() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-elected-probe-responder-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let remote = endpoint_b.local_addr().expect("endpoint B address");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let accept = tokio::spawn(async move {
            accept_peer(&server_endpoint, "elected-probe", &b, &a_id, a_key).await
        });
        let channel_a = connect_peer(&endpoint_a, remote, "elected-probe", &a, &b_id, b_key)
            .await
            .expect("authenticated outbound channel");
        let channel_b = accept
            .await
            .expect("accept task")
            .expect("accepted channel");
        assert!(matches!(
            channel_b
                .serve_health_probe_requests(9, Duration::from_secs(2), Duration::from_secs(1))
                .await,
            Err(IdentityError::InvalidFrame)
        ));

        let responder = tokio::spawn(async move {
            channel_b
                .serve_health_probe_requests(3, Duration::from_secs(2), Duration::from_millis(500))
                .await
                .expect("respond through the elected owner's initial probation");
            assert!(channel_b.health_probe_requests_received() >= 3);
            channel_b
        });
        channel_a
            .probe_health(3, Duration::from_secs(2))
            .await
            .expect("elected outbound owner validates direct path");
        let payload = b"peer data arriving during mesh election grace";
        channel_a
            .send_packet(payload)
            .await
            .expect("send data during responder grace");
        let channel_b = responder.await.expect("join elected responder");
        assert_eq!(
            channel_b.recv_packet().await.expect("read buffered data"),
            payload,
            "the temporary health responder must preserve application packets"
        );

        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn reachable_udp_candidate_does_not_wait_for_blackholed_candidates() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-race-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let addr_b = endpoint_b.local_addr().expect("endpoint B address");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let accept = tokio::spawn(async move {
            accept_peer(&server_endpoint, "race-net", &b, &a_id, a_key).await
        });
        let blackholes = [
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("blackhole one"),
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("blackhole two"),
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("blackhole three"),
        ];
        let mut candidates: Vec<_> = blackholes
            .iter()
            .map(|socket| socket.local_addr().unwrap().to_string())
            .collect();
        candidates.push(addr_b.to_string());

        let (channel, connected_addr) = tokio::time::timeout(
            Duration::from_secs(1),
            connect_peer_candidates(&endpoint_a, &candidates, "race-net", &a, &b_id, b_key),
        )
        .await
        .expect("valid candidate should connect before blackhole timeout")
        .expect("connect to reachable candidate");
        assert_eq!(connected_addr, addr_b);
        let accepted = accept
            .await
            .expect("accept task")
            .expect("authenticated peer");
        assert_eq!(channel.transport_name(), "QUIC/UDP");
        drop(accepted);
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        drop(blackholes);
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn udp_candidate_authentication_failure_does_not_block_later_candidate() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-udp-candidate-retry-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("UDP endpoint A");
        let wrong_endpoint = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("wrong-network endpoint");
        let correct_endpoint =
            peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .expect("correct-network endpoint");
        let expected_a = a.device_id();
        let expected_a_key = a.public_key();
        let wrong_server = wrong_endpoint.clone();
        let wrong_identity = std::sync::Arc::clone(&b);
        let wrong_accept = tokio::spawn(async move {
            accept_peer(
                &wrong_server,
                "another-network",
                &wrong_identity,
                &expected_a,
                expected_a_key,
            )
            .await
        });
        let expected_a = a.device_id();
        let expected_a_key = a.public_key();
        let correct_server = correct_endpoint.clone();
        let correct_identity = std::sync::Arc::clone(&b);
        let correct_accept = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            accept_peer(
                &correct_server,
                "office",
                &correct_identity,
                &expected_a,
                expected_a_key,
            )
            .await
        });

        let wrong_address = wrong_endpoint.local_addr().expect("wrong endpoint address");
        let correct_address = correct_endpoint
            .local_addr()
            .expect("correct endpoint address");
        let (channel, connected_address) = connect_peer_candidates(
            &endpoint_a,
            &[wrong_address.to_string(), correct_address.to_string()],
            "office",
            &a,
            &b.device_id(),
            b.public_key(),
        )
        .await
        .expect("the later authorized candidate should connect");
        assert_eq!(connected_address, correct_address);
        let accepted = correct_accept
            .await
            .expect("correct accept task")
            .expect("correct peer accepted");
        assert!(matches!(
            wrong_accept.await.expect("wrong accept task"),
            Err(IdentityError::UnauthorizedPeer)
        ));

        channel.close_async().await;
        accepted.close_async().await;
        endpoint_a.close(0_u32.into(), b"test complete");
        wrong_endpoint.close(0_u32.into(), b"test complete");
        correct_endpoint.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn tcp_peer_channel_authenticates_and_transfers_bounded_frames() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-tcp-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("TCP listener");
        let remote_addr = listener.local_addr().expect("TCP listener address");
        let a_id = a.device_id();
        let expected_a_id = a_id.clone();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let udp_endpoint = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("UDP endpoint");
        let closed_udp =
            tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("temporary UDP socket");
        let closed_udp_addr = closed_udp.local_addr().expect("temporary UDP address");
        drop(closed_udp);
        let accept = tokio::spawn(async move {
            accept_tcp_peer_any(&listener, "office", &b, &[(a_id, a_key)]).await
        });
        let (channel_a, connected_addr) = connect_peer_candidates(
            &udp_endpoint,
            &[closed_udp_addr.to_string(), format!("tcp://{remote_addr}")],
            "office",
            &a,
            &b_id,
            b_key,
        )
        .await
        .expect("candidate fallback to authenticated TCP peer");
        assert_eq!(connected_addr, remote_addr);
        let (accepted_id, channel_b) = accept
            .await
            .expect("accept task")
            .expect("accepted TCP peer");
        assert_eq!(accepted_id, expected_a_id);
        assert_eq!(channel_a.transport_name(), "TLS/TCP");
        channel_a.send_keepalive().await.expect("send keepalive");
        channel_a
            .send_packet(b"reliable overlay packet")
            .await
            .expect("send TCP frame");
        assert!(
            channel_b
                .recv_packet()
                .await
                .expect("receive TCP keepalive")
                .is_empty()
        );
        assert_eq!(
            channel_b.recv_packet().await.expect("receive TCP frame"),
            b"reliable overlay packet"
        );
        let large_packet = (0..4096).map(|byte| (byte % 239) as u8).collect::<Vec<_>>();
        channel_a
            .send_packet(&large_packet)
            .await
            .expect("send fragmented TCP packet");
        assert_eq!(
            channel_b
                .recv_packet()
                .await
                .expect("reassemble TCP packet"),
            large_packet
        );
        assert!(
            channel_a
                .recv_packet()
                .await
                .expect("receive TCP pong")
                .is_empty()
        );
        assert_eq!(channel_a.health_snapshot().probes_succeeded, 1);
        assert!(matches!(
            channel_a.send_packet(&vec![0; MAX_TUN_PACKET + 1]).await,
            Err(IdentityError::InvalidFrame)
        ));
        let PeerTransport::Tcp(transport) = &channel_a.transport else {
            unreachable!("TCP fallback candidate returns a TCP peer channel");
        };
        transport
            .sender
            .lock()
            .await
            .write_u32(u32::MAX)
            .await
            .expect("write oversized test frame length");
        assert!(matches!(
            channel_b.recv_packet().await,
            Err(IdentityError::InvalidFrame)
        ));
        fs::remove_dir_all(temp).expect("remove test identities");
        udp_endpoint.close(0_u32.into(), b"test complete");
    }

    #[tokio::test]
    async fn stalled_tcp_frame_write_times_out_and_closes_the_stream() {
        let (local, mut remote) = tokio::io::duplex(1);
        let local: BoxedPeerIo = Box::new(local);
        let (receiver, sender) = tokio::io::split(local);
        let transport = TcpPeerTransport {
            sender: tokio::sync::Mutex::new(sender),
            receiver: tokio::sync::Mutex::new(receiver),
            remote_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        };
        let result =
            write_tcp_peer_frame(&transport, &[0x5a; 128], Duration::from_millis(25)).await;
        assert!(matches!(result, Err(IdentityError::Transport(_))));
        let mut partial_frame = Vec::new();
        remote.read_to_end(&mut partial_frame).await.unwrap();
        assert!(partial_frame.len() <= 4);
    }

    #[tokio::test]
    async fn partial_tcp_frame_read_times_out_and_closes_the_stream() {
        let (local, mut remote) = tokio::io::duplex(64);
        let local: BoxedPeerIo = Box::new(local);
        let (receiver, sender) = tokio::io::split(local);
        let transport = TcpPeerTransport {
            sender: tokio::sync::Mutex::new(sender),
            receiver: tokio::sync::Mutex::new(receiver),
            remote_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        };
        remote.write_all(&[0, 0]).await.unwrap();
        let result = read_tcp_peer_frame(&transport, Duration::from_millis(25)).await;
        assert!(matches!(result, Err(IdentityError::Transport(_))));
        let mut received = Vec::new();
        remote.read_to_end(&mut received).await.unwrap();
        assert!(received.is_empty());
    }

    #[tokio::test]
    async fn stalled_tcp_handshake_does_not_block_later_valid_peer() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-tcp-stalled-handshake-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("TCP listener");
        let remote_addr = listener.local_addr().expect("TCP listener address");
        let expected_peer = (a.device_id(), a.public_key());
        let accept_identity = std::sync::Arc::clone(&b);
        let accept = tokio::spawn(async move {
            accept_tcp_peer_any(&listener, "slow-accept", &accept_identity, &[expected_peer]).await
        });

        // Hold the first accepted socket before sending a TLS ClientHello.
        let stalled = tokio::net::TcpStream::connect(remote_addr)
            .await
            .expect("stalled TCP connection");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let channel = tokio::time::timeout(
            Duration::from_secs(1),
            connect_tcp_peer(
                remote_addr,
                "slow-accept",
                &a,
                &b.device_id(),
                b.public_key(),
            ),
        )
        .await
        .expect("valid peer should not wait for stalled handshake")
        .expect("valid TCP peer connection");
        let (accepted_id, accepted) = tokio::time::timeout(Duration::from_secs(1), accept)
            .await
            .expect("listener should accept valid peer promptly")
            .expect("accept task")
            .expect("authenticated peer");
        assert_eq!(accepted_id, a.device_id());
        assert_eq!(channel.transport_name(), "TLS/TCP");
        channel.close_async().await;
        accepted.close_async().await;
        drop(stalled);
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn tcp_candidate_authentication_failure_does_not_block_later_candidate() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-tcp-candidate-retry-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("UDP endpoint A");
        let wrong_listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("wrong-network TCP listener");
        let wrong_address = wrong_listener.local_addr().expect("wrong listener address");
        let expected_a = (a.device_id(), a.public_key());
        let wrong_identity = std::sync::Arc::clone(&b);
        let wrong_accept = tokio::spawn(async move {
            accept_tcp_peer_any(
                &wrong_listener,
                "another-network",
                &wrong_identity,
                &[expected_a],
            )
            .await
        });

        let correct_listener =
            peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("correct-network TCP listener");
        let correct_address = correct_listener
            .local_addr()
            .expect("correct listener address");
        let expected_a = (a.device_id(), a.public_key());
        let correct_identity = std::sync::Arc::clone(&b);
        let b_accept = tokio::spawn(async move {
            accept_tcp_peer_any(
                &correct_listener,
                "office",
                &correct_identity,
                &[expected_a],
            )
            .await
        });

        let (channel, connected_address) = connect_peer_candidates(
            &endpoint_a,
            &[
                format!("tcp://{wrong_address}"),
                format!("tcp://{correct_address}"),
            ],
            "office",
            &a,
            &b.device_id(),
            b.public_key(),
        )
        .await
        .expect("the later authorized candidate should connect");
        assert_eq!(connected_address, correct_address);
        assert_eq!(channel.transport_name(), "TLS/TCP");
        let (_, accepted) = b_accept.await.expect("accept task").expect("accept peer");

        channel.close_async().await;
        accepted.close_async().await;
        wrong_accept.abort();
        let _ = wrong_accept.await;
        endpoint_a.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn current_peer_accepts_v0_3_0_authenticated_quic_wire_contract() {
        async fn authenticate_as_v0_3_0(
            connection: &Connection,
            network_id: &str,
            identity: &Identity,
            server_id: &str,
        ) {
            // Frozen copy of v0.3.0's fixed-length authentication exchange. Do not replace
            // this with client_authenticate: that would make the test follow current code.
            let (mut send, mut recv) = connection.open_bi().await.expect("open auth stream");
            let mut nonce = [0_u8; 32];
            getrandom::fill(&mut nonce).expect("generate client nonce");
            send.write_all(&identity.public_key())
                .await
                .expect("write client key");
            send.write_all(&nonce).await.expect("write client nonce");
            let mut server_nonce = [0_u8; 32];
            recv.read_exact(&mut server_nonce)
                .await
                .expect("read server nonce");
            let proof = auth_bytes_v0_3_0(
                network_id,
                &identity.device_id(),
                server_id,
                &nonce,
                &server_nonce,
            );
            let signature = URL_SAFE_NO_PAD
                .decode(identity.sign(&proof))
                .expect("encode v0.3.0 client proof");
            send.write_all(&signature)
                .await
                .expect("write client proof");
            let mut accepted = [0_u8; 1];
            recv.read_exact(&mut accepted)
                .await
                .expect("read server acceptance");
            assert_eq!(accepted, [1]);
        }

        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-v0-3-0-compat-{}",
            uuid::Uuid::new_v4()
        ));
        let legacy =
            Identity::load_or_create_at(temp.join("legacy/device.key")).expect("legacy identity");
        let current =
            Identity::load_or_create_at(temp.join("current/device.key")).expect("current identity");
        let legacy_endpoint =
            peer_endpoint(&legacy, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .expect("v0.3.0-compatible endpoint");
        let current_endpoint = peer_endpoint(
            &current,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("current endpoint");
        let network_id = "compat-v0.3.0";
        let expected_legacy_id = legacy.device_id();
        let expected_legacy_key = legacy.public_key();
        let current_id = current.device_id();
        let current_key = current.public_key();
        let accepting_endpoint = current_endpoint.clone();
        let accepting_identity = std::sync::Arc::new(current);
        let accepting_network = network_id.to_owned();
        let accepted = tokio::spawn(async move {
            accept_peer(
                &accepting_endpoint,
                &accepting_network,
                &accepting_identity,
                &expected_legacy_id,
                expected_legacy_key,
            )
            .await
        });

        let config = peer_client_config_v0_3_0(current_key).expect("legacy ALPN config");
        let legacy_connection = legacy_endpoint
            .connect_with(
                config,
                current_endpoint.local_addr().expect("current address"),
                "mini-tunnel",
            )
            .expect("start v0.3.0-compatible connection")
            .await
            .expect("complete v0.3.0-compatible TLS handshake");
        authenticate_as_v0_3_0(&legacy_connection, network_id, &legacy, &current_id).await;
        let legacy_channel = new_channel(legacy_connection.clone(), network_id);
        let current_channel = accepted.await.expect("accept task").expect("accept peer");

        let hash = Sha256::digest(network_id.as_bytes());
        let mut network_tag = [0_u8; 16];
        network_tag.copy_from_slice(&hash[..16]);
        legacy_connection
            .send_datagram(
                encode_v0_3_0_single_frame(network_tag, 0, b"v0.3.0 overlay packet").into(),
            )
            .expect("send v0.3.0 frame");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), current_channel.recv_packet())
                .await
                .expect("legacy packet timeout")
                .expect("decode legacy packet"),
            b"v0.3.0 overlay packet"
        );

        current_channel
            .send_packet(b"current overlay packet")
            .await
            .expect("send current frame");
        let response =
            tokio::time::timeout(Duration::from_secs(1), legacy_connection.read_datagram())
                .await
                .expect("current packet timeout")
                .expect("read current datagram");
        let (_, decoded) = decode_v0_3_0_single_frame(&response, network_tag)
            .expect("decode current frame as v0.3.0");
        assert_eq!(decoded, b"current overlay packet");

        legacy_channel.close_async().await;
        current_channel.close_async().await;
        legacy_endpoint.close(0_u32.into(), b"test complete");
        current_endpoint.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn current_peer_accepts_v0_3_0_authenticated_tcp_wire_contract() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-v0-3-0-tcp-compat-{}",
            uuid::Uuid::new_v4()
        ));
        let legacy =
            Identity::load_or_create_at(temp.join("legacy/device.key")).expect("legacy identity");
        let current =
            Identity::load_or_create_at(temp.join("current/device.key")).expect("current identity");
        let network_id = "compat-v0.3.0-tcp";
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("TCP listener");
        let remote = listener.local_addr().expect("listener address");
        let expected_legacy_id = legacy.device_id();
        let expected_legacy_key = legacy.public_key();
        let current_id = current.device_id();
        let current_key = current.public_key();
        let allowed = vec![(expected_legacy_id, expected_legacy_key)];
        let accepting_identity = std::sync::Arc::new(current);
        let accepting_network = network_id.to_owned();
        let accepting = tokio::spawn(async move {
            accept_tcp_peer_any(&listener, &accepting_network, &accepting_identity, &allowed).await
        });

        let socket = tokio::net::TcpStream::connect(remote)
            .await
            .expect("connect v0.3.0-compatible TCP socket");
        let server_name = ServerName::try_from("mini-tunnel").expect("server name");
        let connector = tokio_rustls::TlsConnector::from(
            peer_tcp_client_config_v0_3_0(current_key).expect("legacy TCP ALPN config"),
        );
        let mut stream = connector
            .connect(server_name, socket)
            .await
            .expect("complete v0.3.0-compatible TLS handshake");

        // Frozen copy of v0.3.0's fixed-length TLS/TCP authentication exchange.
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).expect("generate legacy TCP nonce");
        stream
            .write_all(&legacy.public_key())
            .await
            .expect("write legacy TCP key");
        stream
            .write_all(&nonce)
            .await
            .expect("write legacy TCP nonce");
        let mut server_nonce = [0_u8; 32];
        stream
            .read_exact(&mut server_nonce)
            .await
            .expect("read current TCP nonce");
        let proof = auth_bytes_v0_3_0(
            network_id,
            &legacy.device_id(),
            &current_id,
            &nonce,
            &server_nonce,
        );
        let signature = URL_SAFE_NO_PAD
            .decode(legacy.sign(&proof))
            .expect("encode legacy TCP proof");
        stream
            .write_all(&signature)
            .await
            .expect("write legacy TCP proof");
        let mut accepted = [0_u8; 1];
        stream
            .read_exact(&mut accepted)
            .await
            .expect("read current TCP acceptance");
        assert_eq!(accepted, [1]);

        let current_channel = accepting
            .await
            .expect("accept task")
            .expect("accept peer")
            .1;
        let hash = Sha256::digest(network_id.as_bytes());
        let mut network_tag = [0_u8; 16];
        network_tag.copy_from_slice(&hash[..16]);
        let old_frame = encode_v0_3_0_single_frame(network_tag, 0, b"v0.3.0 TCP packet");
        stream
            .write_u32(old_frame.len() as u32)
            .await
            .expect("write legacy frame length");
        stream
            .write_all(&old_frame)
            .await
            .expect("write legacy frame");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), current_channel.recv_packet())
                .await
                .expect("legacy TCP packet timeout")
                .expect("decode legacy TCP packet"),
            b"v0.3.0 TCP packet"
        );

        current_channel
            .send_packet(b"current TCP packet")
            .await
            .expect("send current TCP frame");
        let response_length = tokio::time::timeout(Duration::from_secs(1), stream.read_u32())
            .await
            .expect("current TCP frame timeout")
            .expect("read current frame length") as usize;
        assert!(response_length <= FRAME_HEADER_LEN + MAX_PACKET_PAYLOAD);
        let mut response = vec![0_u8; response_length];
        stream
            .read_exact(&mut response)
            .await
            .expect("read current frame");
        let (_, decoded) = decode_v0_3_0_single_frame(&response, network_tag)
            .expect("decode current TCP frame as v0.3.0");
        assert_eq!(decoded, b"current TCP packet");

        current_channel.close_async().await;
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn relay_path_recovers_after_server_restart_and_transfers_overlay_frames() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-relay-agent-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).unwrap();
        let b = Identity::load_or_create_at(temp.join("b/device.key")).unwrap();
        let relay_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let secret = [27_u8; 32];
        let server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(secret));
        let task = tokio::spawn(async move { server.run(relay_listener).await });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let session_id = [4_u8; 16];
        let ticket = |source: &Identity, target: &Identity, id: u8| {
            mini_tunnel_protocol::issue_relay_ticket(
                &secret,
                &mini_tunnel_protocol::RelayTicketClaims {
                    version: mini_tunnel_protocol::RELAY_TICKET_VERSION,
                    network_id: "relay-test".into(),
                    source_device_id: source.device_id(),
                    target_device_id: target.device_id(),
                    session_id,
                    ticket_id: [id; 16],
                    expires_at_ms: now + 60_000,
                },
            )
            .unwrap()
        };
        let ticket_a = ticket(&a, &b, 1);
        let ticket_b = ticket(&b, &a, 2);
        let a_id = a.device_id();
        let b_id = b.device_id();
        let (result_a, result_b) = tokio::join!(
            connect_relay_peer(
                relay_addr,
                &ticket_a,
                "relay-test",
                &a,
                &b_id,
                b.public_key()
            ),
            connect_relay_peer(
                relay_addr,
                &ticket_b,
                "relay-test",
                &b,
                &a_id,
                a.public_key()
            ),
        );
        let channel_a = result_a.unwrap();
        let channel_b = result_b.unwrap();
        channel_a
            .send_packet(b"through opaque relay")
            .await
            .unwrap();
        assert_eq!(
            channel_b.recv_packet().await.unwrap(),
            b"through opaque relay"
        );
        task.abort();
        let _ = task.await;
        drop(channel_a);
        drop(channel_b);

        // Model the coordinator issuing fresh, one-use tickets for the same
        // still-live peer pairing after Relay has restarted. The session ID
        // must remain stable across retries while ticket IDs rotate.
        let restarted_listener = tokio::net::TcpListener::bind(relay_addr).await.unwrap();
        let restarted_server =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(secret));
        let restarted_task =
            tokio::spawn(async move { restarted_server.run(restarted_listener).await });
        let recovered_ticket_a = ticket(&a, &b, 3);
        let recovered_ticket_b = ticket(&b, &a, 4);
        let a_id = a.device_id();
        let b_id = b.device_id();
        let (recovered_a, recovered_b) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                connect_relay_peer(
                    relay_addr,
                    &recovered_ticket_a,
                    "relay-test",
                    &a,
                    &b_id,
                    b.public_key()
                ),
                connect_relay_peer(
                    relay_addr,
                    &recovered_ticket_b,
                    "relay-test",
                    &b,
                    &a_id,
                    a.public_key()
                ),
            )
        })
        .await
        .expect("paired peers should recover promptly after Relay restarts");
        let recovered_a = recovered_a.unwrap();
        let recovered_b = recovered_b.unwrap();
        recovered_a
            .send_packet(b"overlay after relay restart")
            .await
            .unwrap();
        assert_eq!(
            recovered_b.recv_packet().await.unwrap(),
            b"overlay after relay restart"
        );
        restarted_task.abort();
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn relay_peer_pairing_wait_is_bounded_before_server_pair_timeout() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-relay-pair-timeout-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).unwrap();
        let b = Identity::load_or_create_at(temp.join("b/device.key")).unwrap();
        let secret = [93_u8; 32];
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let relay =
            mini_tunnel_relay::RelayServer::new(mini_tunnel_relay::RelayConfig::new(secret));
        let relay_task = tokio::spawn(async move { relay.run(listener).await });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ticket = mini_tunnel_protocol::issue_relay_ticket(
            &secret,
            &mini_tunnel_protocol::RelayTicketClaims {
                version: mini_tunnel_protocol::RELAY_TICKET_VERSION,
                network_id: "relay-pair-timeout-test".into(),
                source_device_id: a.device_id(),
                target_device_id: b.device_id(),
                session_id: [94_u8; 16],
                ticket_id: [95_u8; 16],
                expires_at_ms: now + 60_000,
            },
        )
        .unwrap();

        // The Relay's default pair timeout is 40 seconds. A missing peer must not
        // keep this client's fallback connector blocked for that whole interval.
        let connect = tokio::time::timeout(
            Duration::from_secs(6),
            connect_relay_peer(
                relay_addr,
                &ticket,
                "relay-pair-timeout-test",
                &a,
                &b.device_id(),
                b.public_key(),
            ),
        )
        .await;
        relay_task.abort();
        let _ = relay_task.await;
        fs::remove_dir_all(temp).unwrap();
        assert!(
            matches!(connect, Ok(Err(IdentityError::Transport(_)))),
            "client should stop waiting for the absent peer before the Relay's 40-second timeout"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_peer_socket_enables_nodelay() {
        use std::os::fd::AsRawFd;

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind TCP listener");
        let address = listener.local_addr().expect("listener address");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept TCP") });
        let socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect TCP");
        set_tcp_nodelay(&socket).expect("enable TCP_NODELAY");

        let mut enabled: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
        // SAFETY: getsockopt writes one c_int to the valid socket option buffer.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&mut enabled as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0, "getsockopt(TCP_NODELAY) should succeed");
        assert_ne!(enabled, 0);
        drop(socket);
        drop(accept.await.expect("join TCP accept"));
    }

    #[tokio::test]
    async fn tcp_authentication_rejects_cross_network_sessions() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-tcp-auth-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("TCP listener");
        let remote_addr = listener.local_addr().expect("TCP listener address");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let accept = tokio::spawn(async move {
            accept_tcp_peer_any(&listener, "office", &b, &[(a_id, a_key)]).await
        });
        let result = connect_tcp_peer(remote_addr, "guest", &a, &b_id, b_key).await;
        assert!(
            result.is_err(),
            "cross-network TCP authentication must fail"
        );
        accept.abort();
        let _ = accept.await;
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn candidate_connection_reports_empty_unusable_and_wrong_identity() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-candidates-{}", uuid::Uuid::new_v4()));
        let local =
            Identity::load_or_create_at(temp.join("local/device.key")).expect("local identity");
        let remote =
            Identity::load_or_create_at(temp.join("remote/device.key")).expect("remote identity");
        let endpoint = peer_endpoint(&local, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("local endpoint");

        assert!(matches!(
            connect_peer_candidates(
                &endpoint,
                &[],
                "office",
                &local,
                &remote.device_id(),
                remote.public_key()
            )
            .await,
            Err(CandidateConnectError::NoCandidates)
        ));
        assert!(matches!(
            connect_peer_candidates(
                &endpoint,
                &[
                    "bad".to_owned(),
                    "0.0.0.0:42000".to_owned(),
                    "127.0.0.1:0".to_owned()
                ],
                "office",
                &local,
                &remote.device_id(),
                remote.public_key()
            )
            .await,
            Err(CandidateConnectError::NoUsableCandidates)
        ));
        assert!(matches!(
            connect_peer_candidates(
                &endpoint,
                &["127.0.0.1:42000".to_owned()],
                "office",
                &local,
                "wrong-id",
                remote.public_key()
            )
            .await,
            Err(CandidateConnectError::UnauthorizedPeer)
        ));
        endpoint.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn accept_peer_any_demultiplexes_multiple_authenticated_members() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-accept-any-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let c = Identity::load_or_create_at(temp.join("c/device.key")).expect("identity C");
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_a = peer_endpoint(&a, bind).expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, bind).expect("endpoint B");
        let endpoint_c = peer_endpoint(&c, bind).expect("endpoint C");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let c_id = c.device_id();
        let c_key = c.public_key();
        let allowed = vec![(a_id.clone(), a_key), (b_id.clone(), b_key)];
        let c_identity = std::sync::Arc::new(c);
        let accepting_endpoint = endpoint_c.clone();
        let accepting_identity = std::sync::Arc::clone(&c_identity);
        let allowed_first = allowed.clone();
        let accept_a = tokio::spawn(async move {
            accept_peer_any(
                &accepting_endpoint,
                "office",
                &accepting_identity,
                &allowed_first,
            )
            .await
        });
        let a_channel = connect_peer(
            &endpoint_a,
            endpoint_c.local_addr().expect("C address"),
            "office",
            &a,
            &c_id,
            c_key,
        )
        .await
        .expect("A connects to C");
        let (accepted_a, c_channel_a) = accept_a.await.expect("accept A task").expect("accept A");
        assert_eq!(accepted_a, a_id);
        a_channel.send_packet(b"from A").await.expect("send from A");
        assert_eq!(
            c_channel_a.recv_packet().await.expect("receive A"),
            b"from A"
        );

        let accepting_endpoint = endpoint_c.clone();
        let accepting_identity = std::sync::Arc::clone(&c_identity);
        let allowed_b = vec![(b_id.clone(), b_key)];
        let accept_b = tokio::spawn(async move {
            accept_peer_any(
                &accepting_endpoint,
                "office",
                &accepting_identity,
                &allowed_b,
            )
            .await
        });
        let b_channel = connect_peer(
            &endpoint_b,
            endpoint_c.local_addr().expect("C address"),
            "office",
            &b,
            &c_id,
            c_key,
        )
        .await
        .expect("B connects to C");
        let (accepted_b, c_channel_b) = accept_b.await.expect("accept B task").expect("accept B");
        assert_eq!(accepted_b, b_id);
        b_channel.send_packet(b"from B").await.expect("send from B");
        assert_eq!(
            c_channel_b.recv_packet().await.expect("receive B"),
            b"from B"
        );
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        endpoint_c.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn stalled_quic_authentication_does_not_block_later_valid_peer() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-quic-stalled-handshake-{}",
            uuid::Uuid::new_v4()
        ));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let c = Identity::load_or_create_at(temp.join("c/device.key")).expect("identity C");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let endpoint_c = peer_endpoint(&c, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint C");
        let remote_addr = endpoint_b.local_addr().expect("B address");
        let expected_peer = (a.device_id(), a.public_key());
        let accept_identity = std::sync::Arc::clone(&b);
        let accepting_endpoint = endpoint_b.clone();
        let accept = tokio::spawn(async move {
            accept_peer_any(
                &accepting_endpoint,
                "slow-quic-accept",
                &accept_identity,
                &[expected_peer],
            )
            .await
        });

        // Complete the QUIC transport handshake, then stall before opening the auth stream.
        let stalled_connection = endpoint_c
            .connect_with(
                peer_client_config(
                    b.public_key(),
                    std::sync::Arc::new(rustls::crypto::ring::default_provider()),
                )
                .expect("stalled peer client config"),
                remote_addr,
                "mini-tunnel",
            )
            .expect("start stalled peer connection")
            .await
            .expect("complete QUIC handshake");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let channel = tokio::time::timeout(
            Duration::from_secs(1),
            connect_peer(
                &endpoint_a,
                remote_addr,
                "slow-quic-accept",
                &a,
                &b.device_id(),
                b.public_key(),
            ),
        )
        .await
        .expect("valid peer should not wait for stalled authentication")
        .expect("valid QUIC peer connection");
        let (accepted_id, accepted) = tokio::time::timeout(Duration::from_secs(1), accept)
            .await
            .expect("listener should accept valid peer promptly")
            .expect("accept task")
            .expect("authenticated peer");
        assert_eq!(accepted_id, a.device_id());
        channel.close_async().await;
        accepted.close_async().await;
        stalled_connection.close(0_u32.into(), b"test complete");
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        endpoint_c.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn concurrent_quic_candidate_has_one_total_handshake_deadline() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-quic-candidate-deadline-{}",
            uuid::Uuid::new_v4()
        ));
        let peer = Identity::load_or_create_at(temp.join("peer/device.key")).unwrap();
        let local = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("local/device.key")).unwrap(),
        );
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_peer = peer_endpoint(&peer, bind).unwrap();
        let local_endpoint = peer_endpoint(&local, bind).unwrap();
        let local_addr = local_endpoint.local_addr().unwrap();
        let allowed = vec![(peer.device_id(), peer.public_key())];
        let accepting_endpoint = local_endpoint.clone();
        let accepting_identity = std::sync::Arc::clone(&local);
        let allowed_for_accept = allowed.clone();
        let accept = tokio::spawn(async move {
            let incoming = accepting_endpoint.accept().await.unwrap();
            authenticate_quic_candidate_with_timeout(
                incoming,
                "candidate-deadline",
                &accepting_identity,
                &allowed_for_accept,
                Duration::from_millis(100),
            )
            .await
        });
        let connection = endpoint_peer
            .connect_with(
                peer_client_config(
                    local.public_key(),
                    std::sync::Arc::new(rustls::crypto::ring::default_provider()),
                )
                .unwrap(),
                local_addr,
                "mini-tunnel",
            )
            .unwrap()
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), accept)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        connection.close(0_u32.into(), b"test complete");
        endpoint_peer.close(0_u32.into(), b"test complete");
        local_endpoint.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn concurrent_tcp_candidate_has_one_total_handshake_deadline() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-tcp-candidate-deadline-{}",
            uuid::Uuid::new_v4()
        ));
        let peer = Identity::load_or_create_at(temp.join("peer/device.key")).unwrap();
        let local = Identity::load_or_create_at(temp.join("local/device.key")).unwrap();
        let listener = peer_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let remote_addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(remote_addr).await });
        let (socket, address) = listener.accept().await.unwrap();
        let client_socket = client.await.unwrap().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(peer_tcp_server_config(&local).unwrap());
        let allowed = vec![(peer.device_id(), peer.public_key())];
        let started = tokio::time::Instant::now();
        let result = authenticate_tcp_candidate_with_timeout(
            socket,
            address,
            acceptor,
            "candidate-deadline",
            &local,
            &allowed,
            Duration::from_millis(100),
        )
        .await;
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client_socket);
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn single_peer_connect_uses_one_total_handshake_deadline() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-quic-connect-deadline-{}",
            uuid::Uuid::new_v4()
        ));
        let local = Identity::load_or_create_at(temp.join("local/device.key")).unwrap();
        let remote = Identity::load_or_create_at(temp.join("remote/device.key")).unwrap();
        let local_endpoint =
            peer_endpoint(&local, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let blackhole =
            tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
        let remote_addr = blackhole.local_addr().unwrap();
        let remote_id = remote.device_id();
        let remote_key = remote.public_key();
        let config = peer_client_config(
            remote_key,
            std::sync::Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap();
        let started = tokio::time::Instant::now();
        let result = connect_peer_with_client_config_timeout(
            &local_endpoint,
            PeerConnectAttempt {
                remote_addr,
                network_id: "connect-deadline",
                identity: &local,
                expected_peer_id: &remote_id,
                expected_peer_key: remote_key,
                config,
                timeout: Duration::from_millis(100),
            },
        )
        .await;

        assert!(matches!(
            result,
            Err(IdentityError::Transport(message)) if message == "deadline has elapsed"
        ));
        assert!(started.elapsed() < Duration::from_secs(1));

        local_endpoint.close(0_u32.into(), b"test complete");
        drop(blackhole);
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn single_peer_accept_uses_one_total_authentication_deadline() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-quic-total-deadline-{}",
            uuid::Uuid::new_v4()
        ));
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let c = Identity::load_or_create_at(temp.join("c/device.key")).expect("identity C");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let endpoint_c = peer_endpoint(&c, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint C");
        let remote_addr = endpoint_b.local_addr().expect("B address");
        let expected_peer_id = c.device_id();
        let expected_peer_key = c.public_key();
        let accept_endpoint = endpoint_b.clone();
        let accept_identity = std::sync::Arc::clone(&b);
        let started = tokio::time::Instant::now();
        let accept = tokio::spawn(async move {
            accept_peer_with_timeout(
                &accept_endpoint,
                "deadline-net",
                &accept_identity,
                Some((&expected_peer_id, expected_peer_key)),
                Duration::from_millis(300),
            )
            .await
        });
        let stalled_connection = endpoint_c
            .connect_with(
                peer_client_config(
                    b.public_key(),
                    std::sync::Arc::new(rustls::crypto::ring::default_provider()),
                )
                .expect("peer client config"),
                remote_addr,
                "mini-tunnel",
            )
            .expect("start peer connection")
            .await
            .expect("complete QUIC handshake");

        let result = accept.await.expect("accept task");
        assert!(result.is_err(), "stalled authentication must time out");
        assert!(started.elapsed() < Duration::from_secs(2));

        stalled_connection.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        endpoint_c.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn dynamic_accept_uses_the_latest_member_allowlist() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-dynamic-accept-{}",
            uuid::Uuid::new_v4()
        ));
        let peer = Identity::load_or_create_at(temp.join("peer/device.key")).unwrap();
        let local = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("local/device.key")).unwrap(),
        );
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_peer = peer_endpoint(&peer, bind).unwrap();
        let local_endpoint = peer_endpoint(&local, bind).unwrap();
        let (allowed_tx, allowed_rx) = tokio::sync::watch::channel(Vec::new());
        let accepting_endpoint = local_endpoint.clone();
        let accepting_identity = std::sync::Arc::clone(&local);
        let accept = tokio::spawn(async move {
            accept_peer_any_dynamic(
                &accepting_endpoint,
                "dynamic-allowlist",
                &accepting_identity,
                allowed_rx,
            )
            .await
        });
        allowed_tx
            .send(vec![(peer.device_id(), peer.public_key())])
            .unwrap();
        let peer_channel = connect_peer(
            &endpoint_peer,
            local_endpoint.local_addr().unwrap(),
            "dynamic-allowlist",
            &peer,
            &local.device_id(),
            local.public_key(),
        )
        .await
        .unwrap();
        let (accepted_id, local_channel) = accept.await.unwrap().unwrap();
        assert_eq!(accepted_id, peer.device_id());
        peer_channel
            .send_packet(b"authorized after refresh")
            .await
            .unwrap();
        assert_eq!(
            local_channel.recv_packet().await.unwrap(),
            b"authorized after refresh"
        );
        endpoint_peer.close(0_u32.into(), b"test complete");
        local_endpoint.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn dynamic_accept_rechecks_membership_after_pending_authentication() {
        let temp = std::env::temp_dir().join(format!(
            "mini-tunnel-dynamic-revoke-pending-{}",
            uuid::Uuid::new_v4()
        ));
        let peer = Identity::load_or_create_at(temp.join("peer/device.key")).unwrap();
        let local = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("local/device.key")).unwrap(),
        );
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_peer = peer_endpoint(&peer, bind).unwrap();
        let local_endpoint = peer_endpoint(&local, bind).unwrap();
        let peer_id = peer.device_id();
        let local_id = local.device_id();
        let (allowed_tx, allowed_rx) =
            tokio::sync::watch::channel(vec![(peer_id.clone(), peer.public_key())]);
        let accepting_endpoint = local_endpoint.clone();
        let accepting_identity = std::sync::Arc::clone(&local);
        let quic_accept = tokio::spawn(async move {
            let incoming = accepting_endpoint.accept().await.expect("QUIC incoming");
            authenticate_quic_candidate_dynamic(
                incoming,
                "dynamic-revoke",
                &accepting_identity,
                &allowed_rx,
            )
            .await
        });
        let quic_connection = endpoint_peer
            .connect_with(
                peer_client_config(
                    local.public_key(),
                    std::sync::Arc::new(rustls::crypto::ring::default_provider()),
                )
                .unwrap(),
                local_endpoint.local_addr().unwrap(),
                "mini-tunnel",
            )
            .unwrap()
            .await
            .unwrap();
        let (mut quic_send, mut quic_recv) = quic_connection.open_bi().await.unwrap();
        let quic_nonce = [7_u8; 32];
        quic_send.write_all(&peer.public_key()).await.unwrap();
        quic_send.write_all(&quic_nonce).await.unwrap();
        let mut quic_server_nonce = [0_u8; 32];
        quic_recv.read_exact(&mut quic_server_nonce).await.unwrap();
        allowed_tx.send(Vec::new()).unwrap();
        let quic_proof = auth_bytes(
            "dynamic-revoke",
            &peer_id,
            &local_id,
            &quic_nonce,
            &quic_server_nonce,
        );
        quic_send
            .write_all(&peer.signing_key.sign(&quic_proof).to_bytes())
            .await
            .unwrap();
        assert!(quic_accept.await.unwrap().is_none());
        quic_connection.close(0_u32.into(), b"test complete");
        endpoint_peer.close(0_u32.into(), b"test complete");
        local_endpoint.close(0_u32.into(), b"test complete");

        let tcp_listener = peer_tcp_listener(bind).await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let (allowed_tx, allowed_rx) =
            tokio::sync::watch::channel(vec![(peer_id.clone(), peer.public_key())]);
        let tcp_acceptor = tokio_rustls::TlsAcceptor::from(peer_tcp_server_config(&local).unwrap());
        let tcp_identity = std::sync::Arc::clone(&local);
        let tcp_accept = tokio::spawn(async move {
            let (socket, remote_addr) = tcp_listener.accept().await.unwrap();
            authenticate_tcp_candidate_dynamic(
                socket,
                remote_addr,
                tcp_acceptor,
                "dynamic-revoke",
                &tcp_identity,
                &allowed_rx,
            )
            .await
        });
        let socket = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let connector =
            tokio_rustls::TlsConnector::from(peer_tcp_client_config(local.public_key()).unwrap());
        let server_name = rustls::pki_types::ServerName::try_from("mini-tunnel").unwrap();
        let mut tcp_stream = connector.connect(server_name, socket).await.unwrap();
        let tcp_nonce = [9_u8; 32];
        tcp_stream.write_all(&peer.public_key()).await.unwrap();
        tcp_stream.write_all(&tcp_nonce).await.unwrap();
        let mut tcp_server_nonce = [0_u8; 32];
        tcp_stream.read_exact(&mut tcp_server_nonce).await.unwrap();
        allowed_tx.send(Vec::new()).unwrap();
        let tcp_proof = auth_bytes(
            "dynamic-revoke",
            &peer_id,
            &local_id,
            &tcp_nonce,
            &tcp_server_nonce,
        );
        tcp_stream
            .write_all(&peer.signing_key.sign(&tcp_proof).to_bytes())
            .await
            .unwrap();
        assert!(tcp_accept.await.unwrap().is_none());

        fs::remove_dir_all(temp).unwrap();
    }

    #[tokio::test]
    async fn simultaneous_udp_connects_are_authenticated_and_one_path_is_elected() {
        let temp = std::env::temp_dir().join(format!("mini-tunnel-punch-{}", uuid::Uuid::new_v4()));
        let a = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A"),
        );
        let b = std::sync::Arc::new(
            Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B"),
        );
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint_a = peer_endpoint(&a, bind).expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, bind).expect("endpoint B");
        let a_id = a.device_id();
        let b_id = b.device_id();
        let a_key = a.public_key();
        let b_key = b.public_key();
        let accept_a_endpoint = endpoint_a.clone();
        let accept_a_identity = std::sync::Arc::clone(&a);
        let accept_a_allowed = vec![(b_id.clone(), b_key)];
        let accept_a = tokio::spawn(async move {
            accept_peer_any(
                &accept_a_endpoint,
                "punch",
                &accept_a_identity,
                &accept_a_allowed,
            )
            .await
        });
        let accept_b_endpoint = endpoint_b.clone();
        let accept_b_identity = std::sync::Arc::clone(&b);
        let accept_b_allowed = vec![(a_id.clone(), a_key)];
        let accept_b = tokio::spawn(async move {
            accept_peer_any(
                &accept_b_endpoint,
                "punch",
                &accept_b_identity,
                &accept_b_allowed,
            )
            .await
        });

        let (outbound_a, outbound_b) = tokio::join!(
            connect_peer(
                &endpoint_a,
                endpoint_b.local_addr().expect("B address"),
                "punch",
                &a,
                &b_id,
                b_key,
            ),
            connect_peer(
                &endpoint_b,
                endpoint_a.local_addr().expect("A address"),
                "punch",
                &b,
                &a_id,
                a_key,
            ),
        );
        let outbound_a = outbound_a.expect("A's simultaneous UDP check");
        let outbound_b = outbound_b.expect("B's simultaneous UDP check");
        let (accepted_a_id, inbound_a) = accept_a.await.expect("accept A task").expect("accept A");
        let (accepted_b_id, inbound_b) = accept_b.await.expect("accept B task").expect("accept B");
        assert_eq!(accepted_a_id, b_id);
        assert_eq!(accepted_b_id, a_id);

        let (sender, receiver, discarded_a, discarded_b) = if a_id < b_id {
            (outbound_a, inbound_b, inbound_a, outbound_b)
        } else {
            (outbound_b, inbound_a, outbound_a, inbound_b)
        };
        discarded_a.close();
        discarded_b.close();
        sender
            .send_packet(b"authenticated hole-punch path")
            .await
            .expect("send packet");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), receiver.recv_packet())
                .await
                .expect("packet timeout")
                .expect("receive packet"),
            b"authenticated hole-punch path"
        );

        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[test]
    fn frame_decoder_rejects_cross_network_invalid_and_replayed_sequences() {
        let tag = [7_u8; 16];
        let frame = encode_frame(tag, 42, b"packet");
        let decoded = decode_any_frame(&frame, tag).expect("valid frame");
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.payload, b"packet");
        assert!(decode_any_frame(&frame, [8_u8; 16]).is_none());
        assert!(decode_any_frame(&[0; FRAME_HEADER_LEN], tag).is_none());
        let mut window = ReplayWindow::default();
        assert!(window.accept(42));
        assert!(!window.accept(42));
        assert!(window.accept(44));
        assert!(window.accept(43));
        assert!(window.accept(200));
        assert!(!window.accept(44));
    }

    #[test]
    fn payload_fragment_limits_respect_wire_cap_and_small_path_sizes() {
        assert_eq!(single_frame_payload_limit(65_535), MAX_PACKET_PAYLOAD);
        assert_eq!(
            fragment_payload_limit(65_535),
            MAX_PACKET_PAYLOAD - FRAGMENT_HEADER_LEN
        );
        assert_eq!(single_frame_payload_limit(FRAME_HEADER_LEN + 900), 900);
        assert_eq!(
            fragment_payload_limit(FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN + 700),
            700
        );
        assert_eq!(
            fragment_payload_limit(FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN),
            0
        );
    }

    #[test]
    fn fragment_reassembly_is_bounded_and_rejects_duplicate_or_malformed_parts() {
        let payload = (0..1280).map(|byte| (byte % 251) as u8).collect::<Vec<_>>();
        let chunk_size = 700;
        let chunks = payload.chunks(chunk_size).collect::<Vec<_>>();
        let mut reassembler = FragmentReassembler::default();
        let last = DecodedFragment {
            packet_id: 100,
            index: 1,
            count: 2,
            total_len: payload.len(),
            chunk_size,
            payload: chunks[1],
        };
        assert!(reassembler.accept(last).unwrap().is_none());
        let first = DecodedFragment {
            packet_id: 100,
            index: 0,
            count: 2,
            total_len: payload.len(),
            chunk_size,
            payload: chunks[0],
        };
        assert_eq!(reassembler.accept(first).unwrap().unwrap(), payload);

        let duplicate = DecodedFragment {
            packet_id: 101,
            index: 0,
            count: 2,
            total_len: payload.len(),
            chunk_size,
            payload: chunks[0],
        };
        reassembler.accept(duplicate).unwrap();
        assert!(reassembler.accept(duplicate).is_err());
        assert!(reassembler.packets.is_empty());

        let oversized = DecodedFragment {
            packet_id: 102,
            index: 0,
            count: 2,
            total_len: MAX_TUN_PACKET + 1,
            chunk_size,
            payload: chunks[0],
        };
        assert!(reassembler.accept(oversized).is_err());
        assert!(reassembler.packets.is_empty());
        assert_eq!(reassembler.buffered_bytes, 0);
    }

    #[test]
    fn fragment_reassembly_byte_budget_tracks_eviction_and_completion() {
        let payload = vec![0x5a; MAX_TUN_PACKET];
        let chunk_size = 150;
        let chunks = payload.chunks(chunk_size).collect::<Vec<_>>();
        assert_eq!(chunks.len(), 60);
        let mut reassembler = FragmentReassembler::default();

        for packet_id in 1..=MAX_INCOMPLETE_PACKETS as u64 {
            for (index, chunk) in chunks.iter().enumerate().take(chunks.len() - 1) {
                let fragment = DecodedFragment {
                    packet_id,
                    index,
                    count: chunks.len(),
                    total_len: payload.len(),
                    chunk_size,
                    payload: chunk,
                };
                assert!(reassembler.accept(fragment).unwrap().is_none());
            }
        }
        assert_eq!(reassembler.packets.len(), MAX_INCOMPLETE_PACKETS);
        assert_eq!(
            reassembler.buffered_bytes,
            MAX_INCOMPLETE_PACKETS * (MAX_TUN_PACKET - chunks.last().unwrap().len())
        );
        assert!(reassembler.buffered_bytes <= MAX_FRAGMENT_BUFFER_BYTES);

        let new_packet_first = DecodedFragment {
            packet_id: MAX_INCOMPLETE_PACKETS as u64 + 1,
            index: 0,
            count: chunks.len(),
            total_len: payload.len(),
            chunk_size,
            payload: chunks[0],
        };
        assert!(reassembler.accept(new_packet_first).unwrap().is_none());
        assert!(!reassembler.packets.contains_key(&1));
        assert_eq!(reassembler.packets.len(), MAX_INCOMPLETE_PACKETS);
        assert_eq!(
            reassembler.buffered_bytes,
            (MAX_INCOMPLETE_PACKETS - 1) * (MAX_TUN_PACKET - chunks.last().unwrap().len())
                + chunks[0].len()
        );

        for (index, chunk) in chunks.iter().enumerate().skip(1) {
            let fragment = DecodedFragment {
                packet_id: MAX_INCOMPLETE_PACKETS as u64 + 1,
                index,
                count: chunks.len(),
                total_len: payload.len(),
                chunk_size,
                payload: chunk,
            };
            let result = reassembler.accept(fragment).unwrap();
            if index + 1 == chunks.len() {
                assert_eq!(result, Some(payload.clone()));
            } else {
                assert!(result.is_none());
            }
        }
        assert_eq!(reassembler.packets.len(), MAX_INCOMPLETE_PACKETS - 1);
        assert_eq!(
            reassembler.buffered_bytes,
            (MAX_INCOMPLETE_PACKETS - 1) * (MAX_TUN_PACKET - chunks.last().unwrap().len())
        );
    }

    #[test]
    fn late_fragment_after_packet_loss_cannot_complete_an_expired_packet() {
        let payload = (0..1280).map(|byte| (byte % 251) as u8).collect::<Vec<_>>();
        let chunks = payload.chunks(700).collect::<Vec<_>>();
        let first = DecodedFragment {
            packet_id: 103,
            index: 0,
            count: 2,
            total_len: payload.len(),
            chunk_size: 700,
            payload: chunks[0],
        };
        let late = DecodedFragment {
            packet_id: 103,
            index: 1,
            count: 2,
            total_len: payload.len(),
            chunk_size: 700,
            payload: chunks[1],
        };
        let mut reassembler = FragmentReassembler::default();
        assert!(reassembler.accept(first).unwrap().is_none());
        reassembler
            .packets
            .get_mut(&103)
            .expect("incomplete packet assembly")
            .created = Instant::now() - FRAGMENT_TTL - Duration::from_millis(1);

        assert!(
            reassembler.accept(late).unwrap().is_none(),
            "a late fragment must start a new incomplete assembly after the first fragment expired"
        );
        let incomplete = reassembler.packets.get(&103).expect("fresh assembly");
        assert_eq!(incomplete.received, chunks[1].len());
        assert!(incomplete.chunks[0].is_none());
        assert_eq!(incomplete.chunks[1].as_deref(), Some(chunks[1]));
        assert_eq!(reassembler.buffered_bytes, chunks[1].len());
    }

    #[tokio::test]
    async fn rejects_cross_network_quic_authentication() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-quic-auth-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let addr_b = endpoint_b.local_addr().expect("endpoint B address");
        let a_id = a.device_id();
        let a_key = a.public_key();
        let b_id = b.device_id();
        let b_key = b.public_key();
        let server_endpoint = endpoint_b.clone();
        let server =
            tokio::spawn(
                async move { accept_peer(&server_endpoint, "office", &b, &a_id, a_key).await },
            );
        let result = connect_peer(&endpoint_a, addr_b, "different-network", &a, &b_id, b_key).await;
        assert!(result.is_err());
        assert!(server.await.expect("server task").is_err());
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }

    #[tokio::test]
    async fn rejects_unpinned_tls_peer_before_application_handshake() {
        let temp =
            std::env::temp_dir().join(format!("mini-tunnel-quic-pin-{}", uuid::Uuid::new_v4()));
        let a = Identity::load_or_create_at(temp.join("a/device.key")).expect("identity A");
        let b = Identity::load_or_create_at(temp.join("b/device.key")).expect("identity B");
        let c = Identity::load_or_create_at(temp.join("c/device.key")).expect("identity C");
        let endpoint_a = peer_endpoint(&a, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint A");
        let endpoint_b = peer_endpoint(&b, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("endpoint B");
        let server_addr = endpoint_b.local_addr().expect("server address");
        let server_endpoint = endpoint_b.clone();
        let a_id = a.device_id();
        let a_key = a.public_key();
        let server =
            tokio::spawn(
                async move { accept_peer(&server_endpoint, "office", &b, &a_id, a_key).await },
            );
        let client = connect_peer(
            &endpoint_a,
            server_addr,
            "office",
            &a,
            &c.device_id(),
            c.public_key(),
        )
        .await;
        assert!(client.is_err());
        assert!(server.await.expect("server task").is_err());
        endpoint_a.close(0_u32.into(), b"test complete");
        endpoint_b.close(0_u32.into(), b"test complete");
        fs::remove_dir_all(temp).expect("remove test identities");
    }
}

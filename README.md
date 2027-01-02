# mini-tunnel

A minimal, peer-to-peer virtual network tunnel. The design baseline is in [`docs/architecture.md`](docs/architecture.md). The [setup wizard](https://ilovn.github.io/mini-tunnel/) generates Linux systemd Coordinator/Relay installers, can create networks and invitations through an authorized Coordinator, and generates peer installers for Linux systemd/PM2, macOS LaunchDaemon, and Windows SCM. For a full self-hosted deployment, start with the [self-hosting guide](docs/self-hosting.md); it covers the Coordinator, optional private Relay, enrollment, firewall boundaries, and platform runbooks. See the [peer protocol compatibility guide](docs/protocol-compatibility.md) before planning coordinated upgrades. If `ping` works but a service port does not, use the [tunnel troubleshooting guide](docs/troubleshooting.md) to verify both peer status and the OS route before checking the application listener.

Linux mesh peers can opt in to [IPv4 subnet routing](docs/subnet-routing.md) to reach a LAN behind an explicitly authorized gateway.

AI clients can use the local stdio [MCP server](docs/mcp.md) for peer status, subnet-rule validation, and safe service-config snippets.

## Current status

Implemented: coordinator health/state and enrollment, stable Ed25519 identities, signed discovery candidates, authenticated QUIC/UDP and TLS/TCP peer channels, STUN mapped candidates, IPv4/IPv6 L3 TUN mesh with bounded packet fragmentation, and optional ticket-authorized opaque TCP and UDP relays. UDP relay carries encrypted QUIC datagrams through a bounded session header and the Quinn adapter caps inner UDP payloads at 1208 bytes. Each network derives a stable ULA `/64` from its network UUID and each member's unique IPv4 lease; no extra coordinator wire field is required. The default TUN MTU is 1280 bytes; QUIC datagrams remain bounded by path size and larger packets are split into authenticated frames then reassembled under per-peer count, byte, and expiry limits.

Still in progress: full public ICE interoperability, public NAT/QoS validation, and remaining production operational hardening. The [public NAT/QoS runbook](docs/public-nat-qos-validation.md) defines the two independent network setup and evidence required before claiming interoperability. Linux CI measures real UDP loss and recovery over a veth using `tc netem`, and verifies 9000-byte packet delivery over an established QUIC session after lowering the veth MTU to 1280 ([run 41098094503](https://github.com/ilovn/mini-tunnel/actions/runs/41098094503)). Public multi-NAT behavior and PMTU discovery on external networks remain unverified. Privileged runtime CI has exercised real Linux TUN, macOS utun, and Windows Wintun lifecycles, including assigned addresses/MTU, routed UDP traffic, and cleanup ([Linux/macOS run 41087037306](https://github.com/ilovn/mini-tunnel/actions/runs/41087037306), [Windows run 41085578723](https://github.com/ilovn/mini-tunnel/actions/runs/41085578723)). Coordinator supports JSON single-node persistence and PostgreSQL multi-instance persistence; PostgreSQL mode shares per-source-IP request limits across replicas, while writes are serialized by one transaction lock and are not a linear-scaling design. IPv6 overlay packet validation/routing and Linux/macOS/Windows peer-route management are implemented. Single-peer tunnel Connect/Listen and mesh have an opt-in `--ice` path using an RFC 8445 agent over the same UDP socket as QUIC, signed ephemeral credentials refreshed every 60 seconds, and fallback to the existing candidate path when checks fail. Mesh routes checks to independent peer sessions by both ufrags. After initial nomination, both single-peer and mesh connections require three authenticated health probes and a five-second probation with one-second probes before using the QUIC path; a failed check continues to other candidates or Relay. ICE consent checks remain active for the channel lifetime. When ICE enters `Disconnected`, mesh starts preparing an authenticated reliable channel during a five-second grace period while continuing to use the nominated QUIC path; a recovered consent state cancels that preparation, while a completed fallback is held until quality degradation or consent failure. Consent loss releases the session registration. A reliable path is retained until an ICE-enabled UDP recovery candidate preserves consent for 31 seconds; authenticated health probes keep the provisional QUIC channel active every 2 seconds during that window. A single RTT outlier is tolerated; sustained RTT degradation or loss above policy rejects the candidate while the reliable path stays active. The elected inbound mesh channel inherits its ICE consent monitor from the discarded simultaneous reverse probe. ICE remains experimental: attested field runs cover a Windows VMware NAT to Guangzhou direct ICE path, controlled TCP Relay fallback and direct recovery, an all-pairs three-peer domestic mesh, and a Japan–Hong Kong direct-to-Relay-to-direct recovery sample. The broader public NAT interoperability matrix remains incomplete; symmetric NAT, UDP-blocked and TCP-only networks, and other overseas routes still need separate validation ([field evidence](docs/public-nat-qos-validation.md)). Mesh sessions exchange encrypted RTT probes on a 400 ms health cadence by default (the configured 10-second cadence is capped for mesh quality detection); single-peer Connect/Listen sends keepalives every 10 seconds. Both detect 30 seconds of receive silence. The running `peer tunnel` process exposes live status on loopback at `http://127.0.0.1:42003/status`; query it with `mini-tunnel peer status` (override the listener with `MINI_TUNNEL_STATUS_LISTEN`). The response includes peer overlay address, online state, active path, RTT, probe loss, and last switch reason, with no credentials or public candidates. With `RUST_LOG=mini_tunnel_agent=debug`, mesh emits a health snapshot every six health ticks (about 2.4 seconds at the default 400 ms cadence) containing its active path, RTT, and cumulative probe success/loss counts; path changes remain visible at info level. Mesh path quality uses windows of at least three authenticated probes and defaults to two consecutive poor windows (RTT above 350 ms or probe loss above 20%); the default loss-decision budget is 2.9 seconds under uninterrupted scheduling. Single-peer Connect/Listen reuses this mesh path state machine. On degradation, sessions reconnect over direct TLS/TCP then relay while filtering UDP candidates. While on a reliable path, peers probe for UDP recovery on shared UTC-aligned slots every 15 seconds by default; both peers authenticate and validate the candidate before promotion, without first dropping the existing path. Non-ICE recovery requires eight successful initial authenticated probes (with up to two bounded retries) plus a 31-second probation with another probe every 2 seconds. A single missed probe is evaluated against the full sample set and configured loss limit; one RTT outlier is tolerated, while the configured number of consecutive bad RTT samples rejects the candidate. Single-peer tunnel commands reconnect with capped full-jitter backoff; mesh reconnects each lost peer independently while other peers continue forwarding. An optional coordinator-authorized relay handles restrictive NATs; the relay sees ticket metadata and end-to-end encrypted TLS/QUIC ciphertext. The control API has built-in HTTPS, a bounded 600-request/minute per-source-IP limiter, and a 64 KiB body cap. Remote plaintext binds are rejected; use a trusted certificate or keep the service behind a TLS-terminating proxy.

## Quick start

### Install a prebuilt Linux binary

Linux x86_64 users do not need Rust or Cargo on the target machine. Download the `mini-tunnel-linux-x86_64-ubuntu20.04` artifact from a successful [GitHub Actions CI run](https://github.com/ilovn/mini-tunnel/actions/workflows/ci.yml), then verify and install it:

```sh
gh attestation verify mini-tunnel-linux-x86_64-ubuntu20.04.tar.gz \
  --repo ilovn/mini-tunnel \
  --signer-workflow ilovn/mini-tunnel/.github/workflows/ci.yml
sha256sum --check mini-tunnel-linux-x86_64-ubuntu20.04.tar.gz.sha256
tar -xzf mini-tunnel-linux-x86_64-ubuntu20.04.tar.gz
sudo install -m 0755 mini-tunnel /usr/local/bin/mini-tunnel
mini-tunnel --version
```

The provenance command requires a current GitHub CLI with network access; it confirms the archive was produced by this repository's CI workflow. The SHA256 check detects download corruption. Use successful `main` branch or manually dispatched CI runs; pull request artifacts are not attested. The x86_64 binary is built in Ubuntu 20.04 and targets glibc 2.31 or newer. The ARM64 binary is built natively in Ubuntu 22.04 and targets glibc 2.35 or newer. Both target systems need `libc` and `libgcc` (normally already present on Ubuntu); neither needs a compiler or Rust toolchain. For ARM64, download the matching `mini-tunnel-linux-aarch64-ubuntu22.04` artifact, verify it with the same command using the ARM64 archive name, and check its `.sha256` file:

```sh
gh attestation verify mini-tunnel-linux-aarch64-ubuntu22.04.tar.gz \
  --repo ilovn/mini-tunnel \
  --signer-workflow ilovn/mini-tunnel/.github/workflows/ci.yml
sha256sum --check mini-tunnel-linux-aarch64-ubuntu22.04.tar.gz.sha256
```

Published release archives are available for Linux x86_64/ARM64, macOS Intel/Apple Silicon, and Windows x64/ARM64 from the [GitHub Releases page](https://github.com/ilovn/mini-tunnel/releases). The setup wizard checks that a selected Windows release contains the SCM service-host command before installing; the Windows service flow remains Beta. macOS release archives are not Apple-notarized, and Windows binaries are not Authenticode-signed. The target machine does not need Rust or Cargo when using a published binary.

Start the coordinator:

```sh
cargo run -p mini-tunnel -- coordinator serve
```

The coordinator serves HTTP only on loopback. To bind a remote interface, configure a trusted PEM certificate chain and private key; non-loopback plaintext listeners are rejected:

```sh
MINI_TUNNEL_COORDINATOR_TLS_CERT='/etc/letsencrypt/live/tunnel.example/fullchain.pem' \
MINI_TUNNEL_COORDINATOR_TLS_KEY='/etc/letsencrypt/live/tunnel.example/privkey.pem' \
cargo run -p mini-tunnel -- coordinator serve --listen '0.0.0.0:8443'
```

The Coordinator checks the configured certificate and private key every 30 seconds and reloads them without restarting when either file changes. Set `MINI_TUNNEL_COORDINATOR_TLS_RELOAD_INTERVAL_SECONDS` or pass `--tls-reload-interval-seconds` to change the interval (minimum 1 second). If a renewal temporarily leaves the files mismatched or invalid, the running server keeps its current certificate and retries on the next check.

On Unix, the private-key file must not be world-accessible; use mode `0600` or a group-restricted mode such as `0640` when the service account belongs to the trusted key-reading group.

On clients, set `MINI_TUNNEL_COORDINATOR_URL='https://tunnel.example:8443'`. Clients validate the certificate chain and hostname; the CLI has no insecure TLS bypass. For a private CA, set `MINI_TUNNEL_COORDINATOR_CA_CERT_FILE` to a PEM bundle containing the trusted root certificates. The CLI merges those roots with its normal trust store and applies them to both Coordinator health and API requests. The bundle must be a regular file no larger than 1 MiB. A reverse proxy that terminates TLS is also supported while the coordinator remains bound to loopback.

When the coordinator is behind a reverse proxy, set `--trusted-proxies` to the proxy's source CIDR (repeat the option for multiple proxies), or provide comma-separated CIDRs through `MINI_TUNNEL_COORDINATOR_TRUSTED_PROXIES`. Only requests whose direct TCP peer matches a configured CIDR use `X-Forwarded-For` for per-client rate limiting. The proxy must append the immediate downstream address; malformed chains are ignored. The systemd template trusts only its local `127.0.0.1/32` proxy. Keep `/metrics` off public proxy routes.

Coordinator exposes Prometheus metrics at `/metrics` for loopback scrapes only. The endpoint reports configured networks, enrolled members, rate-limited requests, rejected HTTP connections, API concurrency rejections, API request timeouts, and a bounded-cardinality request duration histogram; when using a reverse proxy, keep `/metrics` off its public routes. The server allows up to 512 active HTTP connections, limits TLS handshakes to 10 seconds, and allows 256 in-flight API requests globally; excess connections are closed and excess API requests receive HTTP 503 with `Retry-After: 1`. HTTP/1 headers must arrive within 10 seconds; HTTP/2 connections receive a ping every 15 seconds and close if a ping is not acknowledged within 10 seconds, with at most 64 concurrent streams per connection. Requests that take longer than 30 seconds are cancelled and receive HTTP 408. Health and metrics endpoints remain available while the API is at capacity.

The running `peer tunnel` process exposes its live JSON snapshot at `http://127.0.0.1:42003/status` and aggregate Prometheus metrics at `http://127.0.0.1:42003/metrics` (override the listener with `MINI_TUNNEL_STATUS_LISTEN`, which must remain loopback-only). Peer metrics report online/offline totals, aggregate RTT/probe-loss measurements, and overlay packets sent, accepted, queue-dropped, or rejected by inbound TUN validation. Authenticated transport probes bypass TUN and mesh routing, so their RTT/loss describes channel liveness rather than end-to-end overlay packet delivery. Mesh outbound buffering holds up to eight packets per peer under a global budget of 1,024 queued/in-flight packets (about 8.8 MiB at the maximum 9,000-byte MTU); overflow remains bounded and is counted. Metrics intentionally omit device, network, overlay-address, candidate, path, and credential labels; detailed per-peer fields remain available only from the local JSON endpoint.

CLI commands emit structured logs to stderr. Peer path degradation, reconnect attempts, relay/TCP fallback, and healthy UDP promotion include the peer overlay address, path, and reason. Set `RUST_LOG` to adjust verbosity, for example `RUST_LOG=mini_tunnel_agent=debug`.

Create a network and save the admin token in a secret manager. The token is displayed only once:

```sh
cargo run -p mini-tunnel -- network create --name office --cidr 10.77.0.0/16
```

For a browser-based flow, configure the Coordinator's exact setup-site origin and use the online panel in the [setup wizard](https://ilovn.github.io/mini-tunnel/). The panel can create a network, issue one-use device invitations, and show read-only membership details after you provide that network's admin token. Draft settings and network profiles stay in that browser's local storage; the admin token is not remembered unless you explicitly choose that option. See the [self-hosting guide](docs/self-hosting.md#online-setup-wizard) for Coordinator configuration and limits.

Issue an invite from the administrator's shell. The admin token is read from the environment, not a command-line argument:

```sh
export MINI_TUNNEL_ADMIN_TOKEN='<admin-token>'
cargo run -p mini-tunnel -- network invite --network-id '<network-id>'
```

Join from another device with the one-time invite token. Prefer a protected file so the token does not appear in the process list:

```sh
umask 077
cat > invite.token
# paste the one-time token, then press Ctrl-D
cargo run -p mini-tunnel -- network join --network-id '<network-id>' --invite-token-file invite.token
rm -f invite.token
```

On Unix, the token file must be a regular file with permissions denying group and other access (for example mode `0600`); symlinks and files over 4096 bytes are rejected. `MINI_TUNNEL_INVITE_TOKEN` remains supported for existing automation.

The CLI creates a stable Ed25519 identity at the OS user configuration directory (`device.key`; Unix permissions are restricted to the current user). Inspect the public identity with `cargo run -p mini-tunnel -- identity`. Joining signs the invite proof with this key; the private key is never sent. After a successful join, the CLI atomically saves the network ID, device ID, assigned IPv4 address, and CIDR under the user's configuration directory (`networks/<network-id>.json`, mode 0600 on Unix). Invite tokens, admin tokens, and private keys are not included. Existing members can run `network join` again with a valid invite to create/update the local copy; or pass both local IPv4 and prefix explicitly to tunnel commands until a membership file exists.

Set `MINI_TUNNEL_STATE_DIR` or pass the global `--state-dir <DIR>` option to put this device's state under one explicit root. The option is accepted before or after the subcommand and takes precedence over the environment variable. The root layout is `device.key`, `networks/<network-id>.json`, and `coordinator-state.json`; private identity and membership permissions remain restricted. For example, a service can set `MINI_TUNNEL_STATE_DIR=/var/lib/mini-tunnel` in its protected environment. When unset, the existing per-user config and data directories remain in use. Explicit `--state-file` or `MINI_TUNNEL_COORDINATOR_STATE` still selects a Coordinator snapshot path directly.

The coordinator persists network/member/address/candidate/invite state at the per-user data directory's `coordinator-state.json`. Override it with `--state-file <path>` or `MINI_TUNNEL_COORDINATOR_STATE`. Run `mini-tunnel coordinator backup-state --state-file <path> --output <backup-path>` while the coordinator is stopped to validate and atomically back up the snapshot; it locks both paths, writes mode 0600, and reports aggregate counts only. Restore with `mini-tunnel coordinator restore-state --state-file <path> --backup <backup-path>` while the coordinator is stopped; it validates the backup and atomically replaces the state snapshot under both locks. `mini-tunnel coordinator verify-state --state-file <path>` validates a snapshot without starting the service. A network supports at most 4096 members, with a 16384-member coordinator-wide cap to bound mesh and snapshot state. State snapshots are limited to 64 MiB. The file is written atomically with Unix mode 0600; startup rejects symlinks, unsafe permissions, corrupt content, oversized snapshots, and unknown schema versions instead of silently resetting state. An OS-level exclusive lock prevents two local Coordinator processes from opening the same state path. Only hashes of admin and invite tokens are stored. Back up this file before moving or upgrading the coordinator. This is a single-process snapshot store, not a multi-region database.

For multiple active Coordinator instances, set `MINI_TUNNEL_COORDINATOR_DATABASE_URL` in each service environment and omit `--state-file`. The URL is not accepted as a command-line argument. Non-loopback PostgreSQL hosts must use `sslmode=verify-full` with a trusted PostgreSQL CA; startup rejects weaker modes before connecting. Loopback and Unix-socket URLs remain available for local development and CI. Startup also refuses to run with a missing/unsupported schema or unavailable database; `/healthz` returns `503` while the authoritative store cannot be read. The service role needs `CONNECT`, schema `USAGE`, and `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on the `mini_tunnel_*` tables. It does not need schema/table creation rights. Run `mini-tunnel coordinator migrate-postgres` once with a separate schema-owner URL, then use the restricted runtime role for `coordinator serve`.

The PostgreSQL adapter uses row constraints and transactions to serialize membership/address allocation, invite consumption, candidate updates, revocation, and relay ticket pairing across instances. Per-source-IP request limits are also shared across replicas; the service role needs DML access to the `mini_tunnel_rate_limit_buckets` table, and old buckets are reclaimed as new sources arrive. Read transactions use repeatable-read snapshots. State changes currently share one transaction lock and the in-memory domain model, so writes are deliberately serialized across replicas; this provides consistent active-active service state but caps write throughput and is not a multi-region write-scaling design. Measure Coordinator load before increasing the configured per-network limits.

Migrate a stopped JSON deployment by validating its file, setting the PostgreSQL URL in the environment, running `mini-tunnel coordinator migrate-postgres`, then `mini-tunnel coordinator import-state-to-postgres --state-file <path>` while the PostgreSQL store is empty. For PostgreSQL backup, use standard PostgreSQL physical/PITR backups or `pg_dump` with credentials supplied through a protected PostgreSQL service file. The optional daily systemd state backup exports a consistent, verified, checksummed JSON snapshot and retains 14 copies; see the [PostgreSQL backup and restore instructions](deploy/systemd/README.md#optional-postgresql-application-state-backup-timer). To roll back, stop all database-backed replicas and restore into a fresh file-mode snapshot or empty migrated PostgreSQL database. Do not run file and database modes as simultaneous writers.

Members publish socket candidates and request same-network peers:

```sh
cargo run -p mini-tunnel -- network advertise --network-id '<network-id>' --candidate '203.0.113.10:42000'
cargo run -p mini-tunnel -- network peers --network-id '<network-id>'
cargo run -p mini-tunnel -- network diagnose --network-id '<network-id>'
MINI_TUNNEL_ADMIN_TOKEN='<admin-token>' cargo run -p mini-tunnel -- network revoke --network-id '<network-id>' --device-id '<device-id>'
```

`network diagnose` checks that the enrolled device can fetch its same-network peer snapshot and summarizes each peer's published UDP/TCP candidates and ICE-credential presence. Candidate signaling is not a reachability test; active tunnel path and live RTT/loss are available from the running tunnel status endpoint.

To permanently remove a network, use its canonical UUID twice as an explicit confirmation. The Coordinator requires the network's admin capability (`MINI_TUNNEL_ADMIN_TOKEN`), atomically removes all members, address leases, invitations, ICE credentials, and relay-pairing state, and releases the UUID and IPv4 range for reuse. This operation cannot be undone from the API. Connected peers are disconnected when their next membership refresh finds the network missing (mesh refreshes every 30 seconds); stop peer processes first when you need immediate shutdown.

```sh
export MINI_TUNNEL_ADMIN_TOKEN='<admin-token>'
cargo run -p mini-tunnel -- network delete \
  --network-id '<network-uuid>' \
  --confirm-network-id '<network-uuid>'
```

The HTTP action is `POST /v1/networks/{network_id}/delete` with JSON fields `admin_token` and `confirm_network_id`; the latter must exactly equal the canonical UUID in the path. Successful responses report the number of removed members and invalidated invitations, without returning secrets. The admin capability is sent in the request body and must be protected as a secret.

If the admin capability is lost or may have been exposed, rotate it while the current token is still available. Rotation does not disconnect peers or change network membership. It invalidates the old token as soon as the replacement is durably committed; save the displayed replacement in your secret manager and update automation before running another admin command. The Coordinator does not retain or provide a way to retrieve the new token.

```sh
export MINI_TUNNEL_ADMIN_TOKEN='<current-admin-token>'
cargo run -p mini-tunnel -- network rotate-admin-token --network-id '<network-uuid>'
```

The HTTP action is `POST /v1/networks/{network_id}/admin-token/rotate` with JSON field `admin_token`. It returns the replacement once. Protect both request and response as credentials; use HTTPS when the Coordinator is remote.

Candidate updates are signed, limited to eight usable socket addresses, and reject timestamps outside a five-minute window or replayed updates. This only exchanges control-plane information; it does not open a tunnel or prove that a candidate is reachable. Each invite expires after one hour and can enroll one device. Network admins can revoke a member with `network revoke`; the assigned address is released for later enrollment.

Tunnel commands can optionally discover and publish server-reflexive UDP candidates using STUN. Repeat `--stun-server '<stun-ip>:3478'` to configure up to four distinct servers; queries run concurrently through the same UDP socket later handed to QUIC. Startup logs the configured and successful server counts and whether the successful sample was consistent or varying; it does not log mapped addresses or claim a NAT type. A single successful server is insufficient for comparison, and even multiple observations are only a sample, not a reachability test. A failed server does not discard mappings returned by the others, and each server is retried every 60 seconds. If all initial mapping queries fail, the tunnel keeps that socket, publishes available host/manual candidates, and adds mappings when a later refresh succeeds. With a wildcard IPv4 or IPv6 bind, the CLI gathers usable same-family addresses from active local interfaces and advertises them on the bound UDP port. Each periodic STUN refresh re-enumerates active interfaces, removes stale host candidates and publishes newly active addresses; if enumeration fails, it keeps the last valid candidate snapshot. IPv6 link-local addresses are omitted because candidate signaling does not yet carry interface scope IDs. ICE candidate updates encode mapped candidates as `srflx://<mapped-address>|<related-local-address>`; old bare UDP socket candidates and `tcp://` candidates remain accepted. Candidate publication is capped at eight: explicit candidates take priority, then server-reflexive mappings, then local host candidates. Available candidate slots are reserved for configured STUN mappings so a later refresh can replace stale mappings or add an initially unavailable mapping. Add `--ice` to single-peer `connect`, `listen`, or `mesh` to run authenticated RFC 8445 connectivity checks and nominate candidate pairs on that shared socket; both peers must enable ICE and have published current credentials. Checks time out after five seconds and then use the existing candidate dialer, including TCP fallback where configured. Mesh peers route sessions using both ufrags and retain per-peer TCP/relay recovery. Device ID ordering elects one data connection. Successful QUIC/TLS handshakes authenticate the peer before path selection. With `RUST_LOG=mini_tunnel=debug`, each completed ICE checklist logs aggregate candidate, outbound, send-error, inbound-STUN, and agent-accepted counts without logging credentials, STUN payloads, or candidate addresses. The `--ice` path is experimental and does not yet have public NAT matrix coverage. Multiple STUN observations help expose destination-dependent mapping behavior but do not guarantee a direct path; ICE checks still validate connectivity. See [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html) and [RFC 8445](https://www.rfc-editor.org/rfc/rfc8445.html).

The low-level authenticated QUIC/UDP diagnostic can verify a reachable peer address without creating a TUN. Each side needs the other device's ID and URL-safe base64 public key shown by the identity command. On the receiving side:

```sh
cargo run -p mini-tunnel -- peer listen --bind 0.0.0.0:42000 --network-id '<network-id>' --peer-id '<sender-device-id>' --peer-key '<sender-public-key>'
```

On the sending side:

```sh
cargo run -p mini-tunnel -- peer send --remote '<receiver-ip>:42000' --network-id '<network-id>' --peer-id '<receiver-device-id>' --peer-key '<receiver-public-key>' --message 'hello'
```

This diagnostic requires a directly reachable UDP address and an explicitly opened inbound UDP port. QUIC encrypts the datagram; TLS pins the receiver key and the receiver verifies a fresh Ed25519 proof from the sender. Datagrams are bounded and have an application replay window. It is not NAT traversal and does not use advertised candidates automatically; use `peer tunnel` below for a sustained TUN data path.

With both devices enrolled and their reachable UDP addresses advertised, the sender signs its peer-list request with its device identity, fetches the Coordinator's same-network peer snapshot over the configured connection, and tries the selected peer's candidates automatically:

```sh
cargo run -p mini-tunnel -- peer connect --network-id '<network-id>' --peer-id '<receiver-device-id>' --message 'hello'
```

The command checks the peer key from that signed snapshot, tries at most eight candidates in order (two seconds per UDP candidate, five seconds per TCP candidate, 30 seconds total), then sends one authenticated datagram. It reports a missing peer, absent/unusable candidates, identity mismatch, and unreachable candidates as separate errors. The coordinator supplies discovery data only; the QUIC datagram travels directly between the devices.

The agent crate exposes an async Layer 3 IPv4/IPv6 TUN adapter (`mini_tunnel_agent::tun_device::TunDevice`) with a default MTU of 1280 bytes and a configured maximum of 9000 bytes. It validates packet headers/length/MTU and enforces the local and authenticated peer IP boundary. Before every send, the agent reads Quinn's current maximum datagram size, which may change with the path MTU estimate; larger packets are split into bounded chunks. Loss of a chunk drops that packet after the five-second reassembly expiry. Loopback tests cover fragmentation, and privileged Linux CI lowers an established veth link to MTU 1280 then verifies 9000-byte packet delivery over the existing QUIC session ([run 41098094503](https://github.com/ilovn/mini-tunnel/actions/runs/41098094503)); public-network PMTU discovery and packet loss behavior remain unverified. Creating a TUN assigns its local address and requires OS network-interface privileges; Linux may require the `tun` module and root or `CAP_NET_ADMIN`, macOS/BSD may require elevated permissions, and Windows requires Administrator privileges plus the matching `wintun.dll`. The adapter does not call an explicit route-management API and disables tun-rs automatic route management on macOS/BSD; the OS may still create a connected route from the configured interface address and prefix. Tunnel commands can use this adapter for one peer or a multi-peer mesh.

## Run a two-device IPv4 tunnel

The tunnel commands keep one authenticated peer session open and pump IP packets both ways. The listener must advertise its reachable UDP address first and start before the connector:

Peer UDP path quality thresholds are configurable per agent process. `MINI_TUNNEL_QUALITY_RTT_THRESHOLD_MS` defaults to `350` and accepts `1`–`60000`; `MINI_TUNNEL_QUALITY_LOSS_THRESHOLD_PERCENT` defaults to `20` and accepts `0`–`100`; `MINI_TUNNEL_QUALITY_BAD_WINDOWS` defaults to `2` and accepts `1`–`30`. A window needs at least three probes; RTT or loss must be strictly greater than its threshold for the configured consecutive windows before switching from UDP. Authenticated probe replies are recorded as missed after 500 ms. Mesh quality checks run every 400 ms by default. Under uninterrupted scheduling, the default loss decision budget is 2.9 seconds after the first observed missed probe; subtracting the 500 ms miss timeout and one 400 ms health tick for detection delay leaves a conservative 5.2 seconds before the projected ICE `Disconnected` state. Mesh logs `udp_degradation_age_ms` and `conservative_ice_disconnected_remaining_ms` on preparation, quality decision, fallback readiness, and path switch. The latter is a conservative estimate based on configured ICE/health timers, not an observed consent-expiry timestamp or a bound on Relay handshake time.

Recovered direct UDP candidates use a 31-second authenticated probation with two-second probe intervals. An isolated RTT outlier does not reject the candidate; the configured consecutive bad-window count still rejects sustained high RTT. The same loss threshold is evaluated across the full initial-probe and probation sample set, so a single miss is not over-weighted from only three samples. Invalid values are logged and replaced with their defaults. Settings are read once when the first path quality check or recovery probe is evaluated.

```sh
# Peer B: publish the listener's reachable UDP candidate, then wait for peer A
cargo run -p mini-tunnel -- network advertise --network-id '<network-id>' --candidate '203.0.113.20:42000'
cargo run -p mini-tunnel -- peer tunnel listen --network-id '<network-id>' --peer-id '<peer-a-device-id>' --bind 0.0.0.0:42000 --manage-route

# Peer A: discover B from the signed snapshot and connect
cargo run -p mini-tunnel -- peer tunnel connect --network-id '<network-id>' --peer-id '<peer-b-device-id>' --manage-route
```

Both commands use the membership saved by `network join`; optional `--local-ipv4` and `--prefix-len` values are accepted only if they match that saved configuration. Without a saved membership, provide both values explicitly. Both commands require TUN privileges. By default, the program leaves system routes untouched; inspect the OS route table and add a host route manually if needed. On Linux, macOS, and Windows you can opt in to managing exactly the authenticated peer IPv4 `/32` and IPv6 `/128` routes with `--manage-route` on tunnel commands. Windows uses `netsh interface ipv4/ipv6` active-store routes scoped to the TUN interface alias; it requires an elevated Administrator process. The route is added only after peer authentication and before forwarding starts; an existing-route conflict, unsupported platform, missing route utility, or insufficient privileges aborts startup. A successfully added route is removed when the peer disconnects or you press Ctrl-C. Other platforms are not supported by `--manage-route`. Abrupt termination (for example, SIGKILL or power loss) cannot run cleanup; check the route table and remove a leftover route manually. The option never replaces or flushes routes.

For multiple enrolled devices, run `peer tunnel mesh` on each device with the same mini-tunnel protocol version. Each process fetches the same-network peer snapshot and uses device ID ordering to choose one QUIC dialer per pair. One TUN routes each IPv4 or IPv6 packet to the authenticated peer matching its destination address. Pass `--stun-server` or publish manual candidates first. Example on each device:

```sh
cargo run -p mini-tunnel -- peer tunnel mesh --network-id '<network-id>' --bind 0.0.0.0:42000 --stun-server '<stun-ip>:3478' --tcp-bind 0.0.0.0:443 --candidate 'tcp://<public-ip>:443' --manage-route
```

For direct TCP fallback, configure forwarding for the advertised TCP port. `--tcp-bind` starts the TLS/TCP listener; publish its reachable address as a `tcp://` candidate. For relay fallback, configure the same random 32-byte key on coordinator and relay as URL-safe base64 without padding, then start the relay:

```sh
export MINI_TUNNEL_RELAY_TICKET_KEY='<base64url-32-byte-secret>'
cargo run -p mini-tunnel -- coordinator serve
cargo run -p mini-tunnel -- relay serve --listen 0.0.0.0:42001 --udp-listen 0.0.0.0:42003
```

The Relay accepts short-lived Coordinator-signed tickets and forwards encrypted peer traffic. It has no per-network allowlist: every network whose Coordinator can sign with this Relay's ticket key is within its trust boundary. To keep a Relay private, bind TCP and UDP listeners to a private interface, route peers to that address over a private underlay, and allow only intended private networks in host/cloud firewalls. Peers outside that routed private underlay cannot use it. Read the [private Relay guide](docs/self-hosting.md#keep-a-relay-private) before opening listeners.

For UDP relay fallback, configure `--udp-relay-server '<relay-host>:42003'` on both peers (or set `MINI_TUNNEL_UDP_RELAY_SERVER`); retain `--relay-server '<relay-host>:42001'` for TCP fallback. Connect tries ICE/UDP and advertised UDP/TCP candidates first, then a short-lived ticket-authorized UDP relay, then the TCP relay if configured. Listen accepts direct UDP/TCP for 35 seconds before requesting relay tickets. Both relay modes prove device-key possession and keep peer TLS/QUIC end-to-end encrypted. UDP relay becomes ready only after both ticketed devices authenticate; its outer datagrams are limited to 1232 bytes. For mesh mode, set both relay options on each device; UDP relay is used for initial UDP recovery while quality-driven reliable fallback uses TCP. Use HTTPS for a remotely hosted coordinator. Mesh refreshes its same-network peer snapshot every 30 seconds; single-peer tunnels also recheck member authorization every 30 seconds. New mesh members join without restarting, and removed peers are disconnected on the next successful refresh. If the local mesh device is revoked or its network is deleted, an authoritative `invalid_token`/`not_found` response immediately closes all mesh peers; transient coordinator errors keep established sessions alive. Snapshot timeouts and other transient failures leave existing peer sessions running. UDP quality degradation, reliable fallback, and cooled-down recovery to a healthy direct UDP path are implemented per peer in both mesh and single-peer tunnel modes. In mesh mode, quality degradation or transport failure on either direct QUIC/UDP or Relay/QUIC/UDP prepares a reliable candidate; the active path can then move to TLS/TCP or Relay/TLS. Direct QUIC/UDP ranks ahead of UDP Relay during recovery.

Mesh may opt in to a pre-paired TCP Relay standby with `--relay-standby` (or `MINI_TUNNEL_RELAY_STANDBY=true`) together with `--relay-server`. Enable it on both peers. It holds at most one authenticated standby per remote peer, probes that channel, and keeps at most eight received packets queued before the tunnel writer; packets beyond that queue are counted and dropped. This adds a Relay session per peer pair and uses Relay capacity continuously. It is disabled by default. It can preserve data forwarding when direct UDP and the Coordinator fail after the standby is established, provided the Relay remains reachable; it cannot create a standby if the Coordinator or Relay was already unavailable at startup. Attested builds have passed a 12-hour domestic NAT soak with standby enabled, a controlled Windows NAT test that switched to TCP Relay under UDP loss and recovered to direct UDP, and a Japan–Hong Kong run that observed quality-triggered TCP Relay fallback and direct recovery. The cross-border transition was not induced. Keep standby opt-in because it consumes Relay capacity continuously; the broader NAT and overseas interoperability matrix remains incomplete ([field evidence](docs/public-nat-qos-validation.md)).

Relay ticket keys support a short overlap during rotation. Generate a new random 32-byte key. First deploy relays with the new key in `MINI_TUNNEL_RELAY_TICKET_KEY` and the old key in `MINI_TUNNEL_RELAY_PREVIOUS_TICKET_KEY`, while the coordinator continues signing with the old key. Then switch the coordinator to the new key and wait at least the maximum ticket lifetime (currently two minutes) plus deployment margin. Finally restart relays with the new key and unset the previous-key setting. For file-based secret managers, `MINI_TUNNEL_RELAY_TICKET_KEY_FILE` and `MINI_TUNNEL_RELAY_PREVIOUS_TICKET_KEY_FILE` point to files containing the same URL-safe base64 values; when a key file is configured it takes precedence over the corresponding value variable or CLI option. Keep key contents out of command-line arguments, environment variables, source control, and logs. The systemd examples use systemd credentials for the current key.

Each paired relay session has a default aggregate traffic budget of 1 GiB shared between both directions. Set `MINI_TUNNEL_RELAY_MAX_SESSION_BYTES` to change the limit; once exhausted, the relay closes the session.

TCP and UDP Relay bandwidth is unlimited unless configured. `--max-session-bytes-per-second <bytes>` (or `MINI_TUNNEL_RELAY_MAX_SESSION_BYTES_PER_SECOND`) caps both directions of each authenticated session. `--max-network-bytes-per-second <bytes>` (`MINI_TUNNEL_RELAY_MAX_NETWORK_BYTES_PER_SECOND`) shares one budget among sessions in a network. `--max-device-bytes-per-second <bytes>` (`MINI_TUNNEL_RELAY_MAX_DEVICE_BYTES_PER_SECOND`) shares one budget among sessions involving that device; each forwarded byte is charged to both endpoint devices. These same values are enforced independently in the TCP and UDP relay paths; they do not form one combined cross-transport budget. Within each transport, network and device limits aggregate across the sessions handled by that Relay process. Any combination of these limits may be used. Zero is rejected and an unset limit means unlimited.

TCP buckets allow an initial burst of `min(rate, 64 KiB)` and refill at the configured rate. UDP buckets use the same refill rate with a burst of at least one maximum 1232-byte relay datagram, since datagrams cannot be split; packets that exceed available tokens are dropped immediately instead of delaying the receive loop. Within one transport, when multiple limits are set, forwarding consumes capacity from the session, network, and both endpoint-device buckets that apply. Separate Relay replicas have independent buckets. Prometheus exposes the configured values as `mini_tunnel_relay_max_session_bytes_per_second`, `mini_tunnel_relay_max_network_bytes_per_second`, and `mini_tunnel_relay_max_device_bytes_per_second` (zero means unlimited); each value is enforced independently for TCP and UDP. `mini_tunnel_relay_rate_limited_bytes_total` counts bytes forwarded after waiting for TCP quota; `mini_tunnel_udp_relay_rate_limited_datagrams_total` and `mini_tunnel_udp_relay_rate_limited_bytes_total` count UDP drops at those limits.

The relay accepts at most 256 concurrent connections globally and 32 from one source IP by default. Configure `MINI_TUNNEL_RELAY_MAX_CONNECTIONS` and `MINI_TUNNEL_RELAY_MAX_CONNECTIONS_PER_SOURCE_IP` (or the matching `--max-connections` and `--max-connections-per-source-ip` options); the per-source cap is clamped to the global cap. Connections held during authentication and established sessions both consume these limits. Source addresses are normalized so IPv4-mapped IPv6 cannot bypass the per-source cap.

Relay health and Prometheus metrics are available at `/healthz` and `/metrics` on the loopback listener `127.0.0.1:42002` by default. Set `MINI_TUNNEL_RELAY_METRICS_LISTEN` or `--metrics-listen` to choose another loopback port. The listener rejects non-loopback addresses. Metrics include active connections/sessions, capacity rejections, aggregate handshake failures, and source-free failure counters for malformed protocol, rejected tickets/identities, pairing state, authentication timeouts, client disconnects, server I/O/internal failures, and aggregate forwarded bytes. Counter labels omit peer identities, addresses, tickets, and keys. Unauthenticated probes can increase protocol, ticket, identity, timeout, or disconnect counters; use the classified counters to distinguish that traffic from pairing or server failures.

UDP Relay authentication rejections also retain the aggregate `mini_tunnel_udp_relay_authentication_rejections_total` counter and expose a bounded `mini_tunnel_udp_relay_auth_rejections_total{reason=...}` breakdown (`invalid_ticket`, `invalid_proof`, `stale_challenge`, `replay_conflict`). Ticket rejections have a second bounded breakdown, `mini_tunnel_udp_relay_ticket_rejections_total{reason=...}` (`invalid_payload_or_signature`, `expired`, `excessive_lifetime`); its reasons sum to `invalid_ticket`. These counters contain no peer, source address, or credential values and help distinguish invalid credentials, stale tickets, and replay attempts.

Linux systemd service templates for the peer mesh, Coordinator, and Relay, including secret file permissions, monitoring/alert templates, a verified quick installer, and rollback-safe peer upgrades, are in [`deploy/systemd`](deploy/systemd/README.md). The peer unit runs under a dedicated account with only TUN/route capabilities and uses a separate one-time enrollment step. Prometheus scrape and alert configuration is in [`deploy/prometheus`](deploy/prometheus/mini-tunnel.yml), and a TLS-verifying local Nginx reverse-proxy example is in [`deploy/nginx`](deploy/nginx/mini-tunnel-coordinator.conf.example). The Linux soak collector and acceptance analyzer are documented in [`deploy/soak-audit.md`](deploy/soak-audit.md). The templates do not configure the host firewall or certificate renewal.

On Ctrl-C, the relay stops accepting new connections and lets paired sessions drain for up to 15 seconds by default. Set `MINI_TUNNEL_RELAY_SHUTDOWN_GRACE_SECONDS` to change that window; remaining sessions are then closed.

## Development

Requirements: stable Rust and Cargo (see `rust-toolchain.toml`).

```sh
cargo run -p mini-tunnel -- --help
cargo run -p mini-tunnel -- coordinator health
cargo fmt --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

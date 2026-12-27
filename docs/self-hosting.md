# Self-host mini-tunnel

This guide describes a small deployment you can operate yourself. One Coordinator is enough for the first network; use its built-in JSON state store unless you need multiple Coordinator replicas. PostgreSQL is only needed for shared state across replicas. A Relay is optional: direct peer connections can work without one, while a Relay gives peers a fallback when their NATs or firewalls block direct paths.

The public setup wizard configures networks and peer clients. It does not currently install the Coordinator or Relay. Those Linux services use the repository's systemd templates. No Rust build is needed on the target when you use a published release binary.

## 1. Choose your network layout

- **Coordinator:** HTTPS control API used for enrollment and peer discovery. It does not carry normal peer payload traffic.
- **Peers:** establish encrypted direct UDP/TCP paths when possible.
- **Relay (optional):** forwards end-to-end encrypted peer traffic when direct paths fail. TCP and UDP listeners can be enabled independently.
- **Private Relay:** use a private address reachable by your peers through a routed private underlay, such as a private cloud network or a VPN you already operate.

A Relay bound to a private address is not reachable by peers that have no route to that address. If clients are on the public Internet without that private route, a private-only Relay cannot provide their fallback. Keep a public Coordinator and a private Relay if clients can reach the Coordinator publicly but also have a separate private route to the Relay; configure the peer with the Relay's private DNS name or address.

## 2. Install the Coordinator and optional Relay

Use the latest suitable published binary for your server architecture and the Linux service instructions in [`deploy/systemd/README.md`](../deploy/systemd/README.md). That runbook covers dedicated service users, systemd credentials, TLS, firewall ports, health checks, backup/restore, monitoring, and upgrades.

For a small first deployment:

1. Run one Coordinator with its JSON snapshot state on persistent storage. Back up that state file and keep it readable only by the service account.
2. Expose the Coordinator through HTTPS, either directly with its TLS listener or through the documented local reverse proxy. Do not expose its state file, database, or metrics listener.
3. If using a Relay, create one random 32-byte ticket key and deliver the same value to the Coordinator and Relay using systemd credentials or another secret manager. Never put the key in peer configs or source control.
4. Bind Relay TCP and/or UDP listeners to the address you intend peers to use. For private deployment, bind them to a private interface and allow the listener ports only from the private underlay. Keep Relay health and metrics on loopback.
5. Record the Coordinator HTTPS URL and, when enabled, the Relay address and ports. The TCP Relay default is `42001`; UDP Relay default is `42003`.

The Relay verifies signed, short-lived tickets and peer proofs. Ticket authorization limits who can pair, but it does not make a public listener private: unauthenticated hosts can still reach and probe a listener exposed to the Internet. Firewall and bind-address rules define network reachability.

## 3. Keep a Relay private

A private Relay has three requirements:

1. **Private bind:** bind the TCP and UDP Relay sockets to the server's private interface address instead of `0.0.0.0`. The provided systemd unit defaults to `0.0.0.0`, so override its `ExecStart` explicitly. For example, if the Relay host's private address is `10.20.0.8`:

   ```sh
   sudo systemctl edit mini-tunnel-relay.service
   ```

   Add this drop-in, replacing the address with the host's private interface address:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/local/bin/mini-tunnel relay serve --listen 10.20.0.8:42001 --udp-listen 10.20.0.8:42003 --metrics-listen 127.0.0.1:42002
   ```

   Then run `sudo systemctl daemon-reload` and restart the Relay. Verify its TCP/UDP sockets bind only to the private address before adding firewall rules.
2. **Private routing:** each peer that may need Relay fallback must have a route and DNS resolution for that address. This underlay is separate from the mini-tunnel overlay being created.
3. **Firewall restriction:** allow the Relay ports only from the intended private network or VPN. Do not add public cloud ingress rules for those ports. Keep the Relay's local health/metrics port loopback-only.

Configure peer installers with that private Relay hostname/IP and the enabled port(s). The Coordinator's public URL does not automatically make a private Relay reachable.

The current Relay has no per-network allowlist. It accepts valid tickets signed by a Coordinator holding its ticket key. Therefore, any network managed by that Coordinator can be in scope for that Relay; a peer cannot choose an arbitrary relay destination or bypass ticket checks. If networks need separate Relay trust boundaries, run separate Coordinators and Relays with different ticket keys and protect each service with its own firewall rules. A future per-network Relay policy would require an explicit server-side feature; do not rely on the Relay hostname alone as isolation.

Manage the Relay as a service: `systemctl status mini-tunnel-relay.service`, `journalctl -u mini-tunnel-relay.service`, and the loopback `/healthz` and `/metrics` endpoints. Restart or upgrade only that service when changing its binary or ticket credentials. The service and secret setup is documented in the [systemd runbook](../deploy/systemd/README.md).

## 4. Create a network and invite devices

You can use the CLI on an administrator workstation, or enable the online panel in the setup wizard:

1. Set `MINI_TUNNEL_SETUP_ALLOWED_ORIGIN` on the Coordinator to the exact site origin, for example `https://ilovn.github.io`. CORS is disabled by default. Do not use a wildcard origin.
2. Open the [setup wizard](https://ilovn.github.io/mini-tunnel/), enter the Coordinator URL, and create a network. Save the admin capability in a password manager or secret manager; it is displayed only once.
3. Issue one short-lived, single-use invitation for each device. Treat each invite as a credential and transfer it privately.
4. Use the network ID and Coordinator/Relay settings to generate a peer installer for the target platform.

The panel can query a network's CIDR, members, overlay addresses, reported candidates, and unexpired invite count when you provide its admin capability. It does not show live online state because the Coordinator does not track peer heartbeats. The browser stores saved profiles locally; admin capabilities are excluded unless you explicitly opt in. Anyone holding a network's admin capability can use the authorized administrative API, so keep it private and revoke/rotate it if exposed.

If the Coordinator is private, the browser must have a route to it and the configured origin must still match the page exactly. The site itself does not proxy Coordinator requests.

## 5. Install and operate peers

The generated installer uses a published prebuilt binary; it does not compile Rust on the peer host. A generated Linux script still needs Git to fetch the pinned deployment helper, plus curl, Python 3, tar, gzip, and an available TUN device. `gh` is optional: with a suitable GitHub CLI the installer verifies Sigstore provenance; without it, the downloader checks the GitHub asset digest and SHA-256 sidecar. For offline or restricted hosts, prepare the verified binary bundle in advance and follow the platform runbook.

The setup wizard supports:

- Linux systemd, or an existing PM2 daemon (including a root-managed PM2 daemon);
- macOS Intel/Apple Silicon LaunchDaemon;
- Windows x64/ARM64 SCM service (Beta).

Use a unique instance name and one fresh invite per device. After installation, check the service status and local peer status endpoint. For Linux, the quick install/upgrade/uninstall details are in [`deploy/systemd/README.md`](../deploy/systemd/README.md); macOS and Windows instructions are in [`deploy/macos/README.md`](../deploy/macos/README.md) and [`deploy/windows/README.md`](../deploy/windows/README.md). Do not expose the peer status endpoint publicly; it is intended for loopback access.

## What is not automated yet

The project provides a browser flow for network/invite administration and generated peer setup scripts. Coordinator and Relay first-time provisioning, DNS/TLS setup, firewall policy, and secret delivery still use the Linux service runbook and your infrastructure tools. A unified server installer or server-side deployment wizard is not currently provided. Contributions that make these steps reproducible without requiring target-side compilation are welcome.

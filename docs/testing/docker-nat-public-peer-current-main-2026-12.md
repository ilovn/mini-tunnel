# Docker NAT to Guangzhou public peer: direct, Relay fallback, recovery (`1f00587`)

Date: 2026-12-04 (Asia/Shanghai)

Source: `1f00587952505a3b7823848e07ae7e5d546b4a63`

Artifact: attestation-verified Linux x86_64 executable from exact-main CI run [47257798950](https://github.com/ilovn/mini-tunnel/actions/runs/47257798950), SHA-256 `401eacf5218232e1e955c7772f8a75551115a29253459a1a17028043b2c892e1`. The same prebuilt executable ran on both peers; neither host built from source.

## Isolated topology and direct path

An isolated Coordinator and TCP Relay ran on Guangzhou at TCP `46591` and `46593`, with UDP Relay on `46594` and loopback metrics on `46595`. The temporary overlay was `10.250.214.0/24`: Guangzhou public peer `10.250.214.1`, Docker NAT `10.250.214.2`. Both peers bound their physical interfaces on UDP `46620`, used two domestic STUN servers, and enabled ICE.

Both STUN servers succeeded on both peers. Guangzhou logged `ConsistentSample`; Docker logged `VaryingSample`, which is an observation rather than a NAT classification. Guangzhou's socket mapped to `193.112.165.176:46620`. Packet capture on Guangzhou's physical interface observed the Docker peer at `59.50.85.36:61330`; it also captured bidirectional QUIC/UDP traffic between those endpoints. ICE nominated on both sides, and authenticated candidate health validation passed. Both live status endpoints selected `QUIC/UDP` with 0% probe loss and about 18–19 ms RTT.

After direct establishment, the peers ran a two-minute sample of 120 overlay pings in each direction. Both directions passed 120/120 with 0% loss; average RTT was 19.670 ms and 19.664 ms. This is one Docker NAT-to-public-peer topology, not two independently NATed peers.

## Controlled UDP interruption and recovery

Before impairment, a 90-second automatic rollback was armed on Guangzhou. A temporary nftables table dropped only inbound UDP from `59.50.85.36:61330` and outbound UDP to that exact endpoint. The counters recorded one outbound and 78 inbound matching packets. Both peers moved from direct QUIC/UDP to authenticated `Relay/TLS`; status reasons were `transport_failure` and `quality_threshold`. Relay metrics showed two active connections, one paired session, and zero handshake failures. While blocked, both directions passed 20/20 overlay pings with 0% loss (average RTT 21.985 ms and 36.708 ms; the latter included one 305.751 ms sample).

After verifying the nftables table was absent, its automatic rollback timer was stopped. The peers re-nominated direct ICE candidates, completed authenticated health checks and the 31-second probation, then both logged promotion from `Relay/TLS` to `QUIC/UDP` with `healthy_direct_probe`. A settled post-recovery sample passed 10/10 in each direction with 0% loss (average RTT 20.198 ms and 19.333 ms); both statuses reported 0% probe loss and zero drops/rejections.

One Relay standby connection had a transient EOF during initial setup and was re-established before the controlled impairment. The measured fallback interval had an active paired Relay session, no handshake failures, and complete bidirectional ping delivery.

## Cleanup and limits

The peer processes, network membership/state, TUNs, overlay routes, test firewall table, watchdogs, credentials, temporary Coordinator/Relay units, and test files were removed. Docker's physical default route remained via `162.30.8.1`, and its pre-existing EasyTier process remained active. Guangzhou's default route remained via `10.0.20.1`; its production Coordinator/Relay listeners on `9998`, `42001`, `42002`, and `42003` remained present. Temporary ports `46591`–`46595` and test route `10.250.214.0/24` were absent after cleanup.

This run verifies one direct Docker-NAT-to-public-peer path, controlled UDP-to-TCP Relay fallback, and direct recovery. The separate Cat NAT ↔ Docker NAT sample still selected Relay/TLS, so direct interoperability between two independent NATs remains unproven. This run also does not characterize all NAT types, natural QoS loss, overseas paths, or long-duration availability.

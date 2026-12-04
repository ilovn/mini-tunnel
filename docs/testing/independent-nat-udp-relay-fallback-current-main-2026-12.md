# Independent NAT UDP Relay fallback validation (2026-12-04)

## Artifact and scope

- Source commit: `64aebfa631414fe25799f052dadb45da4d0e6082`; CI run [47271132066](https://github.com/ilovn/mini-tunnel/actions/runs/47271132066) completed successfully, including Windows, macOS, Linux, ARM64, and PostgreSQL jobs.
- Linux x86_64 artifact was downloaded from that CI run. Its SHA-256 sidecar and Sigstore provenance were verified with `deploy/verify-peer-attestation.sh`. Archive SHA-256: `844c784d58a45bcdaeddbc66a2fa553f8f86f840568074cf06e8084dc4218935`. No endpoint built the binary.
- The run used Cat NAT `172.16.11.231`, Docker NAT `10.126.126.110`, and a temporary Coordinator plus TCP/UDP Relay on Guangzhou. The isolated network was `b08f2c9b-94d7-4678-954e-6f2bcfcf43b7` (`10.253.48.0/24`).
- Guangzhou's UDP Relay capture saw packets from Cat egress `163.125.130.90:3081` and Docker egress `59.50.85.36:4195`, with traffic forwarded in both directions. Both peers were configured with two domestic STUN servers. No direct peer-to-peer QUIC path was observed; this run validates the UDP Relay path and its TCP fallback, not direct NAT traversal.

## Results

- With both peers online, the selected path became `Relay/QUIC/UDP`. A 30-packet baseline passed in each direction with 0% loss; average RTT was 26.067 ms and 26.204 ms. Relay metrics recorded more than 1,200 forwarded datagrams during the first confirmed UDP path window.
- A narrowly scoped nftables rule on Cat blocked only UDP to/from Guangzhou `193.112.165.176:46744`. A 90-second systemd rollback timer was confirmed active before the rule was inserted. Both peer status endpoints moved to `Relay/TLS`; Docker logged `quality_threshold`. TCP Relay metrics showed two active connections and one session. During the blocked window, overlay pings passed 20/20 in each direction with 0% loss.
- The exact test table was removed and the rollback timer canceled. Both peers later logged promotion from `Relay/TLS` to `Relay/QUIC/UDP` with reason `healthy_udp_relay_probe`. Post-recovery pings passed 20/20 each way with 0% loss and average RTT near 25.5 ms.
- Peer packet counters reported zero tunnel drops/rejections in the sampled stable and fallback states. UDP Relay counters also showed 150 authentication rejections and 150 dropped datagrams by final observation, with zero session rejections. These counters did not prevent the established UDP path from forwarding traffic, but the repeated authentication rejection/session churn is an open diagnostic item and should not be treated as expected or harmless without further analysis.

## Code change

The prior 12-second outer deadline could cancel an authenticated UDP Relay recovery while pairing still had its 35-second timeout, before the subsequent QUIC handshake completed. Recovery now selects a 55-second bounded deadline when UDP Relay is enabled and retains 12 seconds for direct-only recovery. A unit test covers the deadline selection and ensures it exceeds the UDP pairing window.

Local Harness run `3b3321c8625b` passed Rust formatting, workspace tests, Clippy, and deploy Python tests. `git diff --check` passed before the code commit was pushed.

## Cleanup and limits

- The temporary peers, Coordinator/Relay services, test routes, TUNs, firewall table, timers, state, invite credentials, certificates, and staged binaries were removed. One Docker peer outlived the initial cleanup helper; it was stopped by its exact test PID, then `tun1` and the overlay route were removed and absence rechecked.
- Cat's default route remained via `172.16.16.172`. Docker's default route remained via `162.30.8.1`; EasyTier PID `175432` and `tun0=10.126.126.110/24` remained active. Guangzhou's default route remained via `10.0.20.1`; production listeners `9998`, `42001`, `42002`, and `42003` remained present.
- This proves UDP Relay data transport, bounded fallback to TCP Relay, and recovery to UDP Relay for this pair. It does not prove direct connectivity between independent NATs, nor broad NAT/QoS interoperability. The UDP Relay authentication-rejection counters and the temporary cleanup helper's missed process termination need follow-up.

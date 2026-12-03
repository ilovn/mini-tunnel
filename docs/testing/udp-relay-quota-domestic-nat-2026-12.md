# UDP Relay quota validation over domestic NAT (2026-12-04)

## Scope and artifact

This run exercised the UDP Relay byte-rate quota between Guangzhou (`193.112.165.176`) and domestic NAT VPS `172.16.11.231`. It used a prebuilt Linux x86_64 artifact from Release staging run [47183310007](https://github.com/ilovn/mini-tunnel/actions/runs/47183310007), verified with the repository checksum and Sigstore provenance helper for source `6336efb7d52e60e2d62bf39f078fa196c8fff1b0`. No target machine built the program. Archive SHA-256: `a2ad10263df26a1baa7780bb414aee415f04017098a323d8de922ff984a7597c`; executable SHA-256: `68bd1de85f730915bfd59358328644a4ab413f12136bc6489993b26d5ef88e03`. Current `main` at test time was `e2d677f`; it changed documentation only after the tested code commit.

An isolated temporary network (`10.252.91.0/24`) used a task-only Coordinator and Relay on Guangzhou ports `44641-44646`. The Relay applied an 8192-byte/s per-session quota independently to TCP and UDP. STUN was omitted so the separate networks used an authenticated UDP Relay path without changing firewall rules. Production services were not used for the test.

## Results

- Both peers joined and reported `Relay/QUIC/UDP`, with one active UDP Relay session. Baseline overlay ping passed 10/10 in each direction, with 0% loss (mean RTT 64.597 ms and 64.793 ms).
- A bounded high-rate ICMP run sent 721 packets and received 15 during the quota event (97.92% loss). This is the observed stress-window delivery, not a natural network-loss estimate.
- UDP Relay counters rose from 0 quota-limited datagrams/bytes to 221 datagrams and 222,540 bytes. Forwarded datagrams reached 1,073; the paired UDP session remained active. This confirms traffic traversed UDP Relay and the configured byte quota dropped excess datagrams.
- Under the sustained burst, both endpoints moved to `Relay/TLS` with `last_switch_reason=quality_threshold`. Once on TCP Relay, follow-up pings passed 10/10 in both directions (0% loss; mean RTT 60.937 ms and 61.026 ms). Both endpoints remained online with zero overlay drops/rejections at final status.

The run demonstrates quota enforcement and quality-triggered fallback behavior for this topology and artifact. It does not characterize quota fairness across multiple sessions, long-duration refill behavior, public Internet UDP reachability, or performance under a broader loss/QoS matrix.

## Cleanup and host preservation

Both Coordinator memberships were revoked and both addresses released (`10.252.91.1` and `.2`); the task snapshot showed zero remaining members. Temporary systemd services and cleanup timers, task directories/staging, test route, and listeners were removed on both hosts. Final route checks remained via `10.0.20.1` on Guangzhou and `172.16.16.172` on the NAT host. Guangzhou production processes remained present: Coordinator PID `5656` at `127.0.0.1:9998` and Relay PID `17770` on TCP `42001`, UDP `42003`, and loopback metrics `42002`. No EasyTier service or state was changed.

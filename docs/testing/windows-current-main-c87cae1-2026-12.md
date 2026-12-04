# Windows exact-main UDP fallback and direct recovery

**Date:** 2026-12-04 (Asia/Shanghai)
**Source:** `c87cae1821b12df6540528ea2bdf3ebd02fc408e`
**Result:** Controlled UDP-block fallback and direct recovery passed. The direct baseline was noisy before the impairment, so this is not a clean-baseline acceptance.

## Artifacts and isolation

The Linux x86_64 and Windows x64 prebuilt artifacts came from exact-main CI run [47228019449](https://github.com/ilovn/mini-tunnel/actions/runs/47228019449) and successful Release staging run [47231016364](https://github.com/ilovn/mini-tunnel/actions/runs/47231016364). The staging publish job was skipped on `main`. Both archives passed checksum and `deploy/verify-peer-attestation.sh` provenance checks for repository `ilovn/mini-tunnel`, workflow `release.yml`, source `refs/heads/main`, and the exact source commit. No endpoint built the program.

SHA-256:

- Linux x86_64 archive: `0e66f64a134bfac6ce7b22ddb99af2501b9c628dcab0a875b0ac70271afb2c59`
- Windows x64 archive: `b25f63aaf19e37b66f9f52305b53937091a9e925fd0066f91fd9729412f051de`
- Windows executable: `1b24e83935cbd9f37982218b41e9f6f6ef7b6b8d011f35ee70ae1befec2a7d0a`
- Wintun 0.14.1 DLL: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`

The isolated test used a temporary Coordinator, TCP Relay, and a dedicated overlay. Relay UDP was unavailable to the peers. Both endpoints used automatic time-bounded cleanup; a Windows SYSTEM watchdog was verified ready before starting the adapter. The Windows impairment rules matched only the staged executable and UDP traffic. YunShu was already stopped by prior user authorization and remained `Stopped / Automatic` during the test.

## Results

| Phase | Reported path | Guangzhou → Windows | Windows → Guangzhou | Other evidence |
| --- | --- | ---: | ---: | --- |
| Direct sample | `QUIC/UDP` on both | 10/10, 0% loss | 10/10, 0% loss | Both peers online; packet drops/rejections were zero. Earlier health rounds also showed 8 successes / 8 misses and quality-threshold transitions. |
| Windows UDP blocked | `Relay/TLS` on both | 20/20, 0% loss (mean ~15.3 ms) | 20/20, 0% loss (mean ~12 ms) | Relay showed 2 connections, 1 session, 0 handshake failures/timeouts, 77,804 forwarded bytes at capture. |
| UDP rules removed | `QUIC/UDP` on both | 20/20, 0% loss (mean ~12 ms) | 20/20, 0% loss (mean ~10 ms) | Refreshed ICE nomination passed authenticated 31-second probation; path promoted with `healthy_direct_probe`. Relay sessions drained to zero; cumulative forwarded bytes were 137,856. |

Before and around the explicit impairment, Guangzhou logged `quality_threshold` transitions and multiple Relay `unexpected end of file` events while attempting to pair. Therefore the run demonstrates that the controlled block could move both already-online peers to usable authenticated TCP Relay and that UDP later recovered, but it also exposes one-sided Relay pairing instability during the earlier fluctuating baseline. The controlled Relay interval itself carried bidirectional traffic successfully.

Post-run source/log analysis narrows those EOFs: the failed fallback attempts were spaced about 40 seconds apart, matching the Relay's default authenticated peer-pairing deadline. A Relay connection that has completed ticket authentication but has no inverse peer ticket when that deadline expires is closed; the client is still awaiting `RELAY_READY`, so it reports `unexpected end of file` and retries. The final Relay receive-pump EOF occurred at the direct-path promotion timestamp and is consistent with the retired Relay channel being closed after recovery. Neither case proves an authentication failure or a forwarding-session fault. The original Relay metrics had no counter for the unpaired wait expiry, so their zero handshake-failure value did not explain these client logs.

## Cleanup and limits

The temporary Coordinator and its isolated state were stopped and deleted, invalidating all test membership and tickets. This was used because the one-time admin token was not retained, so individual member revocation could not be verified. Temporary peer processes, services, listeners, routes, TUNs, firewall rules, scheduled tasks, credentials, and staging files were removed. Windows retained its original default route; YunShu remained stopped/automatic. Guangzhou retained its original default route and production Coordinator/Relay processes and listeners. Private logs and cleanup evidence remain under the local Harness task's private evidence directory and are not committed.

The Windows guest is a VMware NAT VM; this does not establish an independent public NAT topology. This run also does not characterize random loss, QoS thresholds, or a broad provider matrix. The public NAT/QoS matrix remains incomplete. Follow up on the observed one-sided Relay EOF/pairing behavior before treating this topology as a stable-baseline acceptance.

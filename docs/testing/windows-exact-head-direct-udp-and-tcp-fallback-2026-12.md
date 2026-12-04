# Windows exact-head direct UDP and TCP fallback

**Date:** 2026-12-04 (Asia/Shanghai)
**Source:** `8ed72f691b62f3dff8b6df8838126db773227e42`
**CI:** [run 47324289957](https://github.com/ilovn/mini-tunnel/actions/runs/47324289957)
**Release staging:** [run 47325973555](https://github.com/ilovn/mini-tunnel/actions/runs/47325973555)
**Result:** exact-head Windows and Linux artifacts formed an isolated Windows↔Guangzhou tunnel. Direct QUIC/UDP and forced TCP Relay both carried bidirectional traffic with 0% observed ping loss; UDP ticket/auth rejection counters remained zero.

## Artifact verification

The Release staging workflow built the Windows x64 and Linux x86_64 packages from the exact source commit above. Both archives matched their SHA-256 sidecars and passed GitHub attestation verification for `release.yml`, `refs/heads/main`, and that source digest. No endpoint built from source and no GitHub Release was published.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 archive | `1f6a5751bd167ca8cb6d516f64ffd9f36225cfe036a0a226b7a0c963472803df` |
| Windows x64 executable | `ab5145a789e503db06b1873cedbbb3c0e171cf0a73f6d7d2337caa33bff21e45` |
| Linux x86_64 archive | `f009e4faf645dcd249dcb71271b0b5ba473d38bf2da69c2591cde90e8a921f62` |
| Linux executable extracted on Guangzhou | `831b4727f7e7a561cadaa390ca950de74a55800347a9034ea080a431351a653c` |
| Wintun x64 DLL 0.14.1 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

The Windows VM returned `mini-tunnel 0.3.0` for `--version`; `--help` also succeeded. The test used a fresh `10.254.94.0/24` network and temporary Coordinator/Relay listeners on Guangzhou.

## Results

- ICE nominated a direct peer path. With direct QUIC/UDP active, Guangzhou→Windows ping passed 60/60 (0% loss; 13.886 ms average, 29.933 ms maximum) and Windows→Guangzhou passed 60/60 (0% loss; 10 ms average).
- Inbound and outbound UDP were then blocked only for the test executable by Windows Firewall. The peer changed to `Relay/TLS`; both directions passed another 20/20 pings (0% loss). Guangzhou→Windows averaged 17.447 ms; Windows→Guangzhou averaged 14 ms. The temporary Relay recorded 308,544 forwarded TCP bytes.
- During the observed session, TCP Relay ticket and pairing rejection counters were zero. UDP Relay aggregate authentication rejections and each bounded reason (`invalid_ticket`, `invalid_proof`, `stale_challenge`, `replay_conflict`) were zero. Ticket detail reasons (`invalid_payload_or_signature`, `expired`, `excessive_lifetime`) were also zero. This run did not reproduce the earlier rejection spike.
- Direct-path recovery after restoring UDP was not confirmed before cleanup. The status remained `Relay/TLS` during the final observation, so this run establishes fallback but not recovery back to direct UDP.

## Test and cleanup notes

The peer task script initially referenced the standard `run-peer.ps1` filename while the staged file had a task-specific suffix. After correcting the path, an attempted duplicate peer start collided with the first peer's listener; the duplicate exited with Windows socket error 10048. Only one peer was used for the measured run. The temporary UDP rollback task did not remove its two firewall rules at the expected time; they were removed explicitly, and the independent Windows cleanup script then completed successfully.

Cleanup verification found zero Windows test tasks, firewall rules, overlay routes, peer processes, or test directory. The Windows default route remained `Ethernet0 → 192.168.196.2` and `YunShuService` remained stopped. Guangzhou had no test listeners or `10.254.94.0/24` route; production Coordinator PID 5656 and Relay PID 17770 remained on their existing ports, and the default route remained via `10.0.20.1`.

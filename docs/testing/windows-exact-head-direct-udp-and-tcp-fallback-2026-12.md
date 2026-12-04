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

## Recovery follow-up on source `f249715`

The initial run above did not wait for UDP restoration recovery. A follow-up used fresh artifacts built from `f2497156465822f588005cccf3beb39d5569f5a7` in Release staging run [47335810711](https://github.com/ilovn/mini-tunnel/actions/runs/47335810711). The Windows and Linux archives matched their sidecars and passed GitHub attestation verification for `release.yml`, `refs/heads/main`, and that source digest. The publish job was skipped.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 archive | `6800dcab73158d2d9d29cc74c0b57b6c9d4fd805f42750b631c5d278150490c5` |
| Windows x64 executable | `13c8e9e98a4f2847473b4d6e824fdb788bbb63e4da959202490e599e5f61d20c` |
| Linux x86_64 archive | `58e77648f1825afdcebdfae631e3fc7b1268dfe81a55dfad327e3d270a8e2c8b` |
| Linux executable extracted on Guangzhou | `831b4727f7e7a561cadaa390ca950de74a55800347a9034ea080a431351a653c` |
| Wintun x64 DLL 0.14.1 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

On a fresh `10.254.95.0/24` test network, both peers first carried traffic over `Relay/QUIC/UDP`. Blocking UDP only for the Windows test executable moved both peers to `Relay/TLS`; 20/20 pings in each direction passed with 0% loss (Guangzhou→Windows averaged 17.580 ms; Windows→Guangzhou averaged 19 ms, with one 115 ms sample). A separately instrumented SYSTEM rollback task was armed before adding the rules. It ran with `LastTaskResult=0`, recorded `removed`, and left zero matching firewall rules.

After UDP was restored, ICE nominated a direct peer path about 26 seconds after the rollback log timestamp. Both status endpoints then reported `QUIC/UDP`, `healthy_direct_probe`, and 0% loss. The recovered direct path passed 30/30 pings in each direction with 0% loss (Guangzhou→Windows averaged 12.985 ms, max 15.258 ms; Windows→Guangzhou averaged 10 ms, max 17 ms). This confirms controlled TCP fallback, automatic firewall rollback, and direct-path recovery on this Windows↔Guangzhou pair.

The temporary Relay reported 371,504 forwarded TCP bytes; TCP ticket and pairing rejections and all UDP auth/ticket rejection series remained zero. Cleanup again removed every test task, firewall rule, route, process, listener, and test directory. Windows retained its default route and stopped YunShu service; Guangzhou production Coordinator/Relay PIDs, listeners, and default route were unchanged. The staging artifacts were not installed as persistent services.

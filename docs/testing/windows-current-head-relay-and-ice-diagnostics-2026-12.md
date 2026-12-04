# Windows current-head Relay and ICE diagnostics

**Date:** 2026-12-04 (Asia/Shanghai)
**Source:** `a8455822e9f8c68238866b9265e88ec3c784e550`
**Harness task:** `complex-1a555e20bd`
**Result:** current-head Windows execution and authenticated Relay traffic passed; direct UDP was not nominated, so controlled fallback/recovery was not tested.

## Artifact and CI verification

The exact-HEAD CI run [47308178588](https://github.com/ilovn/mini-tunnel/actions/runs/47308178588) passed, including Windows workspace tests, Clippy, and the privileged Wintun packet round trip. Release staging run [47308914119](https://github.com/ilovn/mini-tunnel/actions/runs/47308914119) completed successfully for Windows x64 and Linux x86_64; the publish job was skipped. Both archives passed SHA-256 sidecar and GitHub Sigstore provenance verification for `release.yml`, `refs/heads/main`, and the source commit above. No endpoint built from source.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 archive | `d4478f2ad4d7bbd67490a534a479976312dc5515c833bd8b576418f1da7140e1` |
| Windows x64 executable | `68f8fc44b8d080bf98a2f29ae9fd095d8a6b20cc5d2b6a989aaa89679ac70352` |
| Linux x86_64 executable | `7b3884c02a4d4c0480b005f512bf7eb2f0c5f24c71f8ef2557e58e51c2db897b` |
| Wintun x64 DLL 0.14.1 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

The current-head Windows executable ran on the supplied Windows 10 VM and returned `mini-tunnel 0.3.0` for `--version`; `--help` also exited successfully. The VM then joined a fresh `10.254.91.0/24` overlay with a temporary Guangzhou Coordinator and Relay.

## Results

- Both peer status endpoints reported online over authenticated `Relay/TLS`. Overlay ping passed 10/10 in each direction with 0% loss: Windows→Guangzhou averaged 12 ms; Guangzhou→Windows averaged 14.766 ms. Status counters showed 20 packets sent and received per peer, with zero drops or rejections.
- Both peers published two UDP candidates and ICE credentials. Guangzhou logged four candidate pairs, all failed; it sent 32 connectivity checks and received zero peer checks and zero responses. No direct pair was nominated. The observed Windows and host public egress was shared with the Hong Kong VPS, so this is not an independent public-NAT sample.
- The dedicated Relay reported one active TCP session, two paired UDP Relay sessions, and 374 forwarded UDP datagrams. Its UDP authentication counters totaled 134 rejections: 128 `invalid_ticket` and 6 `replay_conflict`; `invalid_proof`, `stale_challenge`, session rejections, capacity rejections, and rate limiting remained zero. These counters classify the observed events but do not identify their root cause.
- No firewall impairment was applied because a direct UDP baseline was unavailable. This run therefore does not prove a controlled UDP→TCP transition or direct-path recovery.

## Cleanup

The test network was deleted; `coordinator verify-state` reported zero networks, members, and invites. The temporary Coordinator, Relay, peer, cleanup timer, routes, listeners, staging files, and credentials were removed. Guangzhou retained its default route via `10.0.20.1` and production Coordinator/Relay processes and ports. Windows retained its default route through `Ethernet0` / `192.168.196.2`; `YunShuService` remained stopped, with no test tasks, overlay addresses, peer process, or test directory left behind.

Private sanitized evidence is retained under the ignored Harness task directory. This report contains no invite or admin credentials.

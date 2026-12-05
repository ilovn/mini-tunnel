# Windows VMware NAT validation with YunShu stopped (2026-12-05)

## Build and setup

**Code under test:** [`f8d5dd5`](https://github.com/ilovn/mini-tunnel/commit/f8d5dd548aedd4f0ec97bc80428e36b0f7df03d3). The tested artifacts were built from `bd8014b79934add8787096360e994bd0b7c55196`; commits through current main `c211a17` changed documentation only after the tested code. Exact-head CI [run 47446777340](https://github.com/ilovn/mini-tunnel/actions/runs/47446777340) passed.

Windows x64 and Linux x86_64 release artifacts came from [Release staging run 47440142276](https://github.com/ilovn/mini-tunnel/actions/runs/47440142276). Their SHA-256 and Sigstore provenance were verified for `release.yml`, `refs/heads/main`, and source `bd8014b79934add8787096360e994bd0b7c55196`.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 archive | `d400bab333f0af413bce86da77b207cf750165bcdf8443d1fb417a09564c0e2a` |
| Windows executable | `b92ea1d17e5b455322c47d362514a8812baf04ac64d67b50452f5f754e9a67b5` |
| Linux x86_64 archive | `ad9f25b1d3cb0928fc3b81805ccb38555738d3bdaf9b93dfe704fe1171e162f8` |
| Linux executable | `b7bfa606285dc7b0982f68b5733d5c73cb34a48f5fe48475be70881e8e131742` |
| Wintun x64 DLL 0.14.1 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

Neither endpoint built from source. The Windows hashes were rechecked on the VM, and the binary reported `mini-tunnel 0.3.0`.

The test used a fresh `10.254.99.0/24` network, with temporary Coordinator and Relay listeners on Guangzhou ports `44541`–`44544`. The Windows guest was `192.168.196.130`; its default gateway was VMware NAT `192.168.196.2`.

## YunShu and underlay state

Before the test, `YunShuService` was `Running / Automatic`, with two `YunShu.exe` processes. The service rejects normal stop requests (`NOT_STOPPABLE`). A 12-minute SYSTEM rollback task was confirmed Ready, then both exact YunShu process instances were terminated. The service reached `Stopped`, no YunShu process remained, SSH stayed connected, and the default route remained `Ethernet0` through `192.168.196.2`.

No YunShu network adapter was present before the test. This run therefore tests the guest with the YunShu service and processes stopped, but does not compare a YunShu-created adapter or route because none existed in the baseline.

## Results

- Direct ICE did not nominate. The captured checklist had four candidate pairs, all failed, with zero inbound ICE requests/responses. This run does not establish direct P2P connectivity.
- After initial ICE and UDP Relay retries, both peers became online on authenticated `Relay/QUIC/UDP`. At the settled sample, both status endpoints showed 0% probe loss, 0 dropped packets, and 0 rejected packets.
- Windows → Guangzhou passed 10/10 overlay pings, 0% loss, with 15 ms average RTT. Guangzhou → Windows passed 10/10, 0% loss, with 15.763 ms average RTT (15.081–16.740 ms).
- At the end of the sample the temporary Relay metrics showed two active UDP Relay sessions and 781 forwarded UDP datagrams. It reported zero TCP handshake failures and zero TCP pairing timeouts. The UDP ticket rejection counter had accumulated 113 `expired` rejections during startup retries; invalid-signature rejections remained zero. The path eventually became healthy, but the repeated expired tickets and startup delay deserve a separate investigation. The brief ping sample is not a long-duration stability result.

This validates Windows tunnel data delivery with YunShu stopped over UDP Relay on one Windows VMware NAT ↔ Guangzhou topology. It does not prove a direct peer path, TCP Relay selection in the YunShu-stopped condition, an independent public-NAT result, induced QoS behavior, or long-term stability.

## Cleanup

The temporary Windows peer, Wintun adapter/address/route, scheduled tasks, test files, and test root were removed. The pre-test and final default routes matched. `YunShuService` remains `Stopped` with zero YunShu processes, as requested; the rollback task was removed after successful cleanup.

The Guangzhou test network snapshot had zero networks after deletion. Temporary peers, Coordinator, Relay, routes, timers, listeners, files, and credentials were removed. The default route remained via `10.0.20.1`; production Coordinator PID `5656` and Relay PID `17770`, including ports `9998` and `42001`–`42003`, remained active and unchanged.

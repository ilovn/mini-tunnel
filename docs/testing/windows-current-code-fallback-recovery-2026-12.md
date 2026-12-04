# Windows current-code Relay fallback and UDP recovery (2026-12-05)

**Code under test:** [`f8d5dd5`](https://github.com/ilovn/mini-tunnel/commit/f8d5dd548aedd4f0ec97bc80428e36b0f7df03d3)

**Artifact source:** `bd8014b79934add8787096360e994bd0b7c55196` (documentation-only commits after the tested code)

**Result:** Current-build Windows UDP → TCP Relay → UDP recovery passed on the supplied Windows VM and Guangzhou VPS.

## Artifact and test setup

- Windows x64 and Linux x86_64 release-staging artifacts came from [run 47440142276](https://github.com/ilovn/mini-tunnel/actions/runs/47440142276). The Windows archive checksum and Sigstore provenance were verified for `release.yml`, `refs/heads/main`, and source `bd8014b79934add8787096360e994bd0b7c55196`. The archive SHA-256 is `d400bab333f0af413bce86da77b207cf750165bcdf8443d1fb417a09564c0e2a`; the executable SHA-256 is `b92ea1d17e5b455322c47d362514a8812baf04ac64d67b50452f5f754e9a67b5`.
- The Linux executable SHA-256 was `b7bfa606285dc7b0982f68b5733d5c73cb34a48f5fe48475be70881e8e131742`. Wintun 0.14.1 matched the pinned SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. Neither endpoint built the program from source.
- A fresh `10.252.120.0/24` network used a temporary TLS Coordinator and TCP/UDP Relay on dedicated Guangzhou ports. Windows and Guangzhou used the staged binaries and a test-only network invite. The Windows peer used the existing Wintun runtime.
- YunShu was `Running`, and Windows reported it could not stop or shut down the service. The test left it running. Windows retained its default gateway `192.168.196.2`; its observed UDP candidates included the Hong Kong VPS egress and an existing `10.126.126.0/24` overlay address. This is not an independent public-NAT sample.

Two initial setup attempts were discarded before any peer traffic: one ran as an unprivileged shell and could not write the root-owned test directory; another used padded Base64 instead of the required unpadded Base64URL ticket key. The permissions and key format were corrected before the accepted run.

## Results

1. **Direct baseline:** Both peers became online on `QUIC/UDP`. Windows → Guangzhou and Guangzhou → Windows each passed 10/10 overlay pings with 0% loss. The settled status endpoints reported 0% probe loss and no dropped or rejected packets.
2. **TCP fallback:** A SYSTEM rollback task was confirmed `Ready` before adding inbound and outbound UDP block rules scoped to the staged Windows executable. Both peers moved to authenticated `Relay/TLS`. Each direction passed 10/10 overlay pings with 0% loss. The Relay had one paired TCP session, forwarded test traffic, and reported zero TCP handshake failures. Both peer status counters showed no dropped or rejected packets.
3. **UDP recovery:** The exact two firewall rules were removed and verified absent. Both peers first used `Relay/QUIC/UDP` while direct ICE recovery ran. Guangzhou nominated a direct candidate, then passed the authenticated 31-second health probation. Both endpoints promoted to `QUIC/UDP` with `healthy_direct_probe`, 0% probe loss, and zero drops/rejections. Post-recovery pings passed 10/10 in each direction with 0% loss: Windows → Guangzhou averaged 10 ms; Guangzhou → Windows averaged 12.49 ms.

The pairing/handshake failure counter remained zero. At final observation, the temporary Relay had forwarded 337,938 bytes; its remaining active session was the peer's configured standby connection.

## Cleanup and scope

- The Windows peer, test Wintun address/route, firewall rules, scheduled tasks, and test files were removed. No test process, route, firewall rule, or task remained. The default gateway stayed `Ethernet0` → `192.168.196.2`, and YunShu stayed `Running` / not stoppable.
- Guangzhou's temporary peer, Coordinator, Relay, route, timer, and files were removed. The temporary ports and route were absent. Production Coordinator `9998` and Relay `42001`–`42003` remained active and unchanged.
- This validates the current Windows binary's data plane, TCP Relay fallback under an executable-scoped UDP block, and authenticated UDP recovery on this VM's existing shared overlay path. The field run did not deliberately leave a valid Relay ticket unpaired, so it does not independently measure the four-second client pairing deadline; that behavior is covered by the real-Relay integration regression and Windows CI. This run also does not establish independent public-NAT interoperability, QoS loss thresholds, or behavior across other providers and VPN states.

# Windows NAT validation with the managed UDP firewall rule

**Date:** 2026-12-05 (Asia/Shanghai)
**Tested setup code:** `f90deb1e7b1910a6bd815345e6054ba0f0f88f67`
**Windows product binary:** `0.3.2+run.47470465560.commit.b63a83753b7ea03ea92fd37b7a6c2ce356ce7023`

## Artifacts and environment

- The Windows archive came from Release staging run [47470465560](https://github.com/ilovn/mini-tunnel/actions/runs/47470465560), source `b63a83753b7ea03ea92fd37b7a6c2ce356ce7023`. SHA-256: `092be7318a87d6931033aedca5e91293ff8207287f80bafefae0e496a125e418`; extracted `mini-tunnel.exe` SHA-256: `040add3a6f8220c2d7fbe9ded83e1459e978a06ab522d8727ee0d53b1a62650e`. The archive and source were previously recorded as passing GitHub attestation verification in [the exact-main Windows smoke report](windows-validation-current-main-2026-12.md). This session reproduced the archive digest, but the installed `gh attestation verify` returned `Error: verifying with issuer "sigstore.dev"`; it did not re-verify the attestation in this run.
- `git diff --exit-code b63a837..f90deb1 -- crates Cargo.toml Cargo.lock` passed, so the tested Windows executable contains the same Rust product code as the current setup-script commit. The current commit's CI [47473351659](https://github.com/ilovn/mini-tunnel/actions/runs/47473351659) passed all jobs.
- Wintun 0.14.1 x64 DLL SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.
- Windows 10 x64 VM `192.168.196.130` used VMware `Ethernet0`; its default gateway was `192.168.196.2`. `YunShuService` was Stopped before and after this test; the test did not change its state.
- Guangzhou `193.112.165.176` ran only temporary Coordinator and TCP/UDP Relay processes for this test. An isolated JSON network used `10.248.91.0/24`; Coordinator, Relay, and status endpoints used temporary ports 47361–47371.

## Managed firewall rule

The test copied the verified executable to the same Program Files layout used by the generated Windows installer and created the inbound rule by invoking the firewall helpers extracted from the `f90deb1` generated installer. The live persistent rule had:

- Program: `C:\Program Files\mini-tunnel\firewall-e2e-2f31\mini-tunnel.exe`
- Direction: Inbound; protocol: UDP; action: Allow
- Profile: Any; group: `mini-tunnel`

The real Windows Defender Firewall cmdlets confirmed creation and removal. No TCP allow rule was added. During the tunnel test, two additional UDP block rules were temporarily scoped to that same executable; both were removed through a property-checking cleanup script.

## Connectivity results

- ICE published two candidates on each peer. Both peers reported four candidate pairs failed, zero succeeded or nominated, and zero ICE datagrams accepted from the remote peer. The run did **not** establish direct `QUIC/UDP`; the evidence cannot distinguish upstream UDP filtering from NAT mapping/filtering behavior.
- The peers selected `Relay/QUIC/UDP`. Windows→Guangzhou and Guangzhou→Windows overlay ping each passed 20/20 (0% loss). The observed RTT averages were 13 ms and 17.127 ms respectively. Relay UDP forwarded datagrams increased to 1,200; UDP session rejections remained zero.
- With inbound and outbound UDP blocked only for the test executable, both peers switched to `Relay/TLS` with `quality_threshold`. The TCP Relay had two active connections, one paired session, zero handshake failures, and 266,978 forwarded bytes after the measured pings. Both ping directions passed another 20/20 (0% loss); averages were 13 ms Windows→Guangzhou and 17.042 ms Guangzhou→Windows.
- After removing those block rules, Windows returned to `Relay/QUIC/UDP` within about 30–40 seconds with `healthy_udp_relay_probe`. Direct recovery was not observed.

This validates the generated application's live firewall rule, UDP Relay operation, TCP Relay fallback, and UDP Relay recovery on this Windows↔Guangzhou run. It does not prove direct NAT traversal for this specific run or distinguish the exact cause of the ICE candidate failure.

## Cleanup

- Windows: stopped the exact test executable, removed the managed allow rule and temporary UDP block rules, removed the peer and cleanup scheduled tasks, active test route/Wintun adapter, Program Files directory, ProgramData state and staging files. A read-only check found no active adapter, test IP/route, test rule, directory, process or task. Windows retained one non-present PnP history node, `mtun45020 Tunnel`; its first-install and last-removal timestamps match this test. `pnputil /remove-device` reported that the device instance is no longer present, so this inactive device-manager record remains. `sshd` remained Running, `YunShuService` remained at its pre-test Stopped state, and the default route remained `Ethernet0 → 192.168.196.2`.
- Guangzhou: stopped the test peer, Coordinator and Relay, disabled the cleanup timer, and removed the isolated network state, credentials, binaries and staging directory. Ports 47361–47371 and the test overlay route were absent afterward. The default route remained `eth0 → 10.0.20.1`; existing EasyTier/Caddy services were preserved.
- Private raw evidence, scripts, and sanitized diagnostics are retained under the ignored Harness evidence directory for task `complex-440623057f`; no credentials or private logs were committed.

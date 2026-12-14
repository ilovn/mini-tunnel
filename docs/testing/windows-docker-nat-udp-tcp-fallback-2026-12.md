# Windows VMware NAT ↔ Docker NAT UDP/TCP fallback field check (2026-12-14)

## Scope and artifacts

This run used the existing Windows 10 VMware NAT guest (`192.168.196.130`), Docker NAT peer (`10.126.126.110`), and a temporary isolated Coordinator/Relay on Guangzhou. It did not require a new VM or network. The test overlay was `10.253.97.0/24`; temporary service ports were 47481 (Coordinator), 47483/47484 (TCP/UDP Relay), and loopback-only 47495 (metrics). The test did not touch the production Coordinator/Relay ports.

Release staging workflow run [49309508752](https://github.com/ilovn/mini-tunnel/actions/runs/49309508752) built from exact `main` source `235f30f9f2739649578e5ddd7c216d8508aa0278`; all artifact matrix jobs succeeded and publish was skipped. SHA-256 sidecars and Sigstore provenance were verified for both downloaded artifacts.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 executable | `e3264159db46c3d253fa629d97d363fe3b9f3cfe40806a7c2649f3bf30041ddc` |
| Linux x86_64 executable | `00d54728ebd80199dcf43ef115eba8c812d6c59ae72154cbde2a2b5a154222f3` |
| Pinned Wintun DLL | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

Neither endpoint built the program from source.

## Results

- Both peers joined the isolated overlay and exchanged traffic. Direct ICE checks did not establish a data path; the usable initial path was authenticated `Relay/QUIC/UDP`.
- Before impairment, both peers reported `Relay/QUIC/UDP`, 0% internal loss, and zero dropped/rejected overlay packets. Windows→Docker and Docker→Windows each passed 20/20 pings (0% loss); observed means were about 33–34 ms.
- A SYSTEM scheduled rollback was verified before creating two narrowly scoped Windows Defender Firewall rules (inbound/outbound UDP block for only this test executable). Both peers changed to `Relay/TLS` with `quality_threshold`. Overlay traffic remained bidirectional: 20/20 pings in each direction, 0% loss. Observed means were about 31 ms Docker→Windows and 32 ms Windows→Docker; the Windows sample had a 179 ms maximum.
- Removing those exact rules caused UDP promotion attempts. Snapshots taken at different times showed Docker on `Relay/QUIC/UDP` and Windows on `Relay/TLS`; one early Windows ping sample lost 1/20 packets (5%), while a later saved Windows sample passed 20/20. Because these were not synchronized, they do not prove a simultaneous path split or a stable recovery. The first run therefore proved fallback and TCP continuity, but left stable UDP recovery inconclusive.
- A synchronized follow-up used the same machines and again began with both endpoints on `Relay/QUIC/UDP`; both directional 20-packet baselines passed. Applying the same scoped block switched both status endpoints to `Relay/TLS` with `quality_threshold`. A stale Docker watchdog from the first run collided with the reused `/tmp/mt-c3a15b5f87` path and removed the new Docker overlay route without stopping the peer. This caused an invalid Windows→Docker ping sample. After restoring the exact test route, both directions passed 20/20 over TLS. The scheduled firewall rollback removed the block rules. Both endpoints stayed on TLS for over two minutes; the Relay later reported zero active UDP sessions, so this follow-up did not observe UDP recovery. The old watchdog was stopped, the test peer and route were removed, and normal host routes/services were verified.
- The recheck confirmed the fallback and data continuity but did not establish why UDP did not recover. It had no usable peer transition logs after the stale watchdog removed the Docker log directory, so there is still no justified code fix. Fix the test harness to use a unique root and watchdog per run, and preserve endpoint logs before claiming recovery behavior. Detailed evidence is retained only in ignored private Harness directories; it includes temporary credentials and is not committed.

## Cleanup and preserved state

The Windows cleanup script verified no test peer, overlay route/address, firewall rule, scheduled task, or test staging files remained. Windows `sshd` stayed running and its default route remained via `192.168.196.2`. YunShu was not intentionally stopped or altered; this VM exposes no service named `YunShu` through `Get-Service`, so the cleanup command could not independently attest its state by that service name.

Docker test files and peer were removed. EasyTier PID `175432`, `tun0` address `10.126.126.110/24`, and default route via `162.30.8.1` remained. Guangzhou temporary test services, timer, ports, and files were removed; production Coordinator PID `5656` remained on `127.0.0.1:9998`, production Relay PID `17770` remained on TCP `42001`, UDP `42003`, metrics `127.0.0.1:42002`, and the default route remained via `10.0.20.1`.

## Conclusion

The existing target topology proves Windows VMware NAT and Docker NAT can communicate through authenticated Relay, and that a scoped UDP impairment switches both endpoints to TCP/TLS while preserving bidirectional traffic. The synchronized follow-up did not observe recovery to UDP, but its stale-watchdog collision removed the route and logs, so it cannot establish a product defect or a valid recovery failure. No code change is justified yet. The next test run must use unique per-run remote paths and cleanup timers, capture endpoint logs before/after each transition, and sample both statuses together. Direct ICE remains unproven for this Windows↔Docker pair.

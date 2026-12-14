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
- An intermediate synchronized recheck reused `/tmp/mt-c3a15b5f87`. A stale watchdog collided with the new run, removed its Docker overlay route and peer log directory, and left the peer process running. Its resulting Windows→Docker timeouts were invalid test data. Restoring the test route returned both TLS ping directions to 20/20. The scheduled firewall rollback removed the block rules. That run was cleaned and excluded from the recovery conclusion.
- A third run used unique remote roots, task names, ports, network ID, and timers (`10.253.98.0/24`; Coordinator 47581, Relay TCP/UDP 47583/47584; loopback status 47595–47597). Docker joined first (`.1`), Windows second (`.2`). Both endpoints started on `Relay/QUIC/UDP`, with 0% internal loss, and each directional 20-packet baseline passed. The scoped firewall block moved both status endpoints to `Relay/TLS` with `quality_threshold`. Both directions passed 20/20 over TLS (about 29 ms Docker→Windows and 23 ms Windows→Docker).
- After removing the block, both endpoints briefly promoted to UDP, then the logs show a `quality_threshold` fallback at 15:41:58Z (Windows: 4 missed health probes recorded) and 15:42:00Z (Docker: 9 missed). This was a short health degradation, so the quality guard returned both peers to TLS. Each side then completed the configured 31-second UDP candidate probation and promoted to `Relay/QUIC/UDP` at 15:43:59Z and 15:44:00Z. Synchronized snapshots over the following three minutes remained UDP with 0% internal loss; final pings passed 20/20 in each direction (about 32.8 ms Docker→Windows and 26 ms Windows→Docker). This confirms UDP recovery with one protective retry during transient loss.
- Detailed synchronized status samples, both endpoint logs, bidirectional ping output, and Relay metrics are retained only in the ignored private Harness evidence directory; no credentials are committed. The stale watchdog from the intermediate run was stopped. All unique-run peer processes, routes, adapters, firewall rules, tasks, timers, credentials, and files were removed.

## Cleanup and preserved state

The Windows cleanup script verified no test peer, overlay route/address, firewall rule, scheduled task, or test staging files remained. Windows `sshd` stayed running and its default route remained via `192.168.196.2`. YunShu was not intentionally stopped or altered; this VM exposes no service named `YunShu` through `Get-Service`, so the cleanup command could not independently attest its state by that service name.

Docker test files and peer were removed. EasyTier PID `175432`, `tun0` address `10.126.126.110/24`, and default route via `162.30.8.1` remained. Guangzhou temporary test services, timer, ports, and files were removed; production Coordinator PID `5656` remained on `127.0.0.1:9998`, production Relay PID `17770` remained on TCP `42001`, UDP `42003`, metrics `127.0.0.1:42002`, and the default route remained via `10.0.20.1`.

## Conclusion

The existing target topology proves Windows VMware NAT and Docker NAT can communicate through authenticated Relay. A scoped UDP impairment switches both endpoints to TCP/TLS without losing overlay traffic. After the impairment is removed, the peers recover to UDP following a short, logged quality-protection retry and a fresh 31-second candidate probation. The clean run stayed on UDP with zero internal loss for more than three minutes and passed final bidirectional ping samples. No production code change is indicated by this run. Direct ICE remains unproven for this Windows↔Docker pair.

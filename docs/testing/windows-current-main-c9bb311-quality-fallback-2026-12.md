# Windows current-main UDP fallback and recovery (`c9bb311`, 2026-12-04)

## Build provenance

- Source: `c9bb311beb819c625b898613fe7e5af34706094f` (`main`). CI run [47243129395](https://github.com/ilovn/mini-tunnel/actions/runs/47243129395) passed its Ubuntu, Windows, macOS, x86_64, ARM64, and PostgreSQL jobs.
- Staging run [47245694703](https://github.com/ilovn/mini-tunnel/actions/runs/47245694703) completed successfully. Its publish job was skipped; no GitHub Release was published.
- The Windows x64 archive checksum sidecar and GitHub provenance were verified against `release.yml`, `refs/heads/main`, and the exact source digest. The executable SHA-256 was `391aa3e7b4bdf7269e4f8c5be00b480f9920f71d413c7811c3ed4330cbc78413`; `--version` reported `mini-tunnel 0.3.0`.
- The Linux x86_64 archive checksum sidecar and provenance were verified against the same source. Its executable SHA-256 was `401eacf5218232e1e955c7772f8a75551115a29253459a1a17028043b2c892e1`. Both endpoints used these prebuilt artifacts; neither built from source.
- Windows Wintun 0.14.1 archive and amd64 DLL checksums matched the repository's pinned values. Windows PowerShell 5.1 parsed the deployment scripts before the test.

## Topology and controlled test

The endpoints were a Windows 10 VMware guest and the Guangzhou VPS. They joined a disposable private overlay using an isolated temporary Coordinator and TCP Relay; production Coordinator/Relay instances were not used. UDP was blocked only for the test executable using scoped Windows firewall rules, after a SYSTEM cleanup task and a Guangzhou cleanup timer were armed. The test did not change the Windows default route.

1. **Direct baseline:** Both peers reported online `QUIC/UDP`, zero measured loss, and `healthy_direct_probe`. Bidirectional overlay pings passed 20/20 each way with 0% loss; mean RTT was 14.501 ms Guangzhou→Windows and 14.4 ms Windows→Guangzhou.
2. **UDP blocked:** Both peers switched to authenticated `Relay/TLS` with reason `quality_threshold`. The Guangzhou log recorded degradation after about 1,999 ms (192 successful, 6 missed probes) and the path switch at `02:03:19Z`. The isolated Relay recorded two accepted TCP connections, one paired session, zero pairing timeouts, and zero handshake failures. Bidirectional overlay pings passed 20/20 each way with 0% loss; mean RTT was 17.889 ms Guangzhou→Windows and 16.65 ms Windows→Guangzhou.
3. **UDP restored:** The direct candidate was accepted at `02:04:32Z`; authenticated probation passed at `02:05:03Z`, and the peer promoted to `QUIC/UDP` at `02:05:04Z`. Windows status also reported the healthy direct path. Post-recovery pings passed 20/20 each way with 0% loss; mean RTT was 14.788 ms Guangzhou→Windows and 14 ms Windows→Guangzhou.

The test's Relay used standby mode, so an active paired Relay session remained after direct recovery. Its cumulative forwarded-byte counter is not attributed solely to the UDP-blocked interval.

## Cleanup and limits

Windows post-cleanup checks found zero test scheduled tasks, firewall rules, routes, or adapters; the temporary program and staging directories were absent. Its default route remained `Ethernet0` via `192.168.196.2`; `YunShuService` remained stopped with Automatic startup configured. On Guangzhou, the test route, listeners, systemd units/timer, root directory, and staging directory were absent. The original default route remained `10.0.20.1` via `eth0`; production Coordinator PID 5656 and Relay PID 17770 retained their original listeners on 9998 and 42001–42003.

This is a controlled UDP-block fallback and recovery sample on a Windows VMware guest. It does not measure behavior under random packet loss or characterize an independent public NAT. The broader public NAT/QoS matrix remains incomplete.

# Windows UDP Relay QoS fallback and recovery (2026-12-04)

## Scope and artifacts

- Tested exact `origin/main` source `3a1d30e7c29a655964d682b49068de4da8ae8450` using Release staging workflow run [47342548828](https://github.com/ilovn/mini-tunnel/actions/runs/47342548828). All six artifact jobs succeeded and the publish job was skipped.
- Windows x64 ZIP SHA-256: `e726989759187cae35f2d4b4b979c260f2f7fcd70ee5f06472d50433fd0bca6e`; Windows executable: `b0ffdfcb7d7550f4cea90ce256f547d2fcd935810e89a9354e5ac972ecbcff87`.
- Linux x86_64 archive SHA-256: `5f1420f3c22ddca72c4c939571574f6dda2116c0726691f07ceb29f932d5fe97`; executable: `831b4727f7e7a561cadaa390ca950de74a55800347a9034ea080a431351a653c`.
- SHA-256 and Sigstore provenance were verified against the exact repository, `main` branch, source digest, and workflow before deployment. Both endpoints passed `--version` and `--help`; neither endpoint built from source.
- A fresh isolated network `10.254.96.0/24` connected the Windows VMware guest (`.2`) and Guangzhou peer (`.1`) through a temporary Coordinator and Relay. Windows YunShu remained stopped. The Windows default route remained via `192.168.196.2`.

## Results

- Direct ICE was attempted across four candidate-pair types. All failed; there were no peer ICE requests/responses. This test therefore does **not** establish direct Windows NAT traversal or direct-path QoS behavior.
- The authenticated UDP Relay baseline was stable: both directions passed 5/5 overlay probes with 0% loss.
- A 35% random UDP drop rule was restricted to the observed Windows NAT address, Guangzhou peer address, and this run's unique UDP Relay listener. It allowed NAT source-port remapping and did not target other services. A systemd rollback was armed before each impairment window. The final filter dropped 41 inbound and 6 outbound datagrams before the automatic rollback removed its table (`ExecMainStatus=0`).
- Both endpoints changed from `Relay/QUIC/UDP` to authenticated `Relay/TLS`. During fallback, Windows→Guangzhou and Guangzhou→Windows each passed 25/25 probes (0% loss); a further TCP sample passed 10/10 each way. Relay metrics showed one paired TCP session and forwarded bytes rose from 25,368 to 480,070. Two TCP pairing timeouts occurred during cold start before the steady paired session.
- After rollback at `13:44:37Z`, recovery was not immediate: direct ICE and early UDP Relay attempts failed while TCP stayed active. Both peers later completed authenticated UDP Relay probation and promoted back to `Relay/QUIC/UDP` at `13:46:12Z` (Windows) and `13:46:15Z` (Guangzhou), about 95–98 seconds after rollback. The final Guangzhou status reported online, 15 ms RTT, 0% probe loss, and zero tunnel drops/rejections; subsequent health snapshots on both endpoints remained on UDP with zero missed probes in the captured interval. This is UDP Relay recovery, not direct-path recovery.

## Cleanup and limits

- Temporary peers, test services, routes, TUNs, firewall state, tasks, timers, and test files were removed. Windows YunShu remained `Stopped / Automatic`; its default route was preserved. Guangzhou's default route remained via `10.0.20.1`; production Coordinator PID `5656` and Relay PID `17770`, including ports `9998`, `42001`, `42002`, and `42003`, remained present. Temporary systemd units were inactive.
- Raw logs and setup/cleanup evidence are retained only in the private local Harness task directory and are not committed.
- This validates authenticated UDP Relay, bounded UDP QoS fallback to TCP Relay, continuity, automatic rule rollback, and delayed return to UDP Relay on this Windows VM ↔ Guangzhou topology. It does not validate direct Windows P2P, other Windows NATs, broad random-loss rates, or an independent public NAT matrix. The cold-start pairing timeouts and delayed recovery are follow-up diagnostics, not hidden as clean results.

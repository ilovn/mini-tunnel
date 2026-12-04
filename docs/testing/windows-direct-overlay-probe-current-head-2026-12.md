# Exact-head Windows direct overlay probe and fallback (2026-12-05)

## Scope and artifact provenance

This field run used the exact main source revision `9f81b8fd9fdfb73c907837fedef0ea2ac2604a5e`, with prebuilt release artifacts from [staging workflow 47429600507](https://github.com/ilovn/mini-tunnel/actions/runs/47429600507). The Linux x86_64 and Windows x64 release jobs completed successfully. The Windows artifact was unpacked and smoke-checked on the Windows 10 guest; neither endpoint was built locally.

| Artifact | Archive SHA-256 | Executable SHA-256 |
| --- | --- | --- |
| Linux x86_64 Ubuntu 20.04 | `e62dbc2f38f08bfcad794c4cf61165a411ae297dd5550c1fd42d843755cbea2e` | `534ddb6b3f4d6b52bcf570e6a2d3ada293828a578600e85b5944145a4c093db8` |
| Windows x64 | `24d5b2b462d9dec11424c99556421cfa5ead4494085242e5cec1075d186a40f8` | `aabc9a0cc7cad1d0c5c3f6a415abdcb38dc42dbca5ec0181c1a384880b1d8641` |

Both archive sidecar checksums and GitHub attestations passed for the release workflow, `refs/heads/main`, and the source digest above. Wintun was the previously hash-pinned x64 DLL (`e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`).

## Topology and method

A fresh two-member overlay connected the Windows 10 VMware NAT guest (`192.168.196.130`, overlay `10.254.94.2`) to the Guangzhou VPS peer (overlay `10.254.94.1`). The test Coordinator, TCP Relay, and UDP Relay ran on temporary ports 44741–44744; peer status endpoints used loopback ports 44749 and 44751. The test used ICE, QUIC/UDP, Relay/TLS standby, and UDP Relay standby.

The bounded cleanup timer was armed before the peers started. Both sub-second status samplers started before peer startup. ICMP probes started as soon as each overlay route existed, so they could not escape over a physical default route. A Windows peer restart at 05:48:16 CST was an explicit experiment to refresh ICE state after the initial checks failed; the loss during this interval is therefore not a clean measure of an uninterrupted path.

## Observations

- The first connection came up over Relay/TLS at 05:44:13 CST. It then promoted to Relay/QUIC/UDP at 05:46:08. Before the intentional restart, both peers reported the UDP Relay path with about 14–16 ms RTT and no path-health losses.
- After the Windows peer restart, ICE nominated a direct candidate at 05:48:24 CST. An authenticated QUIC/UDP candidate channel passed its initial health probes at about 330 ms RTT. Windows status then reported QUIC/UDP for four consecutive 200 ms samples from 05:48:32.218 to 05:48:32.861 CST. In those samples the counters were 1 sent and 0 received, with no RTT yet. No successful overlay ICMP reply was observed in that direct-status window.
- The Guangzhou probe recorded 93 consecutive unanswered overlay pings between 05:48:13 and 05:48:36 CST, including the direct-status window. The sequence spans the planned Windows peer restart and path re-establishment, so it cannot be attributed solely to direct-path quality. Guangzhou switched from Relay/QUIC/UDP to Relay/TLS at 05:48:36; successful ping replies resumed on TLS. The direct candidate did not complete probation and was not retained as the data path.
- A later direct recovery candidate accumulated 18 successful and 16 missed probes before failing its configured loss threshold. Other recovery dials timed out. The system kept the reliable path while these candidates were checked.
- UDP Relay became healthy again and was promoted at 05:49:42 CST. It remained the reported active path for most of the remaining capture. Final sampled Relay metrics showed 16,055 UDP Relay datagrams forwarded, 119 dropped, and zero session rejections. Those 119 drops include candidate/transition activity; they are not the overlay device drop counter.

Across the full probe capture, including the restart/re-establishment interval, Guangzhou recorded 2,446 ICMP replies and 95 timeouts; 93 timeouts formed one continuous interval and two were isolated. Windows recorded 568 replies and 12 timeouts. Peer status reported zero overlay packets dropped or rejected in the sampled stable intervals. These totals include path transitions and must not be read as steady-state loss rates.

## Cleanup and limits

Windows cleanup removed the test peer, scheduled tasks, Wintun device/address, routes, staging directory, and test root. A post-cleanup check found no test route, address, task, ping process, or files. The default route remained Ethernet0 via `192.168.196.2`; YunShuService remained Running, as before the test. The Guangzhou test Coordinator, Relay, peer, observer, timer, ports, routes, files, and credentials were removed. The production default route remained via `10.0.20.1`; production Coordinator PID 5656 on port 9998 and Relay PID 17770 on ports 42001–42003 remained intact.

This run captured an actual brief Windows direct-path status window and its unsuccessful overlay probes, followed by safe Relay/TLS fallback and UDP Relay recovery. It does not establish successful or stable direct overlay delivery. The controlled peer restart overlaps the longest outage, so a no-restart baseline is needed before assigning that outage to the direct candidate itself. The Windows guest also uses a shared egress observed in earlier reports, so this is not an independent ordinary Windows NAT sample. The broader public NAT/QoS matrix remains incomplete.

Private raw logs, transient tokens, and scripts remain in the ignored Harness evidence directory and are not published.

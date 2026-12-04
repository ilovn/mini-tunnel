# Windows current-head ICE direct path and Relay recovery (2026-12-05)

## Scope and artifacts

This run tested ICE and path recovery on the Windows 10 VMware NAT guest (`192.168.196.130`) and Guangzhou VPS, using a fresh isolated `10.254.93.0/24` network. It used the exact current `origin/main` artifacts; neither endpoint built from source.

Source: `299b609ed48427c091463d3a6e31b1310af5d066`. Current-head CI run [47421251776](https://github.com/ilovn/mini-tunnel/actions/runs/47421251776) passed on Windows, Linux, macOS, Linux x86_64, Linux ARM64, and PostgreSQL. Release staging run [47423730487](https://github.com/ilovn/mini-tunnel/actions/runs/47423730487) completed all artifact jobs successfully; publishing was skipped because this was a branch dispatch. Archive checksums and GitHub Sigstore provenance were verified for the `main` ref and exact source commit.

| Artifact | SHA-256 |
| --- | --- |
| Windows x64 archive | `0d13f921e346a79737f4c4b24363e128610c1be12a2e3862f0fcb4fbca852f56` |
| Windows x64 executable | `026dc7c586c4f4aa208b854c400cc78fc1f25ae7c190c8fb23a22707c080e123` |
| Linux x86_64 archive | `f7060c8d97636f2e8176efaa0fefd8822c6c9a3670da4b64b5b36a8483129dd8` |
| Linux x86_64 executable | `534ddb6b3f4d6b52bcf570e6a2d3ada293828a578600e85b5944145a4c093db8` |
| Wintun x64 DLL 0.14.1 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

The Windows binary passed `--version` and `--help` smoke checks. Its hash and the Wintun DLL hash were checked again on the guest before enrollment.

## Underlay state

Windows exposed VMware VMnet1, VMware VMnet8, and physical `Ethernet0`; its default IPv4 route remained via `192.168.196.2`. No YunShu network adapter was present. `YunShuService` remained `Running / Automatic` and reported `NOT_STOPPABLE`; the service was not force-terminated. This confirms the YunShu data adapter was absent, but does not establish that the background service had exited.

## Results

- ICE nominated a direct peer path. The first checklist had four candidate pairs and nominated one; the peer then established authenticated `QUIC/UDP` with ICE consent. Initial authenticated health probes passed and the five-second probation completed.
- Direct-path quality then degraded. A later health snapshot recorded 8 successful probes and 6 misses; within about 3.1 seconds the peer switched from `QUIC/UDP` to authenticated `Relay/TLS` with `quality_threshold`. The direct interval was too short for a manual overlay ICMP sample, so this run proves direct ICE nomination and authenticated QUIC health traffic, but does not claim direct overlay ping performance or stable direct service.
- During the TLS Relay interval, overlay ICMP passed Windows→Guangzhou 5/5 and Guangzhou→Windows 10/10, both with 0% loss.
- The peers later passed UDP Relay health probation and promoted from `Relay/TLS` to `Relay/QUIC/UDP` with `healthy_udp_relay_probe`. While that path was selected, overlay ICMP passed 10/10 in each direction at 0% loss: Windows→Guangzhou averaged 13 ms and Guangzhou→Windows averaged 17.0 ms. The status sample reported both peers online, 0% path loss, and zero overlay drops or rejects. Relay metrics showed one paired UDP session, 586 forwarded datagrams, and zero UDP Relay drops.
- Later logs recorded another quality-degraded window on `Relay/QUIC/UDP` (279 successful health probes and 5 misses) and a direct recovery dial that exceeded its 12-second bound while retaining the active Relay path. The run ended before establishing a long-duration stability result.

This exact-head run verifies direct ICE nomination, authenticated direct QUIC health validation, automatic fallback to TCP Relay, and recovery to UDP Relay. The direct path degraded before manual overlay ping testing; a stable direct data-plane sample remains open. This is one Windows VMware NAT ↔ Guangzhou topology and does not complete the public NAT/QoS matrix or identify the cause of the direct-path loss.

## Cleanup

The isolated network and membership, Windows peer and scheduled tasks, Wintun adapter, overlay route, test root, and staging directories were removed. The temporary Guangzhou Coordinator, Relay, peer, route, systemd units and timer, listeners, state, and test credentials were removed. Windows retained its original default route and YunShu service state. Guangzhou retained default route `10.0.20.1`, production Coordinator PID `5656` on port `9998`, and production Relay PID `17770` on TCP `42001`, metrics `42002`, and UDP `42003`.

Sanitized logs and private cleanup evidence are retained under the ignored Harness task directory for `complex-14ed391227`.

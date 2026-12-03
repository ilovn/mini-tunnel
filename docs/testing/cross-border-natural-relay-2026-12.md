# Cross-border natural-path observation: Guangzhou–Hong Kong

Date: 2026-12-03 UTC  
Result: **direct-path probation failed naturally; TCP Relay fallback carried traffic; controlled impairment not run**

## Build and topology

Both Linux x86_64 endpoints ran the same prebuilt CI artifact from source commit `65152870f181e0d95b7b1fe820e8a88c32398009`, [CI run 47203232258](https://github.com/ilovn/mini-tunnel/actions/runs/47203232258). The archive and binary passed checksum and Sigstore provenance verification before transfer:

- Archive SHA-256: `9a82d5a387530093d8c493148e7d9ebbefa5da43443ab7314ec5fa326cdc5276`
- Binary SHA-256: `4e1a2b8ff0ef6cd8aafd53c5fdcd220dd0bd2877682a70caa0f538e36cb31421`

The endpoints were the Guangzhou and Hong Kong public VPSs. A temporary Coordinator and TCP Relay ran on Guangzhou, with isolated test ports, state directories, peer processes, and overlay `10.253.111.0/24`. The production Coordinator and Relay were not used by the test. The current source checkout later advanced to `49a98c5`; that change only hardens the deployment artifact downloader and does not alter the tested Rust runtime.

## Observations

Both peers nominated direct QUIC/UDP candidate pairs and initially passed authenticated health probes. During the 31-second health probation, the direct candidates exceeded the configured packet-loss threshold. Guangzhou recorded 18 successful and 16 missed probes; Hong Kong recorded 18 successful and 15 missed probes. Each rejected the direct candidate and retained the already-active authenticated `Relay/TLS` path. A later recovery attempt repeated the same natural probation failure.

No traffic shaping, packet loss, firewall block, or other QoS impairment was introduced. Since no stable direct baseline existed, proceeding to controlled impairment would not have tested the intended direct-to-relay transition.

On TCP Relay, the recorded bidirectional 60-packet sample and subsequent bidirectional 20-packet sample had 0% overlay packet loss. In the saved 20-packet sample, mean RTT was 324.881 ms Guangzhou→Hong Kong and 316.290 ms Hong Kong→Guangzhou. The Relay metrics sample recorded two active TCP connections, one active session, zero handshake failures, and zero handshake timeouts. The UDP Relay was not used. These results support TCP fallback continuity for this sample; they do not demonstrate a controlled UDP outage transition, recovery to direct UDP, or a cross-border direct-path success rate.

## Cleanup

Both temporary device memberships were revoked. After stopping the test Coordinator, `coordinator verify-state` reported one temporary network with zero members and zero invites. Temporary peer, Coordinator, Relay, cleanup-timer units, overlay routes, listeners, and host directories were removed on both VPSs. The exact test firewall chain did not exist. Guangzhou's pre-existing Coordinator (PID `5656`, loopback TCP 9998) and Relay (PID `17770`, TCP 42001, UDP 42003, loopback metrics 42002) remained active. The public default routes were left unchanged.

## Evidence and limits

The sanitized task-local evidence is under `.harness/tasks/complex-1837bded55/evidence/cross-border/`: bidirectional ping output, status snapshots, Relay metrics, and filtered path events. Secret invite and admin tokens were not included in the report and the temporary credential transfer files were removed after revocation.

This run is a single natural-path sample. The cross-border controlled QoS phase remains open and the overall public NAT/QoS matrix remains incomplete.

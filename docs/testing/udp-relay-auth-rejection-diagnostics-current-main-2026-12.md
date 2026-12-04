# UDP Relay authentication rejection diagnostics (`5f1bb03`)

**Date:** 2026-12-04 (Asia/Shanghai)  
**CI:** [run 47304668076](https://github.com/ilovn/mini-tunnel/actions/runs/47304668076)  
**Release staging:** [run 47305991039](https://github.com/ilovn/mini-tunnel/actions/runs/47305991039)  
**Result:** exact-head metrics classified authentication rejection causes; no rejection was observed during this run.

## Artifact and topology

The Linux x86_64 artifact was downloaded from the Release staging workflow, matched its SHA-256 sidecar, and passed GitHub attestation verification for source `5f1bb03301962edac630bf9749e97f2b5d69be0e`, `refs/heads/main`, and `.github/workflows/release.yml`. The archive SHA-256 was `4aa8ea0f67f0af1d23fd08ef9e4f78471e178a19983b5777eb4458d78d71cbae`; the packaged executable SHA-256 was `7b3884c02a4d4c0480b005f512bf7eb2f0c5f24c71f8ef2557e58e51c2db897b`. No endpoint was built from source and no GitHub Release was published.

Cat NAT (`172.16.11.231`) and Docker NAT (`10.126.126.110`) joined a fresh IPv4 overlay through temporary Coordinator and Relay listeners on Guangzhou. Both peers used ICE and authenticated UDP Relay; the temporary overlay was `10.253.63.0/24`. The new Prometheus counters split authentication rejections into four bounded reasons: `invalid_ticket`, `invalid_proof`, `stale_challenge`, and `replay_conflict`, while retaining the aggregate counter.

## Observed behavior

- Direct ICE did not nominate a pair. Each endpoint logged six failed candidate pairs, 48 checks sent, and zero peer checks received or responses. Both peers used authenticated `Relay/QUIC/UDP`. The run does not establish why direct checks failed.
- Cat→Docker and Docker→Cat overlay ping each passed 30/30 with 0% loss. Mean RTT was 28.692 ms and 28.598 ms respectively. Both final peer statuses were online over `Relay/QUIC/UDP`, with zero tunnel packets dropped or rejected.
- At final Relay sampling, one UDP session was active and 1,647 datagrams had been forwarded. The aggregate authentication rejection counter and all four reason counters were zero; session rejections, capacity rejections, and dropped datagrams were also zero.
- The prior run on source `64aebfa` had recorded 150 authentication rejections. This exact-head run did not reproduce them. It narrows the current observation but does not establish the previous counter's root cause or prove a fix; further sampling across transitions or longer sessions is still useful. No controlled QoS impairment or TCP fallback was attempted because this run focused on rejection diagnostics and had no direct baseline.

## Cleanup

The temporary network was deleted, removing both members and invalidating both invites. Temporary peer processes, TUNs, routes, timers, Coordinator/Relay services, credentials, and staged files were removed. Cat's default route remained via `172.16.16.172`; Docker retained EasyTier PID `175432`, `tun0=10.126.126.110/24`, and default route via `162.30.8.1`; Guangzhou retained production Coordinator PID `5656`, Relay PID `17770`, listeners `9998` and `42001`–`42003`, and default route via `10.0.20.1`.

Private endpoint logs, 30-packet ping output, final status, and Relay metrics are retained under `.harness/tasks/quick-a5f7a8050f/evidence/private/field-5f1bb03/`; credentials and private keys were removed from that directory.

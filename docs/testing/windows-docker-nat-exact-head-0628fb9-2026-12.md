# Exact-head Windows VMware NAT ↔ Docker NAT validation

**Date:** 2026-12-05 (Asia/Shanghai)  
**Source:** `0628fb93a6d43edeeadb769b5bff02001e44fe55`  
**Release staging:** [GitHub Actions run 47374199347](https://github.com/ilovn/mini-tunnel/actions/runs/47374199347)  
**Result:** Authenticated overlay traffic passed in both directions over the UDP Relay. Direct ICE did not nominate.

## Artifact provenance and topology

Both peers used prebuilt artifacts from the successful exact-head Release staging run; no endpoint was built from source. The Linux x86_64 archive SHA-256 was `498834d55b85c49623bed391004e1f2ab82931c4b1555290d44980e9aa9643c3`, and its executable SHA-256 was `9fc5a51bd8ddc3e3db17a8954db43be937c5fdb86b8090c84eec4d7a340f24d5`. The Windows executable SHA-256 was `e2235ece6596a5a82c104d76c004da482bbd1115a2ccf15c060d26ee77597a51`. Sidecar checks and GitHub artifact attestations were verified for the repository, source ref, and exact source digest before deployment. Wintun 0.14.1 was separately verified against its pinned archive hash.

A fresh isolated network (`10.253.92.0/24`) connected a Windows 10 VMware NAT guest (`192.168.196.130`, default gateway `192.168.196.2`) and Docker NAT peer (`10.126.126.110`, physical default route via `162.30.8.1`) through temporary Coordinator and Relay services on the Guangzhou VPS. The Docker host retained EasyTier on `tun0`; it was not stopped and neither endpoint's default route was changed.

## Data path and direct ICE

Both peers authenticated and joined. The Docker peer received `10.253.92.1`; Windows received `10.253.92.2`. Their settled status selected `Relay/QUIC/UDP`, with online peers, about 25–27 ms reported RTT and 0% peer-probe loss. The Relay reported one active UDP Relay session, 4,546 forwarded datagrams, and zero dropped, rate-limited, malformed, rejected, or send-error datagrams. No TCP Relay session was active during the stable sample.

Windows ICE diagnostics showed two local and two remote candidates, four candidate pairs, zero successful/nominated pairs, zero received peer checks/responses, and no ICE dispatch drops. Repeated authenticated direct recovery attempts also did not nominate. Thus, this topology demonstrates working overlay traffic through the UDP Relay and successful fallback, not direct peer-to-peer connectivity. The configured STUN observations were incomplete (one server responded); no NAT type is inferred.

## Bidirectional traffic sample

- Windows → Docker: 10/10 overlay pings, 0% loss; 21–24 ms, 22 ms average.
- Docker → Windows: 20/20 overlay pings, 0% loss; 25.826–30.027 ms, 27.324 ms average.
- Peer health metrics at the settled sample: 81 packets sent and 81 received, 25 ms maximum/current RTT metric, and 0% reported probe loss.

The first short sample during startup convergence was asymmetric; it is excluded from the settled figures above. This was a small functional sample, not a long-duration availability or congestion test. No induced packet loss, UDP outage, QoS impairment, restart, or TCP downgrade was tested in this run.

## Cleanup and limits

The Windows peer and scheduled cleanup tasks, Wintun adapter, test route, stage files, and test credentials were removed. Windows retained gateway `192.168.196.2`, `YunShuService` remained `Stopped / Automatic`, and SSH remained running. The Docker test peer, TUN, route, stage files, and watchdog were removed; EasyTier `tun0=10.126.126.110/24` and the default route via `162.30.8.1` remained. The Guangzhou temporary Coordinator/Relay units, timer, listeners, and files were removed. Production processes remained at their existing PIDs (`5656` Coordinator and `17770` Relay), production ports `9998` and `42001–42003` stayed open, and the default route via `10.0.20.1` remained.

This confirms a usable exact-head Windows-to-Docker overlay through authenticated UDP Relay on this topology. It does not establish direct ICE success, public independent NAT interoperability, TCP fallback behavior, or broad stability/QoS acceptance; the public NAT/QoS matrix remains incomplete.

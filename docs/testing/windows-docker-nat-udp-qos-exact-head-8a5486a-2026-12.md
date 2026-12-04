# Exact-head Windows VMware NAT ↔ Docker NAT UDP QoS fallback and recovery

**Date:** 2026-12-05 (Asia/Shanghai)
**Source:** `8a5486a61b7bf3bd7e181a960839f268d9ff8a19`
**Release staging:** [GitHub Actions run 47383329565](https://github.com/ilovn/mini-tunnel/actions/runs/47383329565)
**Result:** UDP Relay → TCP Relay fallback → UDP Relay recovery passed. Direct ICE did not nominate.

## Artifacts and topology

The Windows x64 and Linux x86_64 endpoints used prebuilt artifacts from the exact-head Release staging run; neither endpoint built from source. The Windows archive SHA-256 was `dc5661b03a87844fbbb63053d68b5b1f4b4863ecdd8cd2e8a138f1cb14934741`, and the executable SHA-256 was `d09896f419a5b46a2db49106b9e3c9024d91bf9af3ba677f1396d4e9dfeb0e6f`. The Linux x86_64 archive SHA-256 was `b5c3c7e559c368e97c65839eea6e7d4b47b280f9011172b0902fd622579d24e9`; its executable SHA-256 was `9fc5a51bd8ddc3e3db17a8954db43be937c5fdb86b8090c84eec4d7a340f24d5`. Checksums and GitHub artifact provenance were verified against the exact source commit. Wintun 0.14.1 was verified against pinned archive SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.

A fresh network `10.253.93.0/24` connected the Windows 10 VMware NAT guest (`192.168.196.130`, gateway `192.168.196.2`) and the Docker NAT peer (`10.126.126.110`, physical default route via `162.30.8.1`) through temporary Coordinator and Relay services on Guangzhou. The Docker peer retained EasyTier on `tun0`; it was not stopped. Neither endpoint's physical default route was changed. Test services used dedicated ports `46941`, `46943`, `46944`, and `46955`; the induced loss rule matched only the test UDP Relay port `46944`.

## Baseline and ICE result

Both peers authenticated and joined the fresh network. The settled path was `Relay/QUIC/UDP`; the Windows status reported online, 0% health-probe loss, and about 24 ms RTT. At baseline, the UDP Relay recorded one active UDP session and 2,309 forwarded datagrams, with zero drops, rate limits, or send errors.

Windows ICE reported two local and two remote candidates and four candidate pairs, with zero successful or nominated pairs and no received peer checks/responses. Direct recovery attempts also did not nominate. Therefore this run tests the relayed transport's QoS behavior; it does not demonstrate direct P2P connectivity.

Baseline overlay probes passed in both directions:

- Windows → Docker: 20/20 replies, 0% loss, 24 ms average.
- Docker → Windows: 20/20 replies, 0% loss, 29.692 ms average.

## Impairment, fallback, and recovery

Before enabling impairment, a 180-second systemd rollback timer and an independent 90-second rollback timer were verified active. A temporary nftables rule applied 35% random packet loss only to inbound UDP packets with destination port `46944` and outbound UDP packets with source port `46944`; the table policy remained `accept`. The rule counters recorded 64 inbound packets / 31,155 bytes and 25 outbound packets / 3,453 bytes at the captured sample. Both rollback jobs completed and the test table was absent afterwards.

Both peers moved from `Relay/QUIC/UDP` to authenticated `Relay/TLS` with reason `quality_threshold`. During fallback, the temporary TCP Relay showed two active connections and one active session. Overlay probes continued to pass:

- Windows → Docker: 10/10 replies, 0% loss, about 23 ms average.
- Docker → Windows: 10/10 replies, 0% loss, 27.916 ms average.

After automatic rollback removed the impairment, the UDP Relay passed authenticated health probation (`probation_ms=31000`). The Docker peer log recorded promotion from `Relay/TLS` to `Relay/QUIC/UDP` with reason `healthy_udp_relay_probe`. The Windows status also reported `Relay/QUIC/UDP`, online, 0% health-probe loss, and `healthy_udp_relay_probe` as its last switch reason.

Recovered overlay probes passed:

- Windows → Docker: 20/20 replies, 0% loss, 24 ms average.
- Docker → Windows: 20/20 replies, 0% loss, 30.161 ms average.

The final cumulative UDP Relay metrics were 4,281 forwarded datagrams, 137 dropped datagrams, zero rate-limited datagrams, and 32 send errors. These are whole-run counters, and the run did not isolate the cause of every cumulative drop or send error; they are reported as observed rather than attributed to the QoS rule.

## Cleanup and scope

Windows test tasks, peer files, routes, adapter, and temporary scripts were removed. Final checks showed zero test routes, gateway `192.168.196.2`, `YunShuService` `Stopped / Automatic`, and `sshd` running. Docker's peer, `tun1`, test route, watchdog, and test files were removed; `tun0=10.126.126.110/24` and the default route via `162.30.8.1` remained. Guangzhou's test network, nftables table, temporary units/timers, listeners, stage files, and credentials were removed. Production Coordinator PID `5656` and Relay PID `17770` remained listening on ports `9998` and `42001–42003`; the default route via `10.0.20.1` remained.

This confirms UDP Relay → TCP Relay fallback, traffic continuity during scoped UDP impairment, automatic rule rollback, and recovery to UDP Relay on this Windows VMware NAT ↔ Docker NAT topology. It does not establish direct P2P success, interoperability between independently reachable public NATs, restart recovery, or long-duration stability. The broader public NAT/QoS matrix remains incomplete.

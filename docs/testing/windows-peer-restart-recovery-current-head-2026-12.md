# Windows peer process restart recovery (2026-12-04)

## Scope

This run revalidated tunnel recovery after restarting only the Windows peer process. The Windows 10 VMware NAT guest (`192.168.196.130`) and Docker NAT host (`162.30.8.203`) joined a fresh isolated `10.253.94.0/24` network through temporary Coordinator and Relay listeners on the Guangzhou VPS. The Docker host's existing EasyTier process and the Windows host's YunShu service were left in place during the test. No host reboot, deliberate packet impairment, or source build on an endpoint was used.

The test checks process restart recovery over the authenticated relay. It does not establish direct peer-to-peer NAT traversal.

## Exact-head artifacts

- Source: [`9ec81d2c357c9b5201e8ae140a168c2c1beaf459`](https://github.com/ilovn/mini-tunnel/commit/9ec81d2c357c9b5201e8ae140a168c2c1beaf459).
- Exact-head CI run [`47393075208`](https://github.com/ilovn/mini-tunnel/actions/runs/47393075208) passed on Ubuntu, macOS, Windows, Linux x86_64, Linux ARM64, and PostgreSQL integration.
- Release staging run [`47394976994`](https://github.com/ilovn/mini-tunnel/actions/runs/47394976994) completed successfully; publishing was skipped. The Linux x86_64 and Windows x64 artifacts passed SHA-256 and Sigstore provenance verification against the exact source commit. The endpoints ran those prebuilt artifacts.
- Linux archive SHA-256: `406475834660b4c78aa6f9e0a17ee14c73e11ce0bf50d5fdc0548a3ab4554a28`.
- Windows archive SHA-256: `c50486e01ce3c9bbd2ccbd90da352424a364debec51298bda1effda80868696d`; executable SHA-256: `e3c856af221d4ad99bcf24cab7fb3fbdb0253f6d7cd4d866c783b5eac80c16ad`.
- Official Wintun 0.14.1 archive SHA-256 matched the repository pin `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`; the x64 DLL SHA-256 was `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.

## Result

Before the restart, both live peer statuses were online over `Relay/QUIC/UDP`; each direction passed 10/10 overlay pings. Windows device ID `3ad9d42f3041a009e813209bee7f2cac` had assigned address `10.253.94.2`. Docker used `10.253.94.1`.

At `18:29:56.918Z`, the Windows test process (PID `32068`) was stopped. A new process (PID `41672`) started at `18:29:57.366Z`. Windows status reported the same peer address online at `18:30:28.965Z`, about 31.6 seconds after process start. The first successful Windows-to-Docker echo sample after restart was at `18:30:35.595Z`, about 38.2 seconds after process start.

The Docker-to-Windows probe ran every 0.5 seconds across the restart. It received sequences 1–33 before the interruption, missed sequences 34–90 during the interruption, and then received sequence 91 onward. Four queued replies arrived together with elevated reported RTTs (about 1.9, 1.4, 0.9, and 0.4 seconds); subsequent samples returned to roughly 30 ms. Windows' separate single-echo sampling recorded three timeouts in the full sample, including the restart window and one short timeout after the peer first reported online. Later samples succeeded.

On reconnect, the live path moved from `Relay/QUIC/UDP` to authenticated `Relay/TLS` with `quality_threshold`. Both peer statuses stayed online with the same device identity and assigned IP. After recovery, the live status reported 0% probe loss and zero dropped or rejected overlay packets; Guangzhou Relay metrics showed one paired TCP session and zero handshake failures. A later direct UDP recovery probe timed out, so this run does not claim that the UDP path recovered.

## Cleanup and retained state

The temporary network was deleted with its members and one-time invitations. Windows peer/probe tasks, test routes, Wintun adapter, files, and temporary scripts were removed. Docker peer, TUN, route, watchdog, files, and listeners were removed. The Guangzhou test Coordinator, Relay, timer, state, and temporary files were removed.

Final checks confirmed:

- Windows default gateway remained `192.168.196.2` on `Ethernet0`; `sshd` remained running. YunShu was running before the test and was restored to `Running / Automatic` after cleanup; its route remained the Windows physical default route.
- Docker EasyTier PID `175432`, `tun0=10.126.126.110/24`, and default route via `162.30.8.1` remained intact.
- Guangzhou production Coordinator PID `5656` on loopback `9998`, Relay PID `17770` on TCP `42001`, metrics `42002`, UDP `42003`, and default route via `10.0.20.1` remained intact.
- Test ports, routes, temporary directories, peer processes, and cleanup timers were absent afterward.

This is one process-restart sample on this Windows VMware NAT ↔ Docker NAT topology. Recovery took about 32 seconds to return online and about 38 seconds to the first observed Windows-originated overlay echo. It demonstrates authenticated TCP Relay recovery; it is not a recovery-time SLA, a host-reboot test, a long-duration test, or evidence of direct P2P connectivity.

## Follow-up exact-head retest (`7ef5234`, 2026-12-04 UTC)

This follow-up was run because the previous capture ended before the UDP Relay health probation decision. It used a new isolated `10.253.95.0/24` network and the exact `7ef52349354466019bb9631ba1786c15c6ac8dc5` source artifacts, built by CI rather than on either endpoint.

- Exact-head CI run [`47400503739`](https://github.com/ilovn/mini-tunnel/actions/runs/47400503739) passed. Release staging run [`47403066672`](https://github.com/ilovn/mini-tunnel/actions/runs/47403066672) produced the endpoint artifacts; Linux x86_64 and Windows x64 SHA-256 checksums and Sigstore provenance were verified against the source commit. Linux executable SHA-256: `3bd2ea1751975717a57df5a1216b47002e33ff1b1eec0789868acea4527f06cd`; Windows executable SHA-256: `38d7000cc690057ece5299a43090e3f56e2377d6c6edef9c1ab6084fa80669e0`. Wintun 0.14.1 matched the pinned archive and DLL hashes.
- Before restart, the peers were online over authenticated `Relay/QUIC/UDP`; settled bidirectional pings passed 10/10 each way at about 27 ms. Only the Windows test process was restarted: PID `16476` stopped at `19:07:34.464Z`, and PID `48776` started at `19:07:35.000Z` (Windows local clock converted to UTC). The same Windows member/device ID `898348e74ffea9cf69dc6d459321b158` and `10.253.95.2` address returned online at `19:08:07.017Z`; first Windows-originated ping success after the restart was recorded at `19:08:06.403Z`.
- ICE direct candidate checks did not nominate a pair. The peer initially moved from `Relay/QUIC/UDP` to `Relay/TLS` for `quality_threshold`. At `19:09:58.595Z`, an authenticated `Relay/QUIC/UDP` candidate entered validation with 8 initial probes and a 31-second probation. Initial authenticated probes passed at `19:09:58.806Z`; probation passed at `19:10:29.807Z`; at `19:10:31.062Z`, the peer promoted from `Relay/TLS` to `Relay/QUIC/UDP` with reason `healthy_udp_relay_probe`. Final status on both endpoints showed online `Relay/QUIC/UDP`, 0% internal probe loss, and zero dropped or rejected overlay packets.
- The Windows echo sampler recorded 63 failed samples between restart and the first return to online, plus 7 timeouts during the following 42 seconds; successful samples in that latter interval continued near 23–24 ms. The external ICMP samplers had stopped before the UDP promotion, so this run confirms the authenticated path-health based promotion but does not claim post-promotion user-packet delivery or a long-term stability bound. Direct ICE/P2P connectivity remains unproven.
- Temporary Windows tasks, routes, test files, and helper scripts were removed. Docker peer, TUN, route, watchdog, and temporary files were removed; EasyTier PID `175432`, `tun0=10.126.126.110/24`, and default route via `162.30.8.1` remained intact. Guangzhou temporary services, timer, routes, and files were removed; production Coordinator PID `5656`, Relay PID `17770`, listeners, and default route via `10.0.20.1` remained intact. Windows gateway remained `192.168.196.2`; YunShu was `Running / Automatic` before and after cleanup, and SSH remained available.

The exact-head retest corrects the earlier run's limited observation: direct UDP recovery failed there, but authenticated UDP Relay recovery was only unobserved because its log capture ended during probation. This follow-up completed that probation and observed UDP Relay promotion. It remains a single process-restart sample on one Windows VMware NAT ↔ Docker NAT topology, not a recovery-time SLA or proof of direct P2P.

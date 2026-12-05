# ICE receiver startup race: Windows/Linux field retest (2026-12-05)

## Result

The fix passed an isolated Windows 10 to Linux mesh retest. Linux ran first as the non-elected receiver, before Windows started its mesh peer. Linux initially saw the Windows member without advertised candidates. After Windows started, both sides nominated a direct ICE path, Windows completed authenticated UDP probation, and the overlay carried IPv4 and IPv6 traffic in both directions.

This validates delayed membership/candidate startup in the tested Windows VMware NAT and Linux LAN topology. It does not establish independent public-NAT traversal or TCP/Relay fallback behavior.

## Source and artifacts

- Source: `f70e44d92f434be4650805c49f87db2f77747cc2`.
- Release staging run: [47493221150](https://github.com/ilovn/mini-tunnel/actions/runs/47493221150). Linux x86_64, Windows x64, and other staging jobs succeeded; GitHub Release publication was skipped on `main`.
- Cross-platform CI run: [47493102565](https://github.com/ilovn/mini-tunnel/actions/runs/47493102565) succeeded, including Windows Wintun and workspace tests.
- Linux x86_64 archive SHA-256: `8692809ae067be8f95a1a756eb0b103edfa3d20ac5bbcccb61f8f455b536f2e0`; executable SHA-256: `784f14ac91081b8056d522db7c64fd859c04adab419b450891efab92cf20e7e3`.
- Windows x64 archive SHA-256: `bcea02c1c5e425a2d0aa49bd090644030d28a8d69a3b9659b646e3d42d8ce3c4`; executable SHA-256: `fc8ede7ea917b3f66d76fca9782cc1ce58b25971d98beaf1f61f666de5c83a49`.
- Wintun 0.14.1 package SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`; x64 DLL SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.
- Archive sidecars and GitHub Sigstore attestations were verified for `ilovn/mini-tunnel`, `.github/workflows/release.yml`, `refs/heads/main`, and the exact source commit above. Neither endpoint built from source.

## Topology and observations

- Windows 10 x64 used its VMware NAT Ethernet interface; the other peer was Ubuntu x86_64 on the supplied NAT/LAN host. The Coordinator and a test-only STUN responder ran temporarily on Guangzhou over TLS. The test used a fresh `10.249.240.0/24` overlay.
- Both devices joined before peer startup. Linux's device ID sorted after Windows, so Linux was the non-elected receiver. Linux started first; before the Windows peer service ran, its log reported that the peer had no advertised candidate addresses. The Windows service later published signed ICE credentials and candidates, after which Linux logged a controlled ICE session reaching `Connected` and a nominated direct path.
- Both peers reported two successful STUN samples after the test-only Guangzhou responder was enabled. The first Linux start, using the configured external STUN server alone, had no response; that initial attempt was stopped and restarted with the temporary responder plus the configured server.
- Windows logged direct ICE nomination and `UDP candidate health validation passed` with `stage="probation_completed"`. It recorded **0** `unknown_ice_session` events. Linux's captured journal also contained **0** such events.
- Both status endpoints showed the peer online over `QUIC/UDP`, 0% probe loss, and zero packet drops/rejections. Windows→Linux IPv4 ping passed **40/40** and Linux→Windows passed **40/40**. IPv6 ping passed **5/5** in each direction. Observed RTT was about 1–2 ms.
- Linux logged one `quality_threshold` event shortly after nomination. Later status samples still showed an online `QUIC/UDP` path, and the subsequent bidirectional probes passed. No Relay endpoint was configured, so this run does not test reliable fallback.
- The selected path used candidates on a private `172.16.0.0/12` underlay shared by this test topology. This is a VMware/LAN NAT validation, not independent public-NAT acceptance. No artificial loss or QoS impairment was applied.

## Cleanup

- The temporary Coordinator network was deleted, removing both members and invalidating both invites. Temporary Coordinator and STUN services, certificates, state, binaries, and timers were removed from Guangzhou. Production Coordinator/Relay listeners and Guangzhou's default route remained unchanged.
- The Windows test service, state, Wintun interface, overlay routes, scheduled cleanup task, CA file, and staged binary were removed. `sshd` remained Running; `YunShuService` remained Stopped/Automatic; the default route remained Ethernet0 via `192.168.196.2`.
- The Linux peer, TUN interface, overlay routes, state, binary, and cleanup timer were removed. Its default route remained via `172.16.16.172`.

## Local quality gates

The Harness format, full workspace test, Clippy, and deploy Python gates passed. Local Rust tests were run with `RUST_TEST_THREADS=1` after default parallel runs intermittently hit `WouldBlock` in two pre-existing Coordinator state-file-lock tests; the serialized full suite passed, and the exact-head GitHub CI suite passed on Windows, macOS, and Linux.

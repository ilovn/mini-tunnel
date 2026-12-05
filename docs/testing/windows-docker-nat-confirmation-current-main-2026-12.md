# Windows VMware NAT ↔ Docker NAT confirmation (2026-12-05)

## Scope and artifacts

- Tested the Windows 10 VMware guest (`192.168.196.130`) against Docker NAT (`162.30.8.203`) on a fresh `10.253.96.0/24` network. Guangzhou (`193.112.165.176`) hosted temporary Coordinator and TCP/UDP Relay listeners on ports `47181`, `47183`, `47184`; production services and ports were not modified.
- Windows x64 and Linux x86_64 binaries came from Release staging run [47493221150](https://github.com/ilovn/mini-tunnel/actions/runs/47493221150), source `f70e44d92f434be4650805c49f87db2f77747cc2`. SHA-256 checks and GitHub Sigstore provenance verification passed. Windows archive SHA-256: `bcea02c1c5e425a2d0aa49bd090644030d28a8d69a3b9659b646e3d42d8ce3c4`; Windows executable SHA-256: `fc8ede7ea917b3f66d76fca9782cc1ce58b25971d98beaf1f61f666de5c83a49`; Linux executable SHA-256: `784f14ac91081b8056d522db7c64fd859c04adab419b450891efab92cf20e7e3`. Wintun DLL SHA-256 matched the pinned `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. Current `main` differed from the artifact source by documentation only; CI run [47498484878](https://github.com/ilovn/mini-tunnel/actions/runs/47498484878) passed on current `main`.
- Before the test, Windows `YunShuService` was already `Stopped` with `Automatic` start type; this run did not change it. Its default route was via `Ethernet0` / `192.168.196.2`. Docker EasyTier PID `175432`, `tun0`, and its physical default route remained active.

## Result

- Both peers joined the isolated network and reported the other peer online over `Relay/QUIC/UDP`. The tunnel created the Windows Wintun adapter and host route without changing the physical default route.
- Direct ICE checks timed out; neither endpoint nominated a direct peer path. Both stayed on authenticated UDP Relay. Relay metrics recorded one active UDP session and 1,752 forwarded datagrams. TCP Relay saw two accepted connections but forwarded zero bytes; this run did not validate TCP fallback.
- Overlay ping passed 20/20 in each direction. Windows reported average RTT `26 ms` (range `24–29 ms`); Docker reported average `26.8 ms` (range `25.6–29.2 ms`). Both status snapshots showed the peer online, `Relay/QUIC/UDP`, 0% internal probe loss, and zero dropped/rejected overlay packets.
- This verifies Windows TUN, route management, membership, and UDP Relay data transfer in this Windows VMware NAT ↔ Docker NAT setup. It does not verify direct NAT traversal, TCP fallback, or long-duration stability.

## Cleanup

- Deleted the temporary network and revoked both members. Removed both peers, the Windows Wintun adapter/route, Windows scheduled tasks and test files, Docker test route/process/files/watchdog, and Guangzhou temporary listeners/timer/credentials.
- Post-cleanup Windows checks: gateway remained `192.168.196.2` via `Ethernet0`; YunShu remained `Stopped` / `Automatic`; SSH remained running; test tasks, files, route, and adapter were absent.
- Docker retained EasyTier PID `175432`, `tun0`, and its default route via `162.30.8.1`. Guangzhou retained production Coordinator PID `5656`, Relay PID `17770`, ports `9998` and `42001–42003`, and default route via `10.0.20.1`. No temporary test listener, route, task, or directory remained.
- Private sanitized status and metric captures are retained under `.harness/tasks/complex-14ed391227/evidence/private/windows-confirm-20261205/`; temporary tokens and local staging files were deleted.

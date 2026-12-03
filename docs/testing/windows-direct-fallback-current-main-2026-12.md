# Windows exact-main UDP fallback and direct recovery

**Date:** 2026-12-04 (Asia/Shanghai)
**Source:** `c3185f9deb6fb4649c15469882b2958dc2e7a68f`
**Result:** Pass for the controlled Windows executable-scoped UDP block and recovery cycle.

## Artifacts and isolation

The Linux x86_64 and Windows x64 prebuilt artifacts from [GitHub staging run 47158726614](https://github.com/ilovn/mini-tunnel/actions/runs/47158726614) were checksum- and Sigstore-attestation-verified against the exact source commit. No machine built the application and no release was published. SHA-256 values:

- Linux binary: `8dfbc19a814a998e96ae0c2dc685b98aa3e5e6d4cf586af9bba6db31c15ef379`
- Windows executable: `a72d09a4b4684bfc3c62d3055631e818ae6ac72d965e09306e9389c8866f3921`
- Wintun x64 DLL: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`

The accepted test used a fresh `10.249.91.0/24` network and dedicated Coordinator, TCP Relay, peer UDP, and loopback metrics/status ports (`44971`, `44973`, `44975`, `44972`, `44980`). Relay UDP was bound to loopback port 0 and no UDP Relay endpoint was given to either peer. Guangzhou's exact-match 30-minute cleanup timer was active before Windows setup. Windows' SYSTEM cleanup task was then confirmed `Ready` with a future run time while its peer task was still `Ready` and no test adapter or route existed. Only after both rollback mechanisms were verified did either peer TUN start; the Windows UDP rules were added later and matched only the staged `mini-tunnel.exe` path and UDP protocol.

## Results

| Phase | Reported path | Guangzhou → Windows | Windows → Guangzhou | Other evidence |
| --- | --- | ---: | ---: | --- |
| Direct baseline | `QUIC/UDP` on both | 20/20, 0% loss | 20/20, 0% loss | Both peers online; Guangzhou collected samples successfully from both configured STUN servers. |
| Windows UDP blocked | `Relay/TLS` on both | 20/20, 0% loss | 20/20, 0% loss | Two firewall rules verified against the exact executable and UDP. Status counters showed no drops/rejections; Relay forwarded 39,486 bytes; UDP Relay sessions stayed at 0. |
| UDP rules removed | `QUIC/UDP` on both | 20/20, 0% loss | 20/20, 0% loss | Both recovered after authenticated direct probing (`healthy_direct_probe`); no drops/rejections. Relay active sessions drained to 0; cumulative forwarded bytes were 77,452. |

The recovery probe was scheduled after refreshed candidates and a retry cooldown; the agents stayed online over Relay/TLS while direct validation ran. No peer restart was needed to recover. A preceding trial was discarded because the Windows cleanup task had not yet been armed when the Guangzhou TUN started; that trial was cleaned, and the reported cycle used a new network and ports with both rollback mechanisms verified first.

## Cleanup and limits

Both device memberships were revoked and the Coordinator snapshot reported zero members and zero invites. The Windows UDP rules, scheduled tasks, peer process, overlay route, adapter, test root, and staging files were removed. Guangzhou test units, route, files, and staging files were removed. Post-cleanup checks found no test ports, units, route, rules, tasks, adapters, or directories.

Windows retained its default route through `Ethernet0` / `192.168.196.2`; `YunShuService` remained `Stopped / Automatic`. Guangzhou retained its default route through `eth0` / `10.0.20.1`. Its pre-existing production Relay remained PID 17770 on TCP 42001, loopback metrics 42002, and UDP 42003. Temporary credentials and device identifiers were removed from the local staging directory and remote hosts.

This run verifies the fallback and recovery cycle for an application-scoped UDP block on this Windows VM. It does not establish an independent public NAT sample because the VM's observed egress may share an upstream overlay with another provided VPS. It also does not measure random packet loss, validate QoS behavior, or replace broader Windows/network-provider coverage.

## Exact-HEAD Windows follow-up (`6336efb`, 2026-12-04)

- GitHub CI run `47181285917` passed for exact source `6336efb7d52e60e2d62bf39f078fa196c8fff1b0`, including the privileged Wintun packet round trip and native SCM lifecycle integration. The Release staging run `47183310007` also completed successfully; its publish job was skipped on `main`.
- The Windows x64 archive sidecar matched (`abfced72792d151b4033f4c93a7cc83552b2ec38939171e7a0729b0f361d5a06`), and `deploy/verify-peer-attestation.sh` accepted the provenance for `release.yml`, `refs/heads/main`, and the exact source SHA. The executable SHA-256 was `96673b809b5fed854e239155c63fb93d5880640b5a64216e66a621d3a08bf468`; Wintun 0.14.1 DLL SHA-256 was `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.
- On the Windows VM, PowerShell 5.1 parsed the task scripts and the exact-HEAD executable passed `--version` (`mini-tunnel 0.3.0`) and `--help`. This was a packaged-binary smoke check, not a tunnel test.
- A fresh field retest was attempted with a task-scoped Coordinator and TCP Relay, a 20-minute Guangzhou cleanup timer, and a Windows SYSTEM setup task. The setup rolled back before the Windows peer joined: the Coordinator snapshot contained only the Guangzhou member, and no Windows overlay path or packet sample was produced. The setup log was removed by cleanup, so the underlying join/setup failure is not attributed. This attempt is **inconclusive**, not a pass for the exact-HEAD field path.
- Cleanup verification found no task services, timer, ports, test routes, Windows firewall rules, scheduled tasks, adapter routes, or task directories. Guangzhou production Relay remained PID `17770` on TCP `42001`; Windows retained its default route through `192.168.196.2`, and `YunShuService` remained `Stopped / Automatic`.

The prior `c3185f9` field run above remains the accepted end-to-end Windows fallback/recovery sample. The `6336efb` follow-up establishes current-HEAD Windows build/runtime compatibility and CI coverage, but does not extend that field result to the new commit.

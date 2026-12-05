# UDP Relay expired-ticket refresh field validation (2026-12-05)

## Code and artifact provenance

- Code under test: [`0ccde2a`](https://github.com/ilovn/mini-tunnel/commit/0ccde2ae65164818a196b08f69fc5db127868640), pushed to `main`.
- Exact-head CI [run 47455093365](https://github.com/ilovn/mini-tunnel/actions/runs/47455093365) passed all six jobs, including the Windows, Linux, and macOS workspace checks, PostgreSQL integration, and Linux release artifacts.
- Windows x64 and Linux x86_64 artifacts came from [release staging run 47455544847](https://github.com/ilovn/mini-tunnel/actions/runs/47455544847). All build jobs passed; the GitHub release publish job was skipped because this was a branch staging run.
- SHA-256: Windows ZIP `da83406061bebb7b756d056e2794d568e3d2bb8f6a28fd64c93d7664389ed929`; Windows executable `d6eaa37968f6f42c920657e859404fed7c3f1da4415acc4af89816f9e8873acf`; Linux x86_64 archive `c8f28940a4c7933b6e0d31b7854ab9c98198417541c36e67186616116f2be227`; Linux executable `fda9aa407f7e7c4f217df952a8669af558a7c7ba74c228b39003cc7133ee8382`.
- `gh attestation verify` accepted the Windows archive from `.github/workflows/release.yml` and Linux archive from `.github/workflows/ci.yml`, both for `refs/heads/main` and exact source digest `0ccde2ae65164818a196b08f69fc5db127868640`. Wintun 0.14.1 matched its pinned DLL hash `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. No endpoint was built from source.

## Test setup and result

- Windows 10 x64 guest `192.168.196.130` (VMware NAT) and Guangzhou used a fresh `10.254.102.0/24` overlay. Temporary Coordinator, Relay, and UDP Relay listeners used ports `44601`–`44604`; metrics used loopback port `44602`. The production services were left running on their existing ports.
- YunShu remained stopped throughout this run. Windows kept default gateway `192.168.196.2`; Guangzhou kept default route via `10.0.20.1`.
- The Windows peer was started before the Guangzhou peer. Its first installer status wait expired while the second peer was not yet online; the pre-armed SYSTEM cleanup task remained Ready. After the Guangzhou peer started, mesh membership retried and both peers paired on authenticated `Relay/QUIC/UDP`.
- Relay metrics at the settled sample showed one paired UDP session, 1,386 forwarded datagrams, one expired-ticket rejection, zero invalid-payload/signature rejections, and two dropped packets total. Both endpoint status snapshots showed online on `Relay/QUIC/UDP`, 0% probe loss, and zero overlay packet drops/rejections. The single expired rejection followed by a healthy UDP Relay session is consistent with the new explicit expiration response and one-time Coordinator ticket refresh; the local server/client regression tests independently exercise that response and refresh branch.
- Windows→Guangzhou overlay ping passed 10/10 with 0% loss and 14.3 ms average RTT. Guangzhou→Windows passed 10/10 with 0% loss and 15.575 ms average RTT.

## Cleanup and limits

- Windows peer, Wintun adapter, overlay route/address, scheduled tasks, downloaded staging files, and test directory were removed. Final checks found zero test tasks, routes, addresses, adapters, and mini-tunnel processes. YunShu remained `Stopped / Automatic`; the default gateway remained unchanged.
- Temporary Guangzhou Coordinator/Relay/peer units, timer, ports, network membership, route, binaries, and credential files were removed. No test unit, listener, route, or temporary file remained. Production Coordinator PID `5656`, Relay PID `17770`, ports `9998` and `42001`–`42003`, and default route remained intact.
- This run confirms that the expired-ticket response plus one-time refresh can recover the UDP Relay path on this Windows VMware NAT ↔ Guangzhou topology. ICE did not nominate a direct pair, and the run does not establish direct P2P, TCP Relay selection, induced QoS behavior, or long-duration stability.
- Private sanitized test evidence and scripts are retained under `.harness/tasks/bugfix-7a521e0bab/evidence/private/field-0ccde2a/`; tokens, private keys, and raw credentials are not committed.

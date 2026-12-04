# Windows VMware NAT ↔ Docker NAT TCP Relay fallback

**Date:** 2026-12-04 (Asia/Shanghai)  
**Source:** `2b9dc20f918e185f8763c6955e5cf72d97f28b04`  
**Release staging:** [run 47299170948](https://github.com/ilovn/mini-tunnel/actions/runs/47299170948)  
**CI:** [run 47297292737](https://github.com/ilovn/mini-tunnel/actions/runs/47297292737)  
**Result:** direct ICE was unavailable in this run; authenticated TCP Relay carried bidirectional traffic for the test interval.

## Verified artifacts and isolated setup

The Linux x86_64 archive and Windows x86_64 archive passed SHA-256 sidecar and GitHub attestation verification for the exact source commit above, `refs/heads/main`, and the Release workflow. Archive hashes were Linux `494c6bb67e550d5de3f23ec95e3740b7657d2cd57c4ebd1cbf1fc4e6eaa95040` and Windows `7f5b2e7edc2d69b950651c211b3a1d9ad16614c21b35d00c0b931922b7b18a13`; the packaged executable hashes were Linux `86d0e6583df2f448b7842bad4db394e8f87678560efc139de4a3c83ac3073072` and Windows `a8f1f1350541205cc92eb2f87985e29c8f5f692872ffb5ced0e98fe34ff4092d`. Wintun 0.14.1 matched its pinned SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. No endpoint was built from source, and the Release publish job was skipped.

The temporary network was `10.253.62.0/24` with Docker `.1` and Windows `.2`. A temporary Guangzhou Coordinator and TCP Relay used isolated high ports; the peer clients were configured with TCP Relay only, so successful fallback could not be mistaken for UDP Relay. The Windows guest's YunShu service remained stopped for the test.

## ICE and TCP Relay evidence

- Windows received responses from both configured domestic STUN servers and classified that sample as `ConsistentSample`. Docker received no response from its two configured STUN servers during initial gathering; subsequent attempts were intermittent. This is a per-run observation and does not classify either NAT.
- ICE did not nominate a direct candidate. Both endpoints logged failed candidate pairs with zero received peer checks/responses; the final Windows and Docker summaries each had four pairs, 32 checks sent, and zero peer checks received. Both selected authenticated `Relay/TLS`. This run does not locate where the direct UDP packets were filtered.
- Each direction passed a 60-packet, one-per-second overlay ping: Windows→Docker 60/60, 0% loss, 20 ms average (19–32 ms); Docker→Windows 60/60, 0% loss, 24.685 ms average (23.381–28.652 ms). Final peer status on both endpoints reported online `Relay/TLS`, 140 packets sent/received, 0% measured loss, and zero drops/rejections.
- The Guangzhou Relay reported two active TCP connections, one paired session, 262,440 forwarded bytes, zero pairing timeouts, zero handshake failures, and zero ticket/identity/protocol rejections or client disconnects. Direct recovery attempts timed out while `Relay/TLS` remained active and healthy; the path was not promoted to direct UDP. Because no direct baseline existed, no impairment was applied.

## Cleanup

The Windows cleanup task and peer task were run and removed, along with the test route, TUN adapter, state, stage directory, and files. Windows retained its default gateway via `192.168.196.2`, YunShu `Stopped / Automatic`, and `sshd` running. Docker's test process, `tun1`, route, state, and staging directory were removed; EasyTier PID `175432`, `tun0`, and default route via `162.30.8.1` remained. Guangzhou temporary Coordinator/Relay services, timer, files, and ports were removed; production Coordinator PID `5656`, Relay PID `17770`, listeners `9998` and `42001`–`42003`, and default route via `10.0.20.1` remained.

Raw endpoint logs, final status, Relay metrics/journal, and ping output are kept privately under `.harness/tasks/complex-8164eba799/evidence/private/win-docker-2b9dc20/`. The result validates TCP Relay service for this Windows↔Docker topology, not direct P2P, recovery to UDP, or natural QoS degradation.

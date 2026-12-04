# Windows VMware NAT to Docker NAT dynamic-route fix validation

**Date:** 2026-12-04 (Asia/Shanghai)  
**Source:** `f7a3bc6b21e839d87b43795d8726389268785e15`  
**CI:** [run 47285774447](https://github.com/ilovn/mini-tunnel/actions/runs/47285774447)  
**Release staging:** [run 47285857511](https://github.com/ilovn/mini-tunnel/actions/runs/47285857511)  
**Result:** IPv4-only dynamic-peer routing and UDP Relay traffic passed; direct P2P remains unverified on this topology.

## Exact-head artifacts and isolation

The Linux x86_64 archive from CI and Windows x64 archive from Release staging both matched their SHA-256 sidecars and passed GitHub Sigstore provenance verification for the exact source commit above. The publish job was skipped because this was a `main` staging run. The endpoint hashes were Linux `86d0e6583df2f448b7842bad4db394e8f87678560efc139de4a3c83ac3073072` and Windows `c94931c5e3279a851b0c06b0158198b6bde57e657fba78e3e07f7a924eccec69`. Wintun 0.14.1 matched SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. Neither endpoint was built from source.

An isolated two-member network used temporary Guangzhou Coordinator/Relay ports `46861`, `46863`, `46864`, and loopback metrics port `46865`, with overlay `10.253.53.0/24`. Windows used `10.253.53.2` on VMware NAT with `YunShuService` stopped. Docker NAT used `10.253.53.1`; its TUN was IPv4-only because IPv6 is disabled on that container interface. Existing Docker EasyTier remained running on `tun0`.

## Dynamic peer route and data path

- The Docker peer received the Windows dynamic mesh update and retained the channel. Its peer log contains no `could not add IPv6 route for dynamic mesh peer` failure. Windows also created Wintun `mtun25692` and installed the route to `10.253.53.1/32`.
- ICE did not nominate a direct candidate: Docker reported four candidate pairs failed, none succeeded, with 32 connectivity checks sent and zero peer checks received. The active path on both endpoint status listeners was `Relay/QUIC/UDP`, so this run does not prove direct peer-to-peer connectivity.
- The UDP Relay reported one active session, 919 forwarded datagrams, and zero dropped, rejected, or rate-limited datagrams in the captured metrics. A short TCP Relay attempt ended after 68 ms with 1,401 bytes forwarded; the selected path and successful probes were the UDP Relay path.
- Docker→Windows overlay ping passed 10/10 with 0% loss and 27.453 ms average RTT. Windows→Docker passed 10/10 with 0% loss and 26 ms average RTT. Both status listeners reported 20 packets sent, 20 received, zero dropped, and zero rejected. This is a short functional sample, not a long-duration stability or QoS test.
- No packet impairment was applied because the pair had no direct baseline.

## CI and cleanup

Both exact-head workflows completed successfully. CI passed Ubuntu, macOS, and Windows verification, including the Windows Wintun packet round trip; Linux x86_64/ARM64 builds and the real PostgreSQL integration also passed. Release staging built the desktop and Linux targets; publication was skipped. The local Harness gates had passed before the code commit was pushed.

Cleanup removed both test peers, the Windows scheduled tasks, Wintun adapter, overlay routes, the Docker TUN and route, temporary credentials and files, and the temporary Coordinator/Relay plus timer. Windows kept its default gateway via `192.168.196.2`, `YunShuService` stayed `Stopped / Automatic`, and `sshd` remained running. Docker kept its default route via `162.30.8.1` and EasyTier PID `175432`. Guangzhou kept its default route via `10.0.20.1` and production listeners on `9998`, `42001`, `42002`, and `42003`; the temporary ports and units were absent after cleanup.

This validates the IPv4-only dynamic-peer route fix and a working UDP Relay fallback on the Windows↔Docker pair. It does not satisfy independent-NAT direct ICE acceptance. The private raw evidence is retained under `.harness/tasks/complex-8164eba799/evidence/private/rerun-f7a3bc6/`.

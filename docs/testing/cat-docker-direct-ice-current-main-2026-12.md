# Cat NAT to Docker NAT current-main direct ICE diagnostics

**Date:** 2026-12-04 (Asia/Shanghai)  
**Source code:** `f7a3bc6b21e839d87b43795d8726389268785e15` (current `main` at the time of the test contained only a later documentation commit)  
**CI:** [run 47285774447](https://github.com/ilovn/mini-tunnel/actions/runs/47285774447)  
**Release staging:** [run 47285857511](https://github.com/ilovn/mini-tunnel/actions/runs/47285857511)  
**Result:** UDP Relay carried traffic; direct ICE did not receive peer checks at either endpoint.

## Exact-head artifacts and topology

The Linux x86_64 artifact was built by CI from the source commit above. Its SHA-256 sidecar and GitHub Sigstore provenance passed verification; archive SHA-256 was `86d0e6583df2f448b7842bad4db394e8f87678560efc139de4a3c83ac3073072`. No endpoint was built from source. Both endpoints joined a fresh two-member overlay, Cat NAT at `10.253.54.1` and Docker NAT at `10.253.54.2`, using a temporary Guangzhou Coordinator and UDP/TCP Relay.

Coordinator candidate state observed Cat at `172.16.11.231:46876` and `163.125.130.90:3357`. Docker's candidate at the end of capture was `162.30.8.203:46877` and `59.50.85.33:57811`. Cat queried two STUN servers successfully and reported `ConsistentSample`; Docker queried two but received a response from only one and reported `SingleDestination`. During the run Docker logged two `nat_mapping_changed` updates; its advertised public port changed. These observations do not classify either NAT.

## Direct ICE packet evidence and fallback

- Both endpoints repeatedly failed their ICE checklists. With both public candidates available, each side reported four candidate pairs, zero succeeding, zero received peer checks, and no nomination. When Docker's STUN refresh timed out, Cat had only two candidate pairs; both also failed with zero peer checks received. There were no ICE dispatch drops, receive errors, or queue-full drops reported by either peer.
- A 120-second Cat interface capture saw 32 UDP checks sent to Docker's then-advertised public port `59.50.85.33:16550`, 16 to a previously observed `:4168` candidate, and 48 to Docker's host candidate `162.30.8.203:46877`. It saw zero inbound UDP packets from Docker's public address to Cat's peer port `46876`.
- The Docker interface capture recorded 384 STUN-format check datagrams to Cat's public candidate `163.125.130.90:3357` and 384 to Cat's host candidate `172.16.11.231:46876`. It recorded no inbound peer checks to Docker's peer port `46877`. Neither capture dropped packets in the capture process.
- Both peers selected `Relay/QUIC/UDP`. Cat→Docker and Docker→Cat overlay pings each passed 10/10 with 0% loss (26.595 ms and 24.302 ms average). Both status listeners reported 20 packets sent/received and zero dropped/rejected. UDP Relay metrics showed one active session, 3,731 forwarded datagrams, and zero dropped, rejected, or rate-limited datagrams.
- No impairment was applied because a direct baseline was unavailable. The captures show checks leaving each host and not arriving at the other peer interface; they do not identify whether an upstream NAT, firewall, or provider network dropped them. Docker's changing STUN mapping and missing second STUN response are relevant observations, not a proven root cause.

## Cleanup

The temporary Cat and Docker peers, test TUNs, overlay routes, capture processes/files on the endpoints, credentials, state, Coordinator/Relay units, and timers were removed. Cat retained its default route via `172.16.16.172`. Docker retained its default route via `162.30.8.1`, EasyTier PID `175432`, and `tun0`; test `tun1` and routes were absent. Guangzhou retained default via `10.0.20.1` and production listeners `9998`, `42001`, `42002`, and `42003`; temporary listeners and units were absent.

Raw peer logs, status JSON, Relay metrics/journal, and the filtered endpoint captures are retained privately under `.harness/tasks/complex-8164eba799/evidence/private/cat-docker-f7a3bc6/`. These packet captures include temporary test traffic and are not committed.

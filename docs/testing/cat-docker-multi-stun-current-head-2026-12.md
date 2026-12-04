# Cat NAT to Docker NAT multi-STUN current-head retest

**Date:** 2026-12-04 (Asia/Shanghai)  
**Source:** `18363ff1d5c26de99447fc12a6c1bec9eac1d28d`  
**Release staging:** [run 47293499216](https://github.com/ilovn/mini-tunnel/actions/runs/47293499216)  
**Result:** direct ICE did not nominate; authenticated UDP Relay passed bidirectional traffic.

## Artifacts and setup

The Linux x86_64 archive was produced by the release staging workflow, verified with its SHA-256 and GitHub artifact attestation for repository `ilovn/mini-tunnel`, `refs/heads/main`, and the exact source above. The binary SHA-256 was `86d0e6583df2f448b7842bad4db394e8f87678560efc139de4a3c83ac3073072`. No endpoint was built locally. The isolated test overlay was `10.253.61.0/24` (Cat `.1`, Docker `.2`), with temporary Coordinator, Relay, and metrics listeners on Guangzhou.

## STUN and ICE observations

Cat's peer socket mapped to `163.125.130.90:3121` from both responding STUN servers. Docker's mappings differed by server: `111.206.174.2` reported `59.50.85.33:7149`, `111.206.174.3` reported `59.50.85.36:49357`, and `106.12.251.193` reported `59.50.85.36:49358`. Other probes timed out intermittently. These observations do not establish a NAT classification.

Both peers used three STUN destinations where responsive, advertised up to eight candidate pairs, and failed all 8/8 ICE pairs. Each peer sent 64 connectivity checks, received zero peer checks, and nominated no direct path. Cat's 180-second interface capture recorded 1,084 packets (1,108 matched by the capture filter; zero kernel drops), including outbound checks to Docker's host and public candidates, with no incoming peer checks. Docker's 90-second AF_PACKET capture recorded 1,822 UDP frames, including 192 checks to each of Cat's public and host candidates; no incoming peer ICE checks reached the peer interface. The host-edge captures do not identify whether NAT filtering, a firewall, or provider network handling dropped the packets.

## Relay result

Both peers selected authenticated `Relay/QUIC/UDP`. Overlay ping passed 10/10 in each direction (0% loss; averages 27.197 ms Cat→Docker and 27.794 ms Docker→Cat). Final status on each peer showed 20 sent and 20 received, with zero dropped or rejected packets. Relay metrics showed one active UDP session, 3,973 forwarded datagrams, and zero drops, authentication rejections, session rejections, or rate-limit drops. A brief separate TCP Relay startup forwarded 1,401 bytes; it did not establish an active TCP session. No UDP impairment/recovery test was run because direct connectivity was unavailable.

## Cleanup and limits

Temporary peers, services, TUNs, routes, timers, and test files were removed. Cat retained its default route via `172.16.16.172`; Docker retained its default route via `162.30.8.1`, EasyTier PID `175432`, and `tun0`; Guangzhou retained default via `10.0.20.1` and production Coordinator/Relay. The run confirms working UDP Relay fallback in this topology, but does not meet independent-NAT direct P2P acceptance or establish which network device filtered direct ICE.

Raw logs, status, metrics, and captures are retained privately under `.harness/tasks/complex-8164eba799/evidence/private/cat-docker-18363ff/`; they are not committed.

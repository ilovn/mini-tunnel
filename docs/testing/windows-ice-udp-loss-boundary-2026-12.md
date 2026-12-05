# Windows-to-Guangzhou ICE UDP loss boundary (2026-12-05)

## Result

The Windows peer emitted ICE UDP checks from its NIC, but no matching inbound check reached the Guangzhou VPS network interface or the peer's UDP socket during the synchronized capture windows. Guangzhou emitted its own checks, while Windows recorded no reverse ICE packet. The first observed loss boundary is therefore between the Windows NIC and Guangzhou `eth0`; these endpoint captures cannot distinguish Windows-side NAT/egress policy, an intermediate network, or the Guangzhou cloud perimeter before packets reach the guest.

This run does not establish a product defect or a direct-connect fix. The endpoints continued using authenticated UDP Relay. Direct P2P acceptance still requires a nominated UDP pair and bidirectional overlay traffic.

## Setup and candidates

- Windows 10 VMware NAT guest: `192.168.196.130`, default gateway `192.168.196.2`.
- Guangzhou VPS guest interface: `10.0.20.5`, default route via `10.0.20.1`.
- A fresh isolated network and temporary Coordinator/Relay services were used. Both endpoints ran attested, prebuilt binaries; no endpoint build was performed.
- Guangzhou advertised host `10.0.20.5:58520` and server-reflexive `193.112.165.176:58520` candidates.
- Windows advertised host `192.168.196.130:55908` and server-reflexive `38.150.12.103:7293` candidates.
- Windows status remained on `Relay/QUIC/UDP`; Guangzhou ICE summaries showed 4 candidate pairs and 32 checks sent, with no peer checks delivered to the session and no nominated pair.

## Packet evidence

- Windows `pktmon` captured outbound UDP packets from `192.168.196.130:55908` to both Guangzhou candidate addresses at port `58520`. A 12-second filtered capture reported 432 component packet records matching the direct candidate flow; pktmon records packets at multiple stack components, so this is not a count of unique datagrams.
- In synchronized 20- and 12-second captures, Guangzhou `tcpdump` on `any` for UDP port `58520` showed only Guangzhou-originated probes leaving `eth0`. It showed no Windows-originated ingress to the candidate socket.
- A second Windows capture filtered on UDP port `58520` showed the outgoing checks and no reverse packet from Guangzhou during that window.
- Guangzhou's aggregate ICE socket counters recorded STUN traffic, but no datagram was delivered to the active peer ICE session. The captures distinguish the absent peer traffic from local socket demultiplexing: it was not observed entering the guest on the candidate port.
- A separate controlled high-port UDP echo probe earlier in the same task succeeded 3/3 in each direction. That proves one Windows-to-Guangzhou UDP flow worked; it does not validate this ICE candidate mapping. The candidates' server-reflexive mappings also differed between the two endpoints, and NAT mappings can depend on the destination.

## Interpretation and follow-up

The evidence localizes this attempt's loss to the network path before the Guangzhou guest interface. It does not identify which upstream device discarded the checks. A cloud security-group/edge-flow log for UDP destination `58520`, or a capture on the Windows VMware NAT gateway/upstream egress, is needed to distinguish the perimeter from an intermediate/NAT mapping issue. The successful echo probe means this result should not be generalized to all UDP traffic or all destinations.

No code change was justified by this run: Windows emitted candidate checks, and Guangzhou did not receive them for demultiplexing. Keep direct ICE acceptance open until the above path is observable or a second independent NAT topology successfully nominates and carries bidirectional overlay traffic.

## Cleanup verification

- Windows test task/process, Wintun address and routes, app-scoped firewall rule, staging files, binaries, and temporary credentials were removed by the guarded cleanup task.
- Windows default route remained `Ethernet0 → 192.168.196.2`; YunShu remained `Stopped` (its baseline state before this run and the user's requested state); `sshd` remained `Running`.
- Guangzhou temporary peer, Coordinator, Relay, captures, route, staging files, and credentials were removed. The default route remained `eth0 → 10.0.20.1`.
- Existing Guangzhou EasyTier, gost, Caddy, and production mini-tunnel processes remained running after cleanup.
- No firewall policy or existing route was changed. Raw candidate state was kept in ignored task evidence only and removed after extracting the sanitized candidate summary.

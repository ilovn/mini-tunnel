# Docker NAT underlay direct, fallback, and recovery validation

Date: 2026-12-04  
Source: `1e88ec5e076d34b4379593f768cee4a14b90b750`  
Artifact: Linux x86_64 from [successful exact-main CI run 47213917138](https://github.com/ilovn/mini-tunnel/actions/runs/47213917138)  
Archive SHA-256: `6b1b968852ff6f99d65463a384cea73f1f4475d203e6db3e7312eb39fb47a996`  
Binary SHA-256: `afe46b06ebf4e2e614773dd1f8dd7851adcd67732f26925318653a4e8418cc00`  
Sigstore provenance: verified before transfer; matching archive hashes were confirmed on both endpoints.

## Topology and isolation

The test paired the Guangzhou VPS with the Docker NAT container `10.126.126.110`. The container ran Ubuntu 22.04 x86_64, had `/dev/net/tun` and network administration capability, and was managed by PM2. The peer explicitly bound to the container's physical `eth0` address (`162.30.8.203`) while Guangzhou bound to its physical `eth0` address (`10.0.20.5`). Route lookups and a packet capture on Guangzhou `eth0` confirmed the peer UDP traffic used the underlay. EasyTier was never stopped or changed.

The test used a temporary Coordinator, TCP Relay, and isolated `10.253.222.0/24` overlay on task-specific ports. Guangzhou's existing production Coordinator and Relay were not used for the temporary overlay. An automatic cleanup timer was armed before the test; an exact-tuple rollback timer was armed before installing UDP impairment rules.

## Results

| Phase | Active path | Guangzhou → Docker | Docker → Guangzhou | Other evidence |
|---|---|---:|---:|---|
| Direct baseline | QUIC/UDP | 20/20, 0% loss, mean 14.942 ms | 20/20, 0% loss, mean 14.950 ms | Status showed healthy direct probe, 0% probe loss, zero drops/rejections |
| Exact candidate UDP tuple blocked | Relay/TLS | 20/20, 0% loss, mean 29.669 ms | 20/20, 0% loss, mean 20.751 ms | Both peers switched on `quality_threshold`; Relay had 2 active connections, 1 active session, 0 handshake failures/timeouts |
| UDP rules removed | QUIC/UDP after probation | 20/20, 0% loss, mean 14.914 ms | 20/20, 0% loss, mean 14.862 ms | Both statuses reported `healthy_direct_probe`, about 14 ms RTT, 0% loss, zero drops/rejections; Relay sessions drained to zero |

During impairment, the exact inbound/outbound rule counters recorded 17 inbound packets / 1,429 bytes and 1 outbound packet / 99 bytes. Rules matched only the selected candidate tuple and were removed after fallback verification. The observed fallback pings establish data-plane continuity for this test interval; they are not a measurement of natural Internet packet loss.

One Docker STUN observation reported varying server-reflexive mappings while the Guangzhou sample was consistent. STUN observations alone do not establish a NAT type or a general interoperability property. This run establishes one domestic Docker/container underlay path and controlled direct → TCP Relay → direct recovery on that topology. It does not complete an independent ISP matrix or broad QoS characterization.

## Cleanup and preservation

The temporary Coordinator network was deleted, removing both test members and invalidating both invitations. Both peer processes, temporary services, listeners, routes, firewall rules, cleanup timers, and remote task directories were removed. No test routes or listeners remained on either host.

Guangzhou production Coordinator PID `5656` and Relay PID `17770` remained running; its default route remained via `10.0.20.1`. On the Docker NAT container, EasyTier remained online under PM2 with autorestart enabled, and the default route remained via `162.30.8.1`. No persistent firewall or route changes were left behind.

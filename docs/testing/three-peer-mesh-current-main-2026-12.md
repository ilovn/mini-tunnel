# Three-peer mesh validation on current main

Date: 2026-12-01 (China Standard Time)

Source commit: `92a5fa28ba7d8513852806e7f7c42ab0a9d362e9`

Release staging: [GitHub Actions run 46476109084](https://github.com/ilovn/mini-tunnel/actions/runs/46476109084)

## Artifact provenance

All three peers used the same prebuilt Linux x86_64 release artifact. Its SHA-256 and Sigstore provenance passed for repository `ilovn/mini-tunnel`, workflow `.github/workflows/release.yml`, branch `refs/heads/main`, and the exact source commit above. No endpoint built from source; the Release publish job was skipped.

| Artifact | SHA-256 |
| --- | --- |
| Linux x86_64 archive | `7937ac1c476d34d1bbb4873af75e345ff0b001439c782a6a6e51fb1b51e997d6` |
| Extracted Linux executable | `7937ac1c476d34d1bbb4873af75e345ff0b001439c782a6a6e51fb1b51e997d6` |

## Topology and results

A temporary TLS Coordinator and TCP Relay ran on the Guangzhou VPS. The isolated overlay assigned Guangzhou `.1`, NAT-A `.2`, and NAT-B `.3` in `10.247.132.0/24`. NAT-A and NAT-B both used the private `172.16.0.0/12` underlay through their `ens33` interfaces; they are not independent public NAT samples.

Each directed pair passed 20/20 overlay pings with 0% packet loss:

| Pair | Selected path | RTT, direction 1 | RTT, direction 2 |
| --- | --- | ---: | ---: |
| Guangzhou ↔ NAT-A | Relay/TLS | 13.307 ms | 13.405 ms |
| Guangzhou ↔ NAT-B | QUIC/UDP | 9.850 ms | 9.974 ms |
| NAT-A ↔ NAT-B | QUIC/UDP over shared private underlay | 1.030 ms | 1.099 ms |

All peers reported their other two members online. The final status snapshots showed zero health-probe loss and zero dropped or rejected overlay packets. This confirms three-member mesh routing across mixed direct and Relay paths on these endpoints. The NAT-A↔NAT-B direct path was on their shared private underlay, so it does not demonstrate traversal between independent public NATs. No impairment was applied in this run.

## Cleanup and limits

The temporary network was deleted and its memberships invalidated. Test peers, TUNs, routes, ports, services, timers, credentials, and remote task directories were removed. Both NAT endpoints retained their original default route through `172.16.16.172`. Guangzhou retained its original default route through `10.0.20.1`, production Coordinator, and production Relay listeners. The wider public-NAT/QoS matrix remains incomplete.

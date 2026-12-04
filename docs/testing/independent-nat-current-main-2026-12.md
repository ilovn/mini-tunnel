# Independent Windows and Docker NAT follow-up (`4bc5cdc`)

Date: 2026-12-04 (Asia/Shanghai)

Source: `4bc5cdc4c9c5b99a4c3cbd447a700cc9705561a0`

Release staging: [GitHub Actions run 47252291439](https://github.com/ilovn/mini-tunnel/actions/runs/47252291439)

## Artifact provenance

The exact-HEAD Linux x86_64 and Windows x64 release archives passed their SHA-256 sidecar checks and Sigstore provenance verification for `ilovn/mini-tunnel`, workflow `release.yml`, ref `refs/heads/main`, and the source SHA above. The staging workflow completed successfully; the Publish GitHub release job was skipped. The endpoint artifacts were prebuilt in CI.

| Artifact | SHA-256 |
| --- | --- |
| Linux x86_64 executable | `401eacf5218232e1e955c7772f8a75551115a29253459a1a17028043b2c892e1` |
| Windows x64 executable | `ca9ba6523249272a1c79ad20f8eb8c0a09c738a4cd5a131376181a195a77cc2d` |
| Wintun 0.14.1 archive | `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51` |
| Wintun amd64 DLL | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

## Topology and address observations

An isolated Coordinator and TCP Relay ran on Guangzhou VPS ports 46581 and 46583. Their temporary state used network `542887ea-b280-42f5-9245-9a6464c5b91c`, overlay `10.250.213.0/24`, and separate temporary credentials. Windows joined as `10.250.213.1`; Docker NAT joined as `10.250.213.2`.

Each peer queried two domestic STUN servers:

| Peer | STUN endpoint | Observed mapped endpoint |
| --- | --- | --- |
| Windows | `111.206.174.2:3478` | `163.125.130.90:3533` |
| Windows | `106.12.251.193:3478` | `163.125.130.90:3540` |
| Docker NAT | `111.206.174.2:3478` | `59.50.85.33:29846` |
| Docker NAT | `106.12.251.193:3478` | `59.50.85.36:30171` |

These observations show different mappings across the tested peers. Docker's mapped address also varied by STUN destination. They are not a complete NAT classification, and do not establish that inbound UDP is reachable.

## Interoperability result

Both peers enrolled and discovered one another. The authenticated mesh data path selected `Relay/TLS`. Docker's live status reported Windows online, approximately 29 ms probe RTT, 0% probe loss, and 12 packets sent and received. A bounded Docker-to-Windows overlay ping passed 4/4 with 0% loss and average RTT 30.98 ms. Relay metrics showed two accepted TCP connections, one paired active session, and zero handshake failures.

Direct ICE did not establish. Docker's ICE diagnostics recorded six candidate pairs failed and zero succeeded, 48 connectivity checks sent, no peer checks received, and no nominated pair. A later direct recovery dial exceeded 12 seconds while the peer retained `Relay/TLS`. Thus this run validates authenticated Relay forwarding and overlay data exchange for this NAT pair; it does not validate a direct QUIC path.

No firewall or UDP impairment was applied because the direct baseline was absent. Consequently this run provides no UDP-block fallback or direct-recovery result. The observations are specific to this pair and time; they do not prove that the product cannot traverse other NATs.

## Cleanup and preservation checks

- Windows: temporary peer and cleanup tasks, process, Wintun adapter, overlay route, test firewall rules, and test directories were removed. No matching process/task/adapter/route/rule remained. Default route remained `Ethernet0 -> 192.168.196.2`; `YunShuService` remained `Stopped` with startup type `Automatic`.
- Docker NAT: temporary peer, route `10.250.213.0/24`, watchdog, and test directories were removed. EasyTier remained PID `175432` on `tun0=10.126.126.110/24`; physical default route remained via `162.30.8.1` on `eth0`.
- Guangzhou: temporary Coordinator/Relay units, timer, route, and files were removed. Production Coordinator PID `5656` and Relay PID `17770` remained active on loopback `9998`, TCP `42001`, metrics `42002`, and UDP `42003`. The default route remained via `10.0.20.1` on `eth0`.

## Limitations

This is a single bounded field sample. It confirms the Relay path carries overlay packets across this Windows/Docker pair, while direct ICE checks failed at the time of testing. No claim is made about a general NAT type, long-term loss rate, direct recovery, UDP QoS fallback, or other public NAT combinations.

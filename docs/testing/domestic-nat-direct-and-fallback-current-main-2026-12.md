# Domestic NAT and public-peer direct path, fallback, and recovery (`1f00587`)

Date: 2026-12-04 (Asia/Shanghai)

Source: `1f00587952505a3b7823848e07ae7e5d546b4a63`

Artifact: attestation-verified Linux x86_64 executable from exact-main CI run [47257798950](https://github.com/ilovn/mini-tunnel/actions/runs/47257798950), SHA-256 `401eacf5218232e1e955c7772f8a75551115a29253459a1a17028043b2c892e1`. The endpoint binary was staged from CI; no endpoint was built from source.

## Cat NAT ↔ Docker NAT: Relay works, ICE direct did not

The peers `cat@172.16.11.231` and `root@10.126.126.110` joined a temporary network using the prebuilt binary. Two domestic STUN destinations observed Docker mappings `59.50.85.33:35547` and `59.50.85.36:18068`; the Cat endpoint's prior observations were `163.125.130.90:3459` and `:3460`. These are endpoint observations only and do not classify either NAT.

ICE did not produce a direct pair: both endpoints logged six failed candidate pairs, zero successful pairs, and 48 checks sent with no peer checks received. Both selected authenticated `Relay/TLS`. Overlay pings passed 4/4 in each direction (0% loss; approximately 24 ms average), and both live statuses reported eight sent/received packets with zero drops/rejections. Relay metrics recorded two TCP connections, one paired session, zero handshake failures, and 95,776 forwarded bytes. No UDP impairment was attempted because a direct baseline was absent.

The Docker member was revoked and its test process, route, state, and watchdog were removed. The pre-existing EasyTier process, `tun0=10.126.126.110/24`, and physical default route were verified intact.

## Cat NAT ↔ Guangzhou public peer: direct, controlled fallback, recovery

The same Cat endpoint then joined an isolated Coordinator and Relay on Guangzhou, with the public peer bound to `10.0.20.5:42000`. Two domestic STUN servers both reported the same public mapping `193.112.165.176:42000` for that socket. ICE nominated the Cat mapping at `163.125.130.90:3722`; both status endpoints selected `QUIC/UDP`, reported about 9–10 ms RTT and zero probe loss. Physical-interface packet capture showed bidirectional UDP between Cat and `193.112.165.176:42000`. Ten overlay pings passed in each direction (0% loss; average 10.582 ms and 10.481 ms).

Before applying impairment, a 90-second automatic rollback was armed. A temporary nftables table on Cat dropped only outbound UDP to `193.112.165.176:42000` and inbound UDP from that exact endpoint. Its counters increased (33 outbound and 98 inbound matched packets). Cat status switched to authenticated `Relay/TLS` with `transport_failure`; an eight-packet overlay sample passed 8/8. The Relay reported two active TCP connections, one paired session, zero handshake failures, and 473,418 cumulative forwarded bytes at final observation. This is a bounded endpoint-specific UDP interruption, not a measurement of natural QoS loss.

The exact nftables table was deleted and its rollback timer canceled only after verifying the table was absent. The peers established a replacement direct candidate, passed authenticated health probes and the 31-second probation, then logged `Relay/TLS` → `QUIC/UDP` with `healthy_direct_probe`. The post-recovery status was online on direct UDP with 0% probe loss and zero rejections; a five-packet ping sample passed 5/5. A first ping issued during path transition had queued replies and one late response; it is excluded from the settled recovery sample.

## Cleanup and limits

Both temporary peers, the Cat route/TUN, test firewall table, timers, credentials, state, and test files were removed. Cat's default route remained via `172.16.16.172`; Guangzhou's default remained via `10.0.20.1`. Guangzhou's production Coordinator/Relay listeners on `9998`, `42001`, `42002`, and `42003` remained present; all temporary listeners and routes were absent. The Docker EasyTier process and network configuration were preserved.

This confirms one domestic NAT-to-public-peer direct path, a controlled UDP-to-TCP fallback, and direct recovery on this exact pair and run. The Cat-to-Docker NAT pair still used Relay, so this does not complete independent NAT-to-NAT interoperability or the wider public NAT/QoS matrix. Symmetric or restrictive NATs, UDP-blocked networks, overseas routes, and long-duration stability remain separate validation targets.

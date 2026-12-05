# Japan–Hong Kong current-code ICE fallback and recovery (2026-12-05)

## Source and setup

- The code under test is `f70e44d92f434be4650805c49f87db2f77747cc2`; local `main` is `9ccab597439783d0a55f07492a658e3e6272cd48`, whose changes after that source are documentation only. Cross-platform CI run [47495977614](https://github.com/ilovn/mini-tunnel/actions/runs/47495977614) passed, including Linux, Windows, macOS, PostgreSQL integration, and privileged TUN tests.
- Linux x86_64 test artifacts came from successful Release staging run [47493221150](https://github.com/ilovn/mini-tunnel/actions/runs/47493221150). The archive SHA-256 sidecar and GitHub Sigstore provenance were verified for `refs/heads/main` and the exact code source above. The executable SHA-256 was `784f14ac91081b8056d522db7c64fd859c04adab419b450891efab92cf20e7e3`. Neither endpoint built from source.
- Japan (`107.148.101.69`) and Hong Kong (`151.243.38.115`) bound their peer sockets to their physical `eth0` addresses. Guangzhou hosted temporary TLS Coordinator/Relay services on ports `44817`–`44820`; test peers used UDP ports `44821`/`44822`. A fresh `10.253.85.0/24` network isolated this run. Temporary cleanup timers were confirmed active on all three hosts before either peer process started.
- Existing V2bX, Warp, xl2tpd, and gost processes, firewall policy, default routes, and Guangzhou production listeners were left unchanged. No packet impairment rule was installed.

## Observed path and traffic

- Both peers logged a connected mesh peer over `QUIC/UDP`; status initially reported the direct `QUIC/UDP` path. The path then degraded. Japan reported `quality_threshold` and switched to `Relay/TLS`; the Hong Kong endpoint also reported `Relay/TLS` while the Relay recorded two accepted TCP connections and one paired session.
- The cross-border route had a severe transient interruption: after an initial 5/5 bidirectional ping sample, a later 20-packet sample timed out 20/20 in both directions. During the degraded interval, a subsequent 5/5 sample passed in each direction over `Relay/TLS`, with roughly 0.8-second average RTT. Coordinator health checks from Hong Kong also had one failure in five attempts; Japan's five checks passed. The captures do not establish whether the control-plane failure caused the overlay interruption.
- Without restarting either peer or changing quality thresholds, both peers later promoted direct `QUIC/UDP` with `healthy_direct_probe`. Final statuses reported both peers online, 0% internal probe loss, and zero rejected packets. Post-recovery overlay pings passed 20/20 Japan→Hong Kong (51.6 ms average) and 20/20 Hong Kong→Japan (51.2 ms average). Cumulative packet-drop counters remained at 20 from the earlier outage.
- At final capture, the TCP Relay had one paired session and had forwarded 157,808 bytes; TCP ticket and pairing rejection counters were zero. One UDP Relay session was also present with zero ticket rejections. This confirms the TCP fallback carried data and direct UDP later recovered on this route, but the outage and large RTT variation mean this is not a stability bound or an SLA.

## Cleanup and limits

- Both peer services were stopped gracefully. The task members were revoked and the temporary Coordinator network, TLS state, ticket key, binaries, and services were deleted. Task timers were inactive afterward. No test process, TUN route, listener, task directory, or staged binary remained on the three hosts.
- Final default routes matched the baselines: Japan via `107.148.101.1`, Hong Kong via `151.243.38.1`, and Guangzhou via `10.0.20.1`. Japan's `xl2tpd`/V2bX and Hong Kong's gost/V2bX processes remained present. Guangzhou production Coordinator PID `5656` and Relay PID `17770` remained on their original ports `9998` and `42001`–`42003`.
- This is one Japan–Hong Kong route sample. It validates direct ICE, observed quality fallback to TCP Relay, and eventual direct recovery on current code. It also exposed a multi-second interruption and one transient Coordinator health failure. The run does not characterize other NAT types, establish a recovery-time guarantee, or prove long-duration stability.

Sanitized status, ping, Relay-metrics, and cleanup evidence is retained in the private local Harness task directory `complex-4d1c56aab7`; temporary tokens and the CA private key were removed.

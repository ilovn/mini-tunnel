# Windows to Guangzhou UDP Relay recovery follow-up (2026-12-04)

## Scope and artifacts

- Tested exact `origin/main` source `c2f77d5f7b22eec2c58c4a7e7af5194d3094f055` using Release staging workflow run [47351943156](https://github.com/ilovn/mini-tunnel/actions/runs/47351943156). Artifact build jobs succeeded and the publish job was skipped.
- The Windows x64 and Linux x86_64 artifacts passed checksum and provenance verification against that source. Neither endpoint built from source.
- The Windows VM's YunShu VPN service was stopped for this authorized test and left stopped at cleanup. Its gateway/default route remained `192.168.196.2`.

## Results

- On a fresh isolated Windows VM ↔ Guangzhou network, direct ICE did not nominate. The peers established authenticated `Relay/QUIC/UDP`; baseline overlay probes passed 20/20 in each direction with 0% loss.
- A 35% random-loss rule was scoped to the observed Windows NAT source and the dedicated test UDP Relay port. Before applying it, a 90-second systemd rollback was armed. Both endpoints switched to authenticated `Relay/TLS`; during impairment, bidirectional overlay probes passed 25/25 with 0% loss. Early nftables counters recorded 9 inbound and 8 outbound matches.
- The rollback timer exited successfully and removed its nftables table. During the next four minutes both endpoints remained on `Relay/TLS`. The 15-second empty-mesh recovery cadence was present in logs, but direct QUIC/UDP candidates failed authenticated health/probation and the same recovery cycle did not attempt UDP Relay.
- This run therefore verifies fallback and traffic continuity under scoped UDP loss, plus automatic rollback. It does **not** verify recovery back to UDP. The observed gap motivated a code fix to try authenticated UDP Relay after a direct candidate fails transport health validation.

## Cleanup and limits

- Windows test processes, tasks, files, Wintun interface, and overlay route were removed. Guangzhou test peers, services, timers, nftables table, routes, and temporary files were removed. Production listeners on ports `9998` and `42001`–`42003`, and the default route via `10.0.20.1`, remained intact.
- Sanitized logs and detailed setup/cleanup evidence are retained only in the private local Harness task directory; no credentials, network token, or raw private logs are committed.
- This is one Windows VM ↔ Guangzhou topology sample. Direct Windows P2P, other NAT types, and recovery to UDP after the follow-up fix still require validation.

# Windows UDP Relay recovery after direct validation failure (2026-12-04)

## Scope and verified artifacts

- Tested exact `origin/main` source `3e187dbbc218c8a19b272fbc59ad04b2d425c66f`. The exact-commit CI run [47361721147](https://github.com/ilovn/mini-tunnel/actions/runs/47361721147) succeeded, including Windows Wintun/SCM lifecycle checks, macOS utun, Linux, and PostgreSQL integration.
- Used the Windows x64 and Linux x86_64 prebuilt artifacts from [Release staging run 47364012070](https://github.com/ilovn/mini-tunnel/actions/runs/47364012070); neither endpoint built from source. Windows and Linux artifact jobs succeeded, the Windows attestation was signed, and the publish job was skipped. A separate macOS ARM staging job was cancelled and rerun; it was not needed for these two artifacts.
- Windows ZIP SHA-256: `01c159755fd19b524c402b644d772db183b3f853684e702f5417e438c355832f`.
- Windows executable SHA-256: `861d0b9b4132b0306df6bdf61ebac830c117b0ce9f3254503790ae8610d20782`.
- Linux x86_64 archive SHA-256: `006b0a02669740994f757cbcb48f3d7f364ef2053085643c930d757d010bcf69`; executable SHA-256: `2ea34dad8ce0c7310d7e914182177748cf4b28b81a15ea6618e5e37737646e8d`.
- `gh attestation verify` validated both artifacts against repository `ilovn/mini-tunnel`, signer workflow `.github/workflows/release.yml`, source ref `refs/heads/main`, and source digest `3e187dbbc218c8a19b272fbc59ad04b2d425c66f`. Wintun 0.14.1 was separately checked against its pinned archive and DLL hashes.

## Test and results

- The Windows VMware guest (`10.254.97.2`) and Guangzhou peer (`10.254.97.1`) joined a fresh isolated `10.254.97.0/24` network. YunShu remained stopped. Direct ICE did not nominate; both peers settled on authenticated `Relay/QUIC/UDP`.
- Baseline overlay probes passed 20/20 in each direction with 0% loss. A 35% random-loss filter was limited to the observed Windows NAT source and the dedicated test UDP Relay port `44464`. Before adding the nftables rules, a 90-second systemd rollback timer was verified active.
- Both peers moved to authenticated `Relay/TLS`. During impairment, Windows→Guangzhou and Guangzhou→Windows each passed 25/25 overlay probes with 0% loss. The scoped filter recorded 39 inbound and 16 outbound drops in the captured sample.
- The rollback service exited successfully at `15:45:31Z`; its log recorded `table_removed=yes`, and the nftables table was absent afterward.
- Recovery logs then captured the target behavior: a direct `QUIC/UDP` candidate failed authenticated health validation with `connection lost` at `15:48:40Z`; the same recovery cycle logged `direct recovery candidate failed validation; trying authenticated UDP Relay`; authenticated `Relay/QUIC/UDP` health probation passed at `15:49:11Z`; and the peer promoted from `Relay/TLS` to `Relay/QUIC/UDP` at `15:49:12Z`.
- After recovery, Windows→Guangzhou overlay probes passed 20/20 with 0% loss. Guangzhou→Windows passed 19/20 (5% loss, one missed packet); final live health status reported both peers online on `Relay/QUIC/UDP` with 0% recent probe loss.

## Cleanup and limits

- The Windows peer process, scheduled tasks, Wintun interface, overlay address/route, test root, and staged files were removed. `YunShuService` remained stopped; Windows' default gateway stayed `192.168.196.2`.
- Guangzhou test membership was deleted, test Coordinator/Relay/peer services and timers were stopped, the nftables table and overlay routes were absent, and temporary credentials/binaries/logs were removed from the host. Production Coordinator/Relay listeners on `9998` and `42001`–`42003`, and the default route via `10.0.20.1`, remained intact.
- This validates authenticated UDP→TCP fallback and the direct-validation-failure→UDP Relay recovery path on one Windows VM ↔ Guangzhou topology. Direct ICE did not nominate, so it does not establish direct Windows P2P or broad NAT/QoS interoperability.
- Sanitized operational records are private under `.harness/tasks/bugfix-92791065a7/evidence/private/session-3e187db/`; invitation credentials and raw private artifacts are not committed.

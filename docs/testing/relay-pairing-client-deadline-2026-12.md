# Relay pairing client deadline (2026-12)

## Change and evidence

The exact source commit is [`f8d5dd5`](https://github.com/ilovn/mini-tunnel/commit/f8d5dd548aedd4f0ec97bc80428e36b0f7df03d3). Once a client had authenticated a Relay ticket, it awaited `RELAY_READY` without its own deadline. The Relay's default pair timeout is 40 seconds, so an unmatched connector could block the mesh fallback retry loop for nearly 40 seconds.

The client now limits this pairing wait to four seconds. A timed-out socket is dropped and the existing mesh connector retries with full jitter. Authentication failures and path health decisions are unchanged.

## Verification

- The new `relay_peer_pairing_wait_is_bounded_before_server_pair_timeout` integration test connected one authorized client to a real in-memory Relay without starting its peer. Before the change, the test failed because the client did not return within its six-second observation window. After the change, it returned with a transport timeout in about 4.1 seconds.
- The existing `mesh_reconnects_relay_standby_after_restart_then_survives_udp_failure` regression passed, covering replacement of a half-closed standby and reuse of the healthy replacement after UDP failure.
- Harness run `a69dc47884d7` passed all configured gates: Rust formatting, workspace tests, Clippy, and deployment Python tests. An earlier run hit an unrelated coordinator file-permission test race (`WouldBlock` vs `PermissionDenied`); its isolated rerun passed, and the subsequent full run passed.
- GitHub CI [run 47438451061](https://github.com/ilovn/mini-tunnel/actions/runs/47438451061) passed for the exact commit, including Windows workspace tests and Wintun packet round trip, Linux/macOS verification, PostgreSQL multi-instance integration, and Linux x86_64/ARM64 builds.
- Release staging [run 47440142276](https://github.com/ilovn/mini-tunnel/actions/runs/47440142276) built the Windows x64 archive from `bd8014b` (documentation-only commit on top of the tested code commit); its checksum and Sigstore provenance passed for `release.yml`, `refs/heads/main`, and that exact source. Archive SHA-256: `d400bab333f0af413bce86da77b207cf750165bcdf8443d1fb417a09564c0e2a`; executable SHA-256: `b92ea1d17e5b455322c47d362514a8812baf04ac64d67b50452f5f754e9a67b5`.
- The prebuilt executable ran on the Windows 10 VM over SSH: `--version` reported `mini-tunnel 0.3.0`, and `--help` exited successfully. A later exact-current-code field run established a Windows↔Guangzhou data path, exercised UDP → TCP Relay fallback and authenticated UDP recovery, and cleaned up all test state; see the [Windows field report](windows-current-code-fallback-recovery-2026-12.md).

## Limits

This verifies that an unmatched Relay attempt does not wait for the server's full 40-second deadline. The Windows field run validates a working peer pair and fallback/recovery on the supplied VM's current shared overlay path. It does not claim that data can flow while the remote peer process is stopped, establish an independent public-NAT result, or establish a five-second end-to-end SLA under arbitrary network or Coordinator delay.

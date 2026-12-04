# Relay pairing client deadline (2026-12)

## Change and evidence

The exact source commit is [`f8d5dd5`](https://github.com/ilovn/mini-tunnel/commit/f8d5dd548aedd4f0ec97bc80428e36b0f7df03d3). Once a client had authenticated a Relay ticket, it awaited `RELAY_READY` without its own deadline. The Relay's default pair timeout is 40 seconds, so an unmatched connector could block the mesh fallback retry loop for nearly 40 seconds.

The client now limits this pairing wait to four seconds. A timed-out socket is dropped and the existing mesh connector retries with full jitter. Authentication failures and path health decisions are unchanged.

## Verification

- The new `relay_peer_pairing_wait_is_bounded_before_server_pair_timeout` integration test connected one authorized client to a real in-memory Relay without starting its peer. Before the change, the test failed because the client did not return within its six-second observation window. After the change, it returned with a transport timeout in about 4.1 seconds.
- The existing `mesh_reconnects_relay_standby_after_restart_then_survives_udp_failure` regression passed, covering replacement of a half-closed standby and reuse of the healthy replacement after UDP failure.
- Harness run `a69dc47884d7` passed all configured gates: Rust formatting, workspace tests, Clippy, and deployment Python tests. An earlier run hit an unrelated coordinator file-permission test race (`WouldBlock` vs `PermissionDenied`); its isolated rerun passed, and the subsequent full run passed.
- GitHub CI [run 47438451061](https://github.com/ilovn/mini-tunnel/actions/runs/47438451061) passed for the exact commit, including Windows workspace tests and Wintun packet round trip, Linux/macOS verification, PostgreSQL multi-instance integration, and Linux x86_64/ARM64 builds.

## Limits

This verifies that an unmatched Relay attempt does not wait for the server's full 40-second deadline. It does not claim that data can flow while the remote peer process is stopped, nor does it establish a five-second end-to-end SLA under arbitrary network or coordinator delay. Live Windows NAT validation for this exact commit has not yet been run.

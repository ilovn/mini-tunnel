# Peer protocol compatibility

## Current baseline

Peer product versions and peer wire protocols are different things. Updating a binary does not by itself require every peer to restart when the peers still share the same wire contract.

The current workspace build (version 0.3.5) has an automated interoperability fixture for the v0.3.0 peer wire contract on both transports:

- QUIC/UDP uses ALPN `mini-tunnel-peer/2`.
- TLS/TCP uses ALPN `mini-tunnel-peer-tcp/1`.
- Both use the fixed-length Ed25519 challenge exchange and the same single-frame envelope: type byte, 16-byte network tag, 8-byte sequence, and payload.
- Tests exercise both directions: a v0.3.0-compatible peer authenticates and sends a frame to the current peer, and it decodes a frame sent by the current peer.

The source comparison from v0.3.0 through v0.3.5 found these ALPN identifiers, the authentication exchange, and the base frame layout unchanged. This establishes a tested interoperability baseline for those releases' base packet path. It does not promise compatibility with releases older than v0.3.0, future wire-breaking releases, or every optional path recovery feature.

## Path recovery extensions

Path promotion and candidate binding are optional control messages carried inside the authenticated peer channel. A v0.3.0 peer does not perform these newer recovery handshakes, so a current peer may be unable to promote a newly discovered direct path with it. The already established reliable path and ordinary overlay packets remain usable. The current receiver also recognizes and ignores the older 17-byte promotion offer without closing the reliable channel.

This can mean an older peer uses Relay/TLS longer or needs a manual restart before a direct path returns. It should not require upgrading every peer at the same time for ordinary connectivity. A release that changes the authentication exchange, base frame format, or ALPN must declare the compatibility break and increment the corresponding protocol identifier.

## Operational guidance

- Upgrade peers independently when they are within the tested compatibility baseline.
- Check `mini-tunnel --version` on a peer only when its path or connection state points to a compatibility issue; product version strings alone do not determine wire compatibility.
- Check `peer status` and the OS route before treating ping or a failed service port as a version problem. A missing Relay setting, blocked transport, or incorrect route can produce similar symptoms.
- If peers fail to establish a channel across a protocol boundary, upgrade the older peer and collect the peer logs plus version strings. The Coordinator does not currently provide a remote binary upgrade service.

## Compatibility test

The regression tests intentionally keep a frozen v0.3.0 handshake and single-frame encoder/decoder in test code. They must not call the current client handshake or frame encoder/decoder for the legacy side, or they would stop detecting accidental wire changes.

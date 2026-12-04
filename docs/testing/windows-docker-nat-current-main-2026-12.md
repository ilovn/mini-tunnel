# Windows VMware NAT to Docker NAT current-main validation

**Date:** 2026-12-04 (Asia/Shanghai)  
**Source:** `41f443cfa925ed7511024318816e5ec7b33dfd5a`  
**Release staging:** [GitHub Actions run 47276854184](https://github.com/ilovn/mini-tunnel/actions/runs/47276854184)  
**Result:** Windows runtime initialized, but the overlay data path did not pass. This run is not direct-P2P, Relay fallback, or recovery acceptance.

## Artifact and test setup

The exact-HEAD Linux x86_64 and Windows x64 binaries passed their SHA-256 sidecar and Sigstore provenance checks. The Release staging run completed successfully with publication skipped; neither endpoint built from source. The Windows executable SHA-256 was `c3c86e6f558fea7351547f033f29a0034ea53554985218581cfc2fdb2c92b66e`; the Linux executable SHA-256 was `8d72ddf5d8addf580cf13c66506f080c0104b485534c289c23ffde0e7885ae1c`. Wintun 0.14.1 was separately checksum-verified.

An isolated two-member network used a temporary Guangzhou Coordinator and Relay. Windows joined as `10.253.49.2`; Docker NAT joined as `10.253.49.1`. Both peers queried two domestic STUN servers. Windows reported a `ConsistentSample`; Docker reported a `VaryingSample`. This run did not preserve the exact mapped-address values, so it does not qualify as independent-egress mapping evidence. Windows was on VMware NAT with its YunShu service stopped. Docker retained EasyTier on `tun0`.

## Observed behavior

- The Windows executable created the Wintun adapter `mtun36812`, assigned `10.253.49.2/24`, installed the peer route to `10.253.49.1/32`, and exposed its status listener on loopback. Windows ran the peer through a bounded SYSTEM scheduled task because a child launched from the SSH session was terminated with that session.
- ICE did not nominate a path. The Windows and Docker logs each showed 120 checks sent, zero peer checks received, zero successful candidate pairs, and no nomination. This is evidence of failed direct checks on this path, not a direct UDP success.
- The TCP Relay briefly reported one paired session and 1,472 forwarded bytes, then logged both stream directions reaching EOF with `peer_closed` after about 2.7 seconds. Later attempts expired at the 40-second pairing deadline. Relay pairing therefore did not establish a stable data path.
- Overlay probes failed in both directions: Docker→Windows `0/20`; Windows→Docker `0/20`. The Windows peer reported 12 outbound packets dropped because its peer send queue was full, with zero tunnel packets received. Docker's TUN showed the 20 outbound test probes but no received packets. No impairment rule was installed.

## Cleanup and conclusion

The Windows peer and cleanup tasks, Wintun adapter, overlay route, test state, temporary credentials, and temporary Coordinator/Relay services were removed. Windows kept its default gateway via `192.168.196.2`; `YunShuService` remained `Stopped / Automatic`. Docker kept its default route via `162.30.8.1` and EasyTier `tun0=10.126.126.110/24`; the test peer, `tun1`, and overlay route were removed. Guangzhou kept its default route via `10.0.20.1` and production listeners on `9998`, `42001`, `42002`, and `42003`; temporary listeners and units were removed.

This run verifies that the exact-current-main Windows executable and Wintun can initialize and join the network. It does **not** verify usable Windows↔Docker overlay traffic. The next engineering work is to diagnose why the authenticated Relay channel closes and why queued overlay packets are not drained, then repeat the two-way probe before attempting any UDP impairment. The independent-NAT acceptance remains open.

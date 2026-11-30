# Windows VMware NAT peer validation on current main

Date: 2026-12-01 (China Standard Time)

Source commit: `92a5fa28ba7d8513852806e7f7c42ab0a9d362e9`

Release staging: [GitHub Actions run 46476109084](https://github.com/ilovn/mini-tunnel/actions/runs/46476109084)

Windows CI: [run 46473296354](https://github.com/ilovn/mini-tunnel/actions/runs/46473296354)

## Artifact provenance

The Windows x64 release archive passed SHA-256 and Sigstore provenance checks for `ilovn/mini-tunnel`, `.github/workflows/release.yml`, `refs/heads/main`, and the exact source commit. Its archive SHA-256 was `338c27209f9be5c3399e348c53c20d4d18ee56bc5960556807dbaecac88ad5aa`; the extracted executable SHA-256 was `9fda51d98e699f90b4dd6b67b290061b7ff031c398c613858c48aeec58430860`. Pinned Wintun 0.14.1 SHA-256 was `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`. The Windows VM used these artifacts without building from source.

## Observed behavior

The Windows 10 Pro VMware guest joined a fresh isolated overlay with the Guangzhou peer. Both status endpoints selected authenticated `Relay/TLS`; the Windows peer did not establish an active direct UDP path during this sample. Baseline overlay ping passed 10/10 with 0% loss and 13–14 ms RTT. A second five-ping sample also passed 5/5 with 0% loss while inbound and outbound UDP were blocked only for the MiniTunnel executable. Status remained `Relay/TLS`, with zero reported path-probe loss and zero dropped or rejected overlay packets.

The UDP-blocked sample verifies that overlay data continued over TCP Relay while this guest's peer UDP was blocked. Since the baseline was already on Relay/TLS, it does **not** demonstrate a UDP-to-TCP path transition, direct-path recovery, or a measured direct-versus-Relay comparison. The Windows task's stronger direct-path acceptance remains open.

## Cleanup and deviations

The peer process, Wintun interface/address, test route, firewall rules, scheduled tasks, invitation, and temporary files were removed. The guest default route remained on its original VMware Ethernet interface and gateway; `YunShuService` remained running. Guangzhou's temporary network and test peer were removed, while its production Coordinator, Relay, and default route remained unchanged.

Two harness issues were found. First, the install script read `status.peers`, while the current status API returns peers in `status.value`; this made the script's final summary throw after the peer had started. Second, the 90-second SYSTEM firewall rollback task did not remove the two test rules. The rules were removed manually and their absence was verified before the peer was cleaned up. Both scripts were corrected. A subsequent isolated smoke check applied two harmless UDP rules scoped to Notepad; the corrected SYSTEM task removed both rules and itself on schedule. That smoke check verifies the corrected cleanup mechanism, but does not retroactively verify rollback during the field trial or establish UDP path failover.

The exact-commit CI run 46475854492 had all Linux, Windows, ARM64, and PostgreSQL jobs succeed, but the macOS job was cancelled. The prior Windows-native CI run above passed on the code-bearing parent commit. CI was rerun for the exact source commit; see the workflow run linked from the commit history for its final status.

# PM2 upgrade acceptance for 0.3.6

## Baseline

- `ai-2` is reachable for maintenance over EasyTier at `10.126.126.121`.
- The installed build is `0.3.5`. The PM2 working directory is
  `/usr/local/lib/mini-tunnel/pm2`.
- From `10.1.2.3`, a request to a temporary HTTP listener on
  `10.1.2.1:18080` returned HTTP 200. The temporary listener was removed.
- The overlay route to `10.1.2.1` uses `tun2`. The peer status reported
  QUIC/UDP to `10.1.2.1` and Relay/TLS to `10.1.2.2`.

## Acceptance procedure

1. Use the verified Linux x86_64 artifact from the successful CI run for the
   final release commit. Use the same commit for the release tag so the pilot
   and release builds have matching version and source identities.
2. Record the current binary version, PM2 PID and executable, configuration
   digest, overlay address, route, and peer status. Start the temporary TCP
   listener on the overlay address and repeat the baseline request.
3. Upgrade with `deploy/quick-upgrade-peer.sh --manager pm2 --instance ai-2`
   and the pinned CI run ID. Verify the new version, unchanged configuration
   and overlay address, and repeat the TCP request. Restart the PM2 instance
   and repeat the same checks. Remove the temporary listener.
4. Verify rollback in an isolated PM2 instance by forcing the candidate's
   health probe to fail. Confirm the original executable and status recover.
   The deployment test suite simulates this failure and verifies restoration
   of the binary and its network capability.
5. Once the field checks pass, publish the release from the same source commit
   and verify the setup page can generate PM2 and systemd upgrade scripts.

`peer doctor` was also exercised against the live macOS LaunchDaemon. It
reported a running process, a responding local status endpoint, an online
session to `10.1.2.3`, its route over `utun6`, Coordinator health, and TCP
reachability to the Relay. These checks do not replace the Linux upgrade
and rollback acceptance.

## Field results

- The Linux x86_64 job for CI run [52567098219](https://github.com/ilovn/mini-tunnel/actions/runs/52567098219)
  succeeded. The archive checksum and GitHub attestation were verified against
  source commit `24781e18104432e7292fcf6252723b5f5f8322d5`.
- The first preflight stopped because version checks used the systemd account
  on a PM2 host. The installed binary was untouched. The corrected upgrader
  uses the recorded service account for both version checks.
- With the corrected script, `ai-2` upgraded from `0.3.5` to the verified
  `0.3.6` CI build. The configuration checksum was unchanged. The original
  binary was retained by the upgrader.
- The HTTP probe from `10.1.2.3` to `10.1.2.1:18080` returned 200 both
  after upgrade and after an explicit PM2 restart. After restart, the overlay
  IP was temporarily unavailable during initialization, then returned on
  `tun2`. The temporary listener was removed.
- A separate PM2 daemon and native test executables exercised a forced health
  failure on the same host. The upgrader restored the original executable
  byte for byte and PM2 ran it again. This test did not join a network.
- The pilot binary predates the deployment script correction. A release built
  from the corrected commit has different provenance at the same SemVer.
  The version guard requires a controlled rollback before installing that
  release on the pilot instance.

## Tagged build verification

- The Linux x86_64 staging artifact from release run
  [52571594464](https://github.com/ilovn/mini-tunnel/actions/runs/52571594464)
  passed its checksum and Sigstore verification for `refs/tags/v0.3.6`
  at `0e6157f3915ae7a84f1c55949e00fe230736373c`.
- Restored the saved 0.3.5 binary on `ai-2`, waited for local health,
  and used the corrected PM2 upgrader to install the tagged build.
  The configuration checksum still matched the original.
- After the session to `10.1.2.1` converged, the HTTP probe from
  `10.1.2.3` returned 200. `peer doctor` confirmed the PM2 process,
  the `tun2` route and online Relay/TLS sessions. The PM2 process list
  was saved and the temporary HTTP listener was removed.

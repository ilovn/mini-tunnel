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

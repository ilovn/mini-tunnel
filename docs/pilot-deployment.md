# Linux pilot deployment

The Guangzhou Coordinator was upgraded to the CI-verified build from commit `52f7628aee48ded3d940230f3d7cf7cbb1adba45` (`0.3.2+run.49438951531`). The existing Coordinator state was backed up and validated before rollout. The peer pilot network is:

- Network ID: `adc0a2c5-157b-48ea-8a2b-ae731a18fa58`
- IPv4 CIDR: `10.252.239.0/24`
- Coordinator: `https://mini-tunnel.szxiot.com`
- TCP Relay: `193.112.165.176:42001`
- UDP Relay: `193.112.165.176:42003`
- STUN: `111.206.174.2:3478`

The one-time invite is issued separately for each device and expires after the interval printed by the Coordinator. The invite and administrator capability are credentials: do not paste them into command arguments, chat, tickets, or source control.

## Create one invite per server

On the workstation that has the SSH key for the Coordinator, run:

```sh
deploy/issue-pilot-invite.sh ./invite-server-a.token
```

The script requests a fresh single-use invite over SSH and saves it locally with mode `0600`. It does not print the token. Run it once for each server because each invite can enroll only one device.

## Install a peer

Use the matching bundle, `mini-tunnel-pilot-linux-x86_64.tar.gz` or `mini-tunnel-pilot-linux-aarch64.tar.gz`. Verify its transfer checksum from the directory containing both bundle files and `SHA256SUMS`:

```sh
shasum -a 256 -c SHA256SUMS
```

Each bundle contains the CI-attested binary and the systemd installer files; the target server does not need a Rust toolchain, GitHub CLI, or GitHub access. Copy the matching bundle and that server's invite file over SSH. Extract the bundle, then run:

```sh
chmod 0600 ./invite-server-a.token
mkdir -m 0700 mini-tunnel-pilot
tar -xzf mini-tunnel-pilot-linux-x86_64.tar.gz -C mini-tunnel-pilot
cd mini-tunnel-pilot
sudo ./deploy/quick-install-pilot.sh \
  --invite-token-file ../invite-server-a.token \
  --instance server-a
rm -f ../invite-server-a.token
```

For an ARM64 host, use `mini-tunnel-pilot-linux-aarch64.tar.gz` in place of the x86_64 bundle.

For an interactive install, omit `--invite-token-file`; the script reads the token without echo and removes its temporary copy afterward. Use a different instance name and a fresh invite for every device. `--validate-only` checks the local package and invite file before making system changes.

The install target must be Linux with systemd 247 or newer and `/dev/net/tun`. The x86_64 binary uses the Ubuntu 20.04 baseline; the ARM64 binary uses the Ubuntu 22.04 baseline. The installer enables only `mini-tunnel-peer@<instance>.service`; it does not alter host firewall rules. Check `sudo systemctl status mini-tunnel-peer@server-a.service` and `sudo -u mini-tunnel /usr/local/bin/mini-tunnel peer status --url http://127.0.0.1:42003` after installation.

## Roll back the Coordinator upgrade

The previous binary is retained on Guangzhou at `/data/mini-tunnel/backups/pilot-upgrade-52f7628/mini-tunnel.before`; the pre-upgrade JSON state snapshot is next to it. To restore the binary, atomically install the retained executable at `/data/mini-tunnel/mini-tunnel` and restart PM2 apps `mini-tunnel-coordinator` and `mini-tunnel-relay`. Do not restore the old state snapshot unless a state migration or corruption is confirmed; the upgrade did not rewrite the snapshot.

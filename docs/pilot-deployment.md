# Linux peer deployment example

This is a reusable recipe for enrolling Linux peers in a self-hosted network. Replace every example value with your own Coordinator, network ID, Relay, and invite. The target host needs Linux with systemd 247 or newer and `/dev/net/tun`. Using the quick installer requires Git, curl, Python 3, tar, gzip, and network access to GitHub; it downloads a prebuilt binary and does not need Rust or Cargo. A connected workstation can instead transfer a verified binary and the deployment scripts to a restricted host.

For first-time Coordinator and Relay setup, see the [self-hosting guide](self-hosting.md) and [Linux service runbook](../deploy/systemd/README.md). For generated platform installers, use the [setup wizard](https://ilovn.github.io/mini-tunnel/).

## Create and transfer a one-time invite

Create a network from the setup wizard or with `mini-tunnel network create` on an administrator workstation. Save the admin capability in a password manager or secret manager. For each peer, issue a fresh invitation and transfer it privately.

If the Coordinator host is reachable by SSH and has a protected admin-token file, the helper can issue an invite without printing it:

```sh
deploy/issue-pilot-invite.sh \
  --ssh-target admin@coordinator.example.net \
  --network-id '<network-uuid>' \
  --coordinator-url 'https://coordinator.example.net' \
  --remote-binary /usr/local/bin/mini-tunnel \
  --remote-admin-token-file /etc/mini-tunnel/admin.token \
  ./invite-peer-a.token
```

The remote file should be readable only by the account issuing the invitation. The helper requires passwordless SSH key authentication, stores the returned one-use invite locally with mode `0600`, and does not print its value. Run once per peer.

## Install a Linux peer

When the target can reach GitHub, run the repository's downloader/installer. It selects a prebuilt binary for the target CPU and does not compile Rust:

```sh
chmod 0600 ./invite-peer-a.token
sudo deploy/quick-install-peer.sh \
  --release latest \
  --arch auto \
  -- \
  --network-id '<network-uuid>' \
  --coordinator-url 'https://coordinator.example.net' \
  --relay-server 'relay.private.example.net:42001' \
  --udp-relay-server 'relay.private.example.net:42003' \
  --stun-server '<stun-host-or-ip>:3478' \
  --invite-token-file ./invite-peer-a.token \
  --instance peer-a
rm -f ./invite-peer-a.token
```

Omit either Relay option if that transport is not offered. For a private Relay, use the private name/address that this peer can route to, and ensure the underlay firewall permits the peer to reach it. `quick-install-peer.sh` does not change host firewall rules. Use a new instance name and fresh invitation for every device.

If the target cannot download from GitHub, download and verify the matching release archive on a connected workstation, then transfer the verified binary and deployment scripts over an authenticated channel. Install with `deploy/install-peer.sh --binary ./mini-tunnel` and the same network, Coordinator, Relay, invite, and instance options. Run `--validate-only` first to check inputs without installing.

After installation, inspect the service and local peer status:

```sh
sudo systemctl status mini-tunnel-peer@peer-a.service
sudo journalctl -fu mini-tunnel-peer@peer-a.service
sudo -u mini-tunnel /usr/local/bin/mini-tunnel peer status --url http://127.0.0.1:42003
```

The service runs as the dedicated `mini-tunnel` user and stores its device identity under `/var/lib/mini-tunnel`. To remove only this instance, follow the uninstall procedure in the [Linux service runbook](../deploy/systemd/README.md#uninstall-one-linux-peer). Uninstalling locally does not revoke the Coordinator membership; revoke that device separately with the admin capability.

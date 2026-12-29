# macOS peer LaunchDaemon

The setup site can install the signed, prebuilt macOS peer for Intel and Apple Silicon as a system LaunchDaemon. The daemon runs as `root` because it creates a TUN interface and manages overlay routes. The CLI bundle is not Apple-notarized; macOS may show an execution warning when it is first downloaded.

## Requirements

- macOS with Bash, Git, `curl`, Python 3, and `tar`. GitHub CLI (`gh`) is optional; when installed with `gh attestation verify` support, it adds Sigstore provenance verification.
- Administrator permission to install a system LaunchDaemon and create TUN interfaces.
- An HTTPS Coordinator URL, network UUID, and a fresh one-use invite. The invite is requested at runtime and is not embedded in the generated script or LaunchDaemon plist.
- For a private Coordinator CA, install its PEM file on the Mac first and enter its absolute path in the setup form.

## Install

Use the setup site and choose **macOS · LaunchDaemon**. Download the generated script and inspect it before execution. It downloads the matching architecture archive from GitHub, verifies SHA-256 checksums, verifies Sigstore provenance if `gh` is installed, prompts for the invite with hidden input, enrolls the peer, and installs the LaunchDaemon. No Rust toolchain or target-side build is used.

The equivalent command from a checkout is:

```sh
deploy/quick-install-peer.sh --platform macos --release latest --arch auto -- \
  --network-id 00000000-0000-0000-0000-000000000000 \
  --coordinator-url https://coordinator.example:8443 \
  --invite-token-file ./invite.token \
  --instance office \
  --stun-server 111.206.174.2:3478 \
  --relay-server relay.example:42001
```

The invite file must be a regular file with mode `0600`. The setup site creates a temporary protected file from the hidden runtime prompt and removes it when installation exits. For a fixed release, replace `latest` with a published tag such as `v1.2.3`.

## Service paths and operation

- LaunchDaemon: `/Library/LaunchDaemons/net.ilovn.mini-tunnel.<instance>.plist`
- Binary: `/usr/local/libexec/mini-tunnel/<instance>/mini-tunnel`
- Private identity/state: `/var/db/mini-tunnel/<instance>` (root-only)
- Logs: `/var/log/mini-tunnel/<instance>/`

For instance `office`:

```sh
sudo launchctl print system/net.ilovn.mini-tunnel.office
sudo /usr/local/libexec/mini-tunnel/office/mini-tunnel peer status --url http://127.0.0.1:42003
sudo launchctl kickstart -k system/net.ilovn.mini-tunnel.office
```

To unload the service and remove its plist and executable while preserving the enrolled identity for reinstall/rollback:

```sh
sudo deploy/uninstall-peer-macos.sh --instance office
```

The uninstaller does not revoke membership. Revoke the device in the Coordinator first; only then remove local identity/state with:

```sh
sudo deploy/uninstall-peer-macos.sh --instance office --remove-state
```

If a membership was revoked but you want to keep the same local device identity, request a fresh one-use invite and reinstall with `--rejoin`. The installer reuses the protected local key and enrolls that device again instead of generating another identity.

If service startup fails, inspect the LaunchDaemon with `launchctl print` and read `/var/log/mini-tunnel/office/stdout.log` and `stderr.log`. After fixing the cause, rerun the generated installer with the same instance and network: it reuses state only when its recorded network ID and Coordinator match. A failed install removes its service and binary files while preserving a completed enrollment for retry. To roll back, unload the service with the uninstaller; identity/state remains available unless `--remove-state` is explicitly specified.

## Upgrade an existing macOS peer

Use **生成 macOS 覆盖升级脚本** in the setup site. This path does not request an invite. It downloads and verifies the signed prebuilt macOS artifact, checks that it is not a downgrade, backs up the current executable, atomically replaces only that executable, restarts the existing LaunchDaemon, and checks its local status endpoint. It keeps the enrolled identity, network membership, LaunchDaemon plist, and settings. A failed health check restores the backup and reloads the previous service. Re-running the same build is a successful no-op.

The equivalent command from a checkout is:

```sh
deploy/quick-upgrade-peer-macos.sh --release latest --arch auto --instance office
```

To select a fixed published version, pass its exact tag instead of `latest`. Backups are retained under `/usr/local/libexec/mini-tunnel/backups/office/`.

If a peer is missing or offline, compare `mini-tunnel --version` on both endpoints, then check that the route to the other overlay IP uses the mini-tunnel `utun` interface. A ping can use the regular network route when the peer route is absent. See the cross-platform [tunnel troubleshooting guide](../../docs/troubleshooting.md) for route, Relay, version, and port checks.

The installer still refuses to replace an existing service during a **new install**; use the upgrade path for an installed instance. The Windows SCM installer is currently Beta and requires a Windows release containing the new service-host command; it is not Authenticode-signed. See [`deploy/windows/README.md`](../windows/README.md).

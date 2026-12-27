# mini-tunnel setup site

A dependency-free static Chinese setup wizard. It can generate scripts offline or, when the Coordinator enables the exact site origin, create a network and one-use device invitations online. Run it locally with:

```sh
python3 -m http.server 4173 --directory site
```

Then open <http://127.0.0.1:4173>. `generator.mjs` validates user-entered fields and creates Linux systemd/PM2 or macOS LaunchDaemon peer setup scripts entirely in the browser. Draft settings and saved network profiles are stored in this browser's `localStorage` and are not uploaded. Up to 50 profiles can be saved, loaded, updated, or deleted. Administrator tokens are excluded unless the user explicitly opts in; local storage is not encrypted, so that option is only suitable for a trusted device. One-use invite tokens and generated deployment scripts are never cached.

The generated installer supports the repository's signed Linux x86_64/ARM64 releases, attested macOS Intel/Apple Silicon releases, and Windows x64/ARM64 SCM setup. Linux can use systemd or an existing PM2 daemon. PM2 must be installed for the deployment user and configured separately to restore its saved process list at boot; the installer never invokes systemd. PM2 mode sets `CAP_NET_ADMIN` on the per-instance binary so the unprivileged PM2 process can create TUN and manage routes. This gives that binary network-administration capability. Linux targets need `/dev/net/tun`, Git, GitHub CLI with `attestation verify`, curl, Python 3, tar, gzip, and libcap tools (`setcap`/`getcap`). macOS installs a root LaunchDaemon so TUN and route management work after boot. Windows installs the matching Wintun driver and SCM service. Its generated script adds a program-scoped inbound UDP firewall rule by default for direct NAT traversal; this can be disabled in the setup form or with `-DisableDirectUdpFirewallRule`. Uninstall and failed-install rollback remove only the matching managed rule. A network and fresh invitation must already exist.

For hosts that cannot reach GitHub directly, open **高级选项** and set a GitHub mirror prefix such as `https://ghproxy.net/https://github.com/`. The mirror must support Git cloning and release asset downloads; GitHub API requests still go directly to `api.github.com`. The downloaded release remains protected by its published digest and Sigstore attestation. The script checks that `gh attestation verify` is available before prompting for an invite.

Use the online setup panel to create a network, issue device invites, and query read-only network membership using an admin token. The status view shows the CIDR, enrolled device IDs and overlay addresses, candidate counts/last reported times, and unexpired invite count. Coordinator does not track a heartbeat, so this view cannot identify currently online devices. The offline **网络创建命令** remains available as a fallback.

For online setup, configure the Coordinator environment variable `MINI_TUNNEL_SETUP_ALLOWED_ORIGIN` to the exact published site origin (for GitHub Pages this is `https://ilovn.github.io`). The setting is disabled by default. Only `POST /v1/networks`, `POST /v1/networks/{id}/invites`, and authenticated `POST /v1/networks/{id}/admin/status` receive CORS headers; preflight allows `POST`, `OPTIONS`, and `Content-Type`. Use a current Coordinator release containing this middleware. The network ID and deployment settings are saved locally after creation. Its admin capability is not saved unless the user checks the explicit remember option. Invite scripts contain a short-lived, single-use token and must be transferred privately. Each device needs its own invitation. Online mode requires HTTPS and a Coordinator that permits the published origin; self-hosters can keep using the offline flow.

The macOS service installer is documented in [`../deploy/macos/README.md`](../deploy/macos/README.md). macOS binaries are not Apple-notarized. The Windows SCM installer is Beta and requires elevated PowerShell; see [`../deploy/windows/README.md`](../deploy/windows/README.md).

Run generator checks with `node site/test-generator.mjs`.

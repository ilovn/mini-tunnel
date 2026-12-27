# Public Coordinator admin network status rollout

Date: 2026-12-27 (China Standard Time)

## Artifact and source verification

- Source commit: `67b2368dd330d1510f820984943d8b1be187d559`.
- GitHub Actions CI run: `52047965635`. The Linux x86_64 artifact job succeeded. The run's macOS verification job was cancelled by GitHub; this Coordinator rollout uses only the successful Linux x86_64 artifact. The full local Harness run `655c0ce2b6a4` passed formatting, workspace tests, Clippy, and deployment Python tests.
- Archive: `mini-tunnel-linux-x86_64-ubuntu20.04.tar.gz`; SHA-256 `eef18f70fa1d306af431c273c698374ac49f496f9b9cfc39ef05388291aa6ffb`.
- `deploy/verify-peer-attestation.sh` verified the GitHub Sigstore attestation for `ilovn/mini-tunnel`, `.github/workflows/ci.yml`, `refs/heads/main`, and the exact source commit above.
- Extracted executable SHA-256: `8ad2cec6cf53889e312c252e54de08cc7fdd81292057e695cbbf37440bc942c1`. On Guangzhou, the artifact passed `--version` and `--help` before installation.

## Rollout and verification

- Host: `ubuntu@193.112.165.176`, architecture `x86_64`.
- Previous executable was backed up to `/data/mini-tunnel/backups/coordinator-admin-status-67b2368/mini-tunnel`; backup SHA-256 `eb4d2277753edb7ea5396972057d1c9df51957335baf038068e5f76d02360005`.
- Installed version: `mini-tunnel 0.3.5+run.52047965635.commit.67b2368dd330d1510f820984943d8b1be187d559`. Installed executable and running Coordinator `/proc/<pid>/exe` hashes matched the verified executable hash above.
- Only `mini-tunnel-coordinator` was restarted. Its PID changed from `3045883` to `3129853`. Relay PID remained `3045893`; its running executable hash remained the previous hash. Relay `/healthz` returned `ok` and its TCP/UDP listeners remained available.
- Public Coordinator `/healthz` returned `{"status":"ok","service":"coordinator","version":"0.3.5"}`.
- Admin status CORS preflight from `https://ilovn.github.io` returned HTTP 204 with the exact `Access-Control-Allow-Origin` value. A POST with a deliberately invalid test token reached the new endpoint and returned HTTP 401 with the same exact-origin CORS header.
- A successful response using a real network admin capability was not requested from or exposed by the user's browser; the user can verify that path in the setup page without sharing the capability.

## Rollback

Restore the retained binary and restart only the Coordinator:

```sh
sudo install -o ubuntu -g ubuntu -m 0755 \
  /data/mini-tunnel/backups/coordinator-admin-status-67b2368/mini-tunnel \
  /data/mini-tunnel/mini-tunnel.rollback
sudo mv -f /data/mini-tunnel/mini-tunnel.rollback /data/mini-tunnel/mini-tunnel
sudo env PM2_HOME=/root/.pm2 pm2 restart mini-tunnel-coordinator
```


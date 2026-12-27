#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Download a prebuilt Linux or macOS binary and install/enroll one peer.

Usage:
  deploy/quick-install-peer.sh [download options] -- [peer install options]

Download options (choose at most one source):
  --release <tag>        Published release (default: latest)
  --commit <full-sha>    Successful CI artifact for a source commit
  --run-id <id>          Successful CI artifact for a workflow run
  --arch <auto|x86_64|aarch64>
  --platform <linux|macos> (default: linux)
  --repo <owner/name>

Peer install options are forwarded to deploy/install-peer.sh, for example:
  --network-id <uuid> --coordinator-url <url> --invite-token-file <0600-file>
  --instance <name> [--stun-server host:port] [--relay-server host:port]
  Linux can pass --service-manager systemd|pm2 (systemd is the default).

The script downloads a prebuilt artifact only. It does not compile binaries,
create networks, or issue invites. CI artifact mode requires GITHUB_TOKEN in the
environment; the token is not put in arguments or written to disk. GitHub CLI
(gh) is optional: when present it verifies Sigstore provenance; without it,
published artifacts are checked against GitHub's release digest and SHA-256
sidecar. Set MINI_TUNNEL_GITHUB_MIRROR_PREFIX to an HTTPS proxy prefix ending
in /https://github.com/ when direct release downloads fail.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
download_args=()
install_args=()
platform=linux
service_manager=systemd
pm2_bin=${PM2_BIN:-$(command -v pm2 || true)}
pm2_path=${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}
after_separator=false

while (($#)); do
  if [[ "$after_separator" == true ]]; then
    install_args+=("$1")
    shift
    continue
  fi
  case "$1" in
    --)
      after_separator=true
      shift
      ;;
    --release|--commit|--run-id|--arch|--repo)
      (($# >= 2)) || die "$1 needs a value"
      download_args+=("$1" "$2")
      shift 2
      ;;
    --platform)
      (($# >= 2)) || die "--platform needs a value"
      platform=$2
      [[ "$platform" == linux || "$platform" == macos ]] || die "platform must be linux or macos"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown download option: $1 (put peer installation options after --)"
      ;;
  esac
done

[[ "$after_separator" == true ]] || die "missing -- separator before peer installation options"
download_args+=(--platform "$platform")
((${#install_args[@]} > 0)) || die "peer installation options are required after --"
for argument in "${install_args[@]}"; do
  [[ "$argument" != "--binary" ]] || die "--binary is selected by this script"
done

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/mini-tunnel-quick-install.XXXXXX")
cleanup() { rm -rf -- "$temp_dir"; }
trap cleanup EXIT

binary_dir="$temp_dir/download"
"$script_dir/download-peer.sh" --output-dir "$binary_dir" "${download_args[@]}"
binary="$binary_dir/mini-tunnel"
[[ -f "$binary" && -x "$binary" ]] || die "download did not produce an executable mini-tunnel binary"

validate_only=false
for argument in "${install_args[@]}"; do
  [[ "$argument" != "--validate-only" ]] || validate_only=true
done

if [[ "$platform" == macos ]]; then
  install_script="$script_dir/install-peer-macos.sh"
else
  for ((index=0; index<${#install_args[@]}; index++)); do
    if [[ "${install_args[index]}" == --service-manager ]]; then
      (( index + 1 < ${#install_args[@]} )) || die "--service-manager needs a value"
      service_manager=${install_args[index+1]}
      unset 'install_args[index]' 'install_args[index+1]'
      install_args=("${install_args[@]}")
      break
    fi
  done
  case "$service_manager" in
    systemd) install_script="$script_dir/install-peer.sh" ;;
    pm2)
      install_script="$script_dir/install-peer-pm2.sh"
      [[ -n "$pm2_bin" ]] || die "PM2 must be installed for the deployment user before using --service-manager pm2"
      install_args+=(--pm2-bin "$pm2_bin" --pm2-path "$pm2_path")
      ;;
    *) die "service manager must be systemd or pm2" ;;
  esac
fi
[[ -x "$install_script" ]] || die "peer installer is not executable: $install_script"

if [[ "$validate_only" == true || ${EUID:-$(id -u)} -eq 0 ]]; then
  "$install_script" --binary "$binary" "${install_args[@]}"
else
  command -v sudo >/dev/null || die "sudo is required to install the peer service"
  sudo "$install_script" --binary "$binary" "${install_args[@]}"
fi

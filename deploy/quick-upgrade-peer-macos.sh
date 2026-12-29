#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Download, verify, and safely upgrade one installed macOS peer.

Usage:
  deploy/quick-upgrade-peer-macos.sh [--release <tag|latest>] \
    [--arch <auto|x86_64|aarch64>] [--repo <owner/name>] --instance <name>

The previous binary is retained under /usr/local/libexec/mini-tunnel/backups.
The installed LaunchDaemon configuration and peer identity are preserved.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
release=latest
architecture=auto
repository=ilovn/mini-tunnel
instance=

while (($#)); do
  case "$1" in
    --release|--arch|--repo|--instance)
      (($# >= 2)) || die "$1 needs a value"
      case "$1" in
        --release) release=$2 ;;
        --arch) architecture=$2 ;;
        --repo) repository=$2 ;;
        --instance) instance=$2 ;;
      esac
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ "$(uname -s)" == Darwin ]] || die "macOS peer upgrades require macOS"
[[ "$instance" =~ ^[A-Za-z0-9_-]{1,48}$ ]] || die "provide a valid --instance name"
[[ "$architecture" =~ ^(auto|x86_64|aarch64)$ ]] || die "invalid --arch"
[[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "invalid --repo"
[[ "$release" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || die "invalid --release"

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/mini-tunnel-quick-upgrade.XXXXXX")
cleanup() { rm -rf -- "$temp_dir"; }
trap cleanup EXIT
binary_dir="$temp_dir/download"
"$script_dir/download-peer.sh" --platform macos --release "$release" --arch "$architecture" --repo "$repository" --output-dir "$binary_dir"
binary="$binary_dir/mini-tunnel"
[[ -f "$binary" && -x "$binary" ]] || die "download did not produce an executable mini-tunnel binary"
unset GITHUB_TOKEN GH_TOKEN

if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$script_dir/upgrade_peer_macos.py" --binary "$binary" --instance "$instance"
else
  command -v sudo >/dev/null || die "sudo is required to upgrade the LaunchDaemon"
  sudo env PYTHONDONTWRITEBYTECODE=1 python3 "$script_dir/upgrade_peer_macos.py" --binary "$binary" --instance "$instance"
fi

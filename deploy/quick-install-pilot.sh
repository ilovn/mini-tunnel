#!/usr/bin/env bash
set -Eeuo pipefail

network_id=adc0a2c5-157b-48ea-8a2b-ae731a18fa58
coordinator_url=https://mini-tunnel.szxiot.com
relay_server=193.112.165.176:42001
udp_relay_server=193.112.165.176:42003
stun_server=111.206.174.2:3478
instance=pilot
invite_file=
validate_only=false

usage() {
  cat <<'EOF'
Install one Linux peer into the Mini Tunnel pilot network.

Usage:
  deploy/quick-install-pilot.sh [--invite-token-file <0600-file>] \
    [--instance <name>] [--validate-only]

Without --invite-token-file, the one-time invite is read without echo. The
script uses the prebuilt binary shipped in this architecture-specific bundle;
it does not download or build code.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --invite-token-file)
      (($# >= 2)) || die "--invite-token-file needs a value"
      invite_file=$2
      shift 2
      ;;
    --instance)
      (($# >= 2)) || die "--instance needs a value"
      instance=$2
      shift 2
      ;;
    --validate-only)
      validate_only=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[[ "$instance" =~ ^[a-zA-Z0-9_-]{1,48}$ ]] || die "invalid instance name"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bundle_root=$(cd -- "$script_dir/.." && pwd)
installer="$script_dir/install-peer.sh"
binary="$bundle_root/bin/mini-tunnel"
[[ -r "$installer" && -r "$script_dir/uninstall-peer.sh" ]] || die "deployment scripts are missing from this bundle"
[[ -x "$binary" ]] || die "prebuilt mini-tunnel binary is missing or not executable: $binary"

[[ -r "$bundle_root/ARCH" ]] || die "bundle architecture marker is missing"
bundle_arch=$(cat "$bundle_root/ARCH")
case "$(uname -m):$bundle_arch" in
  x86_64:x86_64|amd64:x86_64|aarch64:aarch64|arm64:aarch64) ;;
  *) die "bundle architecture $bundle_arch does not match host $(uname -m)" ;;
esac

temporary_invite=false
if [[ -z "$invite_file" ]]; then
  [[ -t 0 ]] || die "provide --invite-token-file when standard input is not a terminal"
  invite_file=$(mktemp "${TMPDIR:-/tmp}/mini-tunnel-pilot-invite.XXXXXX")
  chmod 0600 "$invite_file"
  temporary_invite=true
  trap '[[ "$temporary_invite" != true ]] || rm -f -- "$invite_file"' EXIT
  printf 'One-time invite token: ' >&2
  IFS= read -r -s invite_token || die "could not read invite token"
  printf '\n' >&2
  [[ -n "$invite_token" ]] || die "invite token must not be empty"
  printf '%s' "$invite_token" >"$invite_file"
  unset invite_token
fi

install_args=(
  --binary "$binary"
  --network-id "$network_id"
  --coordinator-url "$coordinator_url"
  --invite-token-file "$invite_file"
  --instance "$instance"
  --stun-server "$stun_server"
  --relay-server "$relay_server"
  --udp-relay-server "$udp_relay_server"
)
if [[ "$validate_only" == true ]]; then
  install_args+=(--validate-only)
fi
"$installer" "${install_args[@]}"

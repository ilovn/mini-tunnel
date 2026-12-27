#!/usr/bin/env bash
set -Eeuo pipefail

network_id=
coordinator_url=
relay_server=
udp_relay_server=
stun_server=
instance=peer
invite_file=
validate_only=false

usage() {
  cat <<'EOF'
Install one Linux peer from an architecture-specific Mini Tunnel bundle.

Usage:
  deploy/quick-install-pilot.sh --network-id <uuid> --coordinator-url <https-url> \
    [--relay-server <host:port>] [--udp-relay-server <host:port>] \
    [--stun-server <host:port>] [--invite-token-file <0600-file>] \
    [--instance <name>] [--validate-only]

Without --invite-token-file, the one-time invite is read without echo. The
script uses the prebuilt binary shipped in this architecture-specific bundle;
it does not download or build code.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --network-id)
      (($# >= 2)) || die "--network-id needs a value"
      network_id=$2
      shift 2
      ;;
    --coordinator-url)
      (($# >= 2)) || die "--coordinator-url needs a value"
      coordinator_url=$2
      shift 2
      ;;
    --relay-server)
      (($# >= 2)) || die "--relay-server needs a value"
      relay_server=$2
      shift 2
      ;;
    --udp-relay-server)
      (($# >= 2)) || die "--udp-relay-server needs a value"
      udp_relay_server=$2
      shift 2
      ;;
    --stun-server)
      (($# >= 2)) || die "--stun-server needs a value"
      stun_server=$2
      shift 2
      ;;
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
[[ "$network_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || die "a valid --network-id is required"
[[ "$coordinator_url" == https://* ]] || die "a valid HTTPS --coordinator-url is required"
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
)
[[ -z "$stun_server" ]] || install_args+=(--stun-server "$stun_server")
[[ -z "$relay_server" ]] || install_args+=(--relay-server "$relay_server")
[[ -z "$udp_relay_server" ]] || install_args+=(--udp-relay-server "$udp_relay_server")
if [[ "$validate_only" == true ]]; then
  install_args+=(--validate-only)
fi
"$installer" "${install_args[@]}"

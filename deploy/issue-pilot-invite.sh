#!/usr/bin/env bash
set -Eeuo pipefail

central=ubuntu@193.112.165.176

usage() {
  cat <<'EOF'
Issue a one-time invite for one pilot peer and save it locally with mode 0600.

Usage:
  deploy/issue-pilot-invite.sh <new-local-invite-file>

The script uses the configured SSH key to request a fresh invite from the
Coordinator. It does not print the invite or administrator capability.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

if [[ $# == 1 && ( "$1" == -h || "$1" == --help ) ]]; then
  usage
  exit 0
fi
[[ $# == 1 ]] || { usage >&2; exit 2; }
output_file=$1
[[ ! -e "$output_file" && ! -L "$output_file" ]] || die "refusing to overwrite existing path: $output_file"
command -v ssh >/dev/null || die "ssh is required"

remote_output=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$central" \
  'set -eu
   test -r /data/mini-tunnel/pilot-private/admin.token
   test -x /data/mini-tunnel/mini-tunnel
   admin_token=$(cat /data/mini-tunnel/pilot-private/admin.token)
   test -n "$admin_token"
   MINI_TUNNEL_ADMIN_TOKEN="$admin_token" /data/mini-tunnel/mini-tunnel network invite \
     --network-id adc0a2c5-157b-48ea-8a2b-ae731a18fa58 \
     --coordinator-url https://mini-tunnel.szxiot.com
   unset admin_token') || die "could not issue invite from the Coordinator"

invite_token=$(printf '%s\n' "$remote_output" | sed -n 's/^Invite token (one device, expires in [0-9][0-9]* seconds): //p')
expires_in=$(printf '%s\n' "$remote_output" | sed -n 's/^Invite token (one device, expires in \([0-9][0-9]*\) seconds): .*/\1/p')
unset remote_output
[[ -n "$invite_token" && -n "$expires_in" ]] || die "Coordinator response did not contain a valid one-time invite"

output_dir=$(dirname "$output_file")
output_base=$(basename "$output_file")
[[ -d "$output_dir" ]] || die "output directory does not exist: $output_dir"
temporary_file=$(mktemp "$output_dir/.${output_base}.XXXXXX")
trap 'rm -f -- "$temporary_file"' EXIT
chmod 0600 "$temporary_file"
printf '%s' "$invite_token" >"$temporary_file"
unset invite_token
ln "$temporary_file" "$output_file" || die "refusing to overwrite existing path: $output_file"
rm -f -- "$temporary_file"
trap - EXIT
printf 'One-time invite saved to %s (expires in %s seconds).\n' "$output_file" "$expires_in"

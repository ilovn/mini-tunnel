#!/usr/bin/env bash
set -Eeuo pipefail

ssh_target=
network_id=
coordinator_url=
remote_binary=
remote_admin_token_file=
output_file=

usage() {
  cat <<'EOF'
Issue a one-time invite over SSH and save it locally with mode 0600.

Usage:
  deploy/issue-pilot-invite.sh --ssh-target <user@host> --network-id <uuid> \
    --coordinator-url <https-url> --remote-binary </path/to/mini-tunnel> \
    --remote-admin-token-file </path/to/admin.token> <new-local-invite-file>

The script uses the configured SSH key and an admin-token file already on the
Coordinator host. It does not print the invite or administrator capability.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --ssh-target) (($# >= 2)) || die "--ssh-target needs a value"; ssh_target=$2; shift 2 ;;
    --network-id) (($# >= 2)) || die "--network-id needs a value"; network_id=$2; shift 2 ;;
    --coordinator-url) (($# >= 2)) || die "--coordinator-url needs a value"; coordinator_url=$2; shift 2 ;;
    --remote-binary) (($# >= 2)) || die "--remote-binary needs a value"; remote_binary=$2; shift 2 ;;
    --remote-admin-token-file) (($# >= 2)) || die "--remote-admin-token-file needs a value"; remote_admin_token_file=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --*) die "unknown option: $1" ;;
    *) [[ -z "$output_file" ]] || die "only one output file may be supplied"; output_file=$1; shift ;;
  esac
done
[[ "$ssh_target" =~ ^[a-zA-Z0-9_.@-]+$ ]] || die "valid --ssh-target is required"
[[ "$network_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || die "valid --network-id is required"
[[ "$coordinator_url" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?/?$ ]] || die "valid HTTPS --coordinator-url is required"
[[ "$remote_binary" =~ ^/[a-zA-Z0-9_./-]+$ ]] || die "absolute --remote-binary path is required"
[[ "$remote_admin_token_file" =~ ^/[a-zA-Z0-9_./-]+$ ]] || die "absolute --remote-admin-token-file path is required"
[[ -n "$output_file" ]] || { usage >&2; exit 2; }
[[ ! -e "$output_file" && ! -L "$output_file" ]] || die "refusing to overwrite existing path: $output_file"
command -v ssh >/dev/null || die "ssh is required"

remote_command="set -eu
   test -r '$remote_admin_token_file'
   test -x '$remote_binary'
   admin_token=\$(cat '$remote_admin_token_file')
   test -n \"\$admin_token\"
   MINI_TUNNEL_ADMIN_TOKEN=\"\$admin_token\" '$remote_binary' network invite \
     --network-id '$network_id' \
     --coordinator-url '$coordinator_url'
   unset admin_token"
remote_output=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$ssh_target" "$remote_command") || die "could not issue invite from the Coordinator"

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

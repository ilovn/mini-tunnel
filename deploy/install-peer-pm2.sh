#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Install a prebuilt mini-tunnel Linux peer managed by an existing PM2 daemon.

Usage:
  sudo deploy/install-peer-pm2.sh \
    --binary ./mini-tunnel --network-id <uuid> --coordinator-url <https://host> \
    --invite-token-file <0600-file> [--instance office] \
    [--pm2-user <user>] [--pm2-bin <path>] [--pm2-path <PATH>] \
    [--bind-address 0.0.0.0:42000] [--status-listen 127.0.0.1:42003]

The selected user's PM2 daemon must already be set up to start on boot. PM2 is
not configured with systemd by this installer. The peer binary receives the
CAP_NET_ADMIN file capability so that an unprivileged PM2 process can create
its TUN device and manage overlay routes.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

binary=
network_id=
coordinator_url=
invite_file=
instance=default
bind_address=0.0.0.0:42000
status_listen=127.0.0.1:42003
stun_server=111.206.174.2:3478
relay_server=
udp_relay_server=
coordinator_ca=
pm2_user=${SUDO_USER:-${USER:-}}
pm2_bin=
pm2_path=${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}
validate_only=false

while (($#)); do
  case "$1" in
    --binary) (($# >= 2)) || die "--binary needs a value"; binary=$2; shift 2 ;;
    --network-id) (($# >= 2)) || die "--network-id needs a value"; network_id=$2; shift 2 ;;
    --coordinator-url) (($# >= 2)) || die "--coordinator-url needs a value"; coordinator_url=$2; shift 2 ;;
    --invite-token-file) (($# >= 2)) || die "--invite-token-file needs a value"; invite_file=$2; shift 2 ;;
    --instance) (($# >= 2)) || die "--instance needs a value"; instance=$2; shift 2 ;;
    --bind-address) (($# >= 2)) || die "--bind-address needs a value"; bind_address=$2; shift 2 ;;
    --status-listen) (($# >= 2)) || die "--status-listen needs a value"; status_listen=$2; shift 2 ;;
    --stun-server) (($# >= 2)) || die "--stun-server needs a value"; stun_server=$2; shift 2 ;;
    --relay-server) (($# >= 2)) || die "--relay-server needs a value"; relay_server=$2; shift 2 ;;
    --udp-relay-server) (($# >= 2)) || die "--udp-relay-server needs a value"; udp_relay_server=$2; shift 2 ;;
    --coordinator-ca) (($# >= 2)) || die "--coordinator-ca needs a value"; coordinator_ca=$2; shift 2 ;;
    --pm2-user) (($# >= 2)) || die "--pm2-user needs a value"; pm2_user=$2; shift 2 ;;
    --pm2-bin) (($# >= 2)) || die "--pm2-bin needs a value"; pm2_bin=$2; shift 2 ;;
    --pm2-path) (($# >= 2)) || die "--pm2-path needs a value"; pm2_path=$2; shift 2 ;;
    --validate-only) validate_only=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[[ -n "$binary" && -n "$network_id" && -n "$coordinator_url" && -n "$invite_file" ]] || {
  usage >&2
  die "--binary, --network-id, --coordinator-url, and --invite-token-file are required"
}
[[ "$instance" =~ ^[a-zA-Z0-9_-]{1,48}$ ]] || die "invalid instance name"
[[ "$network_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || die "network ID must be a UUID"
[[ "$coordinator_url" =~ ^https?://[^[:space:]]+$ ]] || die "Coordinator URL must start with http:// or https:// and contain no whitespace"
[[ "$coordinator_url" != *'#'* && "$coordinator_url" != *'"'* && "$coordinator_url" != *'\\'* ]] || die "Coordinator URL contains unsupported characters"
for value_name in bind_address status_listen stun_server relay_server udp_relay_server; do
  value=${!value_name}
  [[ -z "$value" || "$value" =~ ^[a-zA-Z0-9._:/-]+$ || "$value" =~ ^\[[a-fA-F0-9:]+\]:[0-9]{1,5}$ ]] || die "$value_name has unsupported characters"
done
[[ "$bind_address" == *:* ]] || die "bind address must include a port"
[[ "$status_listen" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]] || die "status listener must use IPv4 loopback"
[[ "$stun_server" == *:* ]] || die "STUN server must include a port"
[[ -z "$relay_server" || "$relay_server" == *:* ]] || die "relay server must include a port"
[[ -z "$udp_relay_server" || "$udp_relay_server" == *:* ]] || die "UDP relay server must include a port"
[[ -f "$binary" && -x "$binary" ]] || die "binary must be an executable regular file: $binary"
"$binary" --help >/dev/null || die "binary cannot run on this machine or is not a mini-tunnel CLI"
[[ ! -L "$invite_file" && -f "$invite_file" ]] || die "invite token must be a regular file, not a symlink"
invite_mode=$(stat -c '%a' -- "$invite_file" 2>/dev/null || stat -f '%Lp' "$invite_file") || die "cannot read invite token permissions"
(( (8#$invite_mode & 077) == 0 )) || die "invite token file must deny group/other access (chmod 600)"
[[ -s "$invite_file" ]] || die "invite token file is empty"
if [[ -n "$coordinator_ca" ]]; then
  [[ -f "$coordinator_ca" && ! -L "$coordinator_ca" ]] || die "Coordinator CA must be a regular file, not a symlink"
fi
[[ "$pm2_user" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]] || die "invalid PM2 user"
passwd_entry=$(getent passwd "$pm2_user") || die "PM2 user does not exist: $pm2_user"
IFS=: read -r _ _ _ _ _ pm2_home _ <<<"$passwd_entry"
[[ -n "$pm2_home" && -d "$pm2_home" ]] || die "PM2 user must have an existing home directory"
pm2_group=$(id -gn "$pm2_user") || die "cannot read the PM2 user's primary group"
if [[ -z "$pm2_bin" ]]; then pm2_bin=$(command -v pm2 || true); fi
[[ -n "$pm2_bin" && -x "$pm2_bin" ]] || die "PM2 CLI was not found; install PM2 for the selected user or pass --pm2-bin"
[[ "$pm2_bin" == /* ]] || pm2_bin=$(command -v -- "$pm2_bin")
[[ "$pm2_bin" == /* && -x "$pm2_bin" ]] || die "PM2 CLI path must be an executable absolute path"

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
uninstaller_source="$script_dir/uninstall-peer-pm2.sh"
[[ -r "$uninstaller_source" ]] || die "PM2 uninstaller not found next to installer: $uninstaller_source"

config_dir=/etc/mini-tunnel
config_path="$config_dir/peer-pm2-${instance}.env"
systemd_config_path="$config_dir/peer-${instance}.env"
state_dir="/var/lib/mini-tunnel-pm2/${instance}"
binary_dir="/opt/mini-tunnel/pm2/${instance}"
binary_path="$binary_dir/mini-tunnel"
runner_path="/usr/local/lib/mini-tunnel/pm2/peer-${instance}.sh"
process_name="mini-tunnel-peer-${instance}"
[[ ! -e "$systemd_config_path" ]] || die "systemd peer instance '$instance' already exists; choose another instance name"
[[ ! -e "$config_path" ]] || die "$config_path already exists; refusing to overwrite an enrolled peer configuration"

if [[ "$validate_only" == true ]]; then
  printf 'Inputs valid. No files changed; manager=pm2 user=%s network=%s instance=%s\n' "$pm2_user" "$network_id" "$instance"
  exit 0
fi

[[ ${EUID:-$(id -u)} -eq 0 ]] || die "run as root (for example, sudo deploy/install-peer-pm2.sh ...)"
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable"
for command in runuser flock; do
  command -v "$command" >/dev/null || die "$command is required"
done
if [[ "$pm2_user" != root ]]; then
  for command in setcap getcap; do
    command -v "$command" >/dev/null || die "$command is required for non-root PM2 users (install libcap tools)"
  done
fi
command -v curl >/dev/null || die "curl is required for the local peer status check"
runuser -u "$pm2_user" -- env -i HOME="$pm2_home" USER="$pm2_user" LOGNAME="$pm2_user" PATH="$pm2_path" PM2_HOME="$pm2_home/.pm2" "$pm2_bin" --version >/dev/null || die "PM2 CLI cannot run as user $pm2_user"

lock_dir=/run/mini-tunnel
lock_path="$lock_dir/peer-install-upgrade.lock"
[[ ! -L "$lock_dir" ]] || die "unsafe peer lock directory"
install -d -m 0755 -- "$lock_dir"
[[ ! -L "$lock_path" && ( ! -e "$lock_path" || -f "$lock_path" ) ]] || die "unsafe peer lock file"
(umask 077; touch -- "$lock_path")
exec 9<>"$lock_path"
flock -n 9 || die "another peer install or upgrade is running on this host"

for path in "$binary_dir" "$runner_path"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "refusing to overwrite existing PM2 install path: $path"
done
for path in "$config_dir" /opt/mini-tunnel /opt/mini-tunnel/pm2 /var/lib/mini-tunnel-pm2 \
  /usr/local/lib/mini-tunnel /usr/local/lib/mini-tunnel/pm2; do
  [[ ! -L "$path" ]] || die "unsafe symlink in PM2 install path: $path"
done
if runuser -u "$pm2_user" -- env -i HOME="$pm2_home" USER="$pm2_user" LOGNAME="$pm2_user" PATH="$pm2_path" PM2_HOME="$pm2_home/.pm2" "$pm2_bin" describe "$process_name" >/dev/null 2>&1; then
  die "PM2 process '$process_name' already exists; refusing to overwrite it"
fi

install -d -o root -g root -m 0755 "$config_dir"
install -d -o "$pm2_user" -g "$pm2_group" -m 0700 "$state_dir"
install -d -o root -g root -m 0755 "$binary_dir"
install -d -o root -g root -m 0755 "$(dirname "$runner_path")"
install -o root -g root -m 0755 -- "$binary" "$binary_path"
if [[ "$pm2_user" != root ]]; then
  setcap cap_net_admin+ep "$binary_path" || die "filesystem rejected CAP_NET_ADMIN; install on a filesystem that supports file capabilities"
  getcap "$binary_path" | grep -Fq 'cap_net_admin=ep' || die "could not verify the CAP_NET_ADMIN file capability"
fi

ca_runtime_path=
if [[ -n "$coordinator_ca" ]]; then
  ca_runtime_path="$config_dir/coordinator-ca-pm2-${instance}.pem"
  [[ ! -e "$ca_runtime_path" && ! -L "$ca_runtime_path" ]] || die "refusing to overwrite $ca_runtime_path"
  install -o root -g "$pm2_group" -m 0640 -- "$coordinator_ca" "$ca_runtime_path"
fi

invite_runtime_path="$state_dir/invite-${instance}.token"
install -o "$pm2_user" -g "$pm2_group" -m 0600 -- "$invite_file" "$invite_runtime_path"
join_env=(
  HOME="$state_dir"
  XDG_CONFIG_HOME="$state_dir/.config"
  XDG_DATA_HOME="$state_dir/.local/share"
  MINI_TUNNEL_STATE_DIR="$state_dir"
  MINI_TUNNEL_COORDINATOR_URL="$coordinator_url"
)
[[ -z "$ca_runtime_path" ]] || join_env+=(MINI_TUNNEL_COORDINATOR_CA_CERT_FILE="$ca_runtime_path")
if ! runuser -u "$pm2_user" -- env -i "${join_env[@]}" "$binary_path" network join \
  --network-id "$network_id" --invite-token-file "$invite_runtime_path"; then
  die "network enrollment failed; peer state and token are retained at $state_dir for inspection"
fi
rm -f -- "$invite_runtime_path"

config_tmp=$(mktemp "$config_dir/.peer-pm2-${instance}.env.XXXXXX")
chmod 0600 "$config_tmp"
{
  printf 'NETWORK_ID=%q\nBIND_ADDRESS=%q\nSTUN_SERVER=%q\n' "$network_id" "$bind_address" "$stun_server"
  printf 'STATE_DIR=%q\nBINARY_PATH=%q\nPM2_USER=%q\nPM2_BIN=%q\nPM2_PATH=%q\n' "$state_dir" "$binary_path" "$pm2_user" "$pm2_bin" "$pm2_path"
  printf 'MINI_TUNNEL_COORDINATOR_URL=%q\nMINI_TUNNEL_STATUS_LISTEN=%q\nRUST_LOG=%q\n' "$coordinator_url" "$status_listen" mini_tunnel_agent=info
  [[ -z "$relay_server" ]] || printf 'MINI_TUNNEL_RELAY_SERVER=%q\n' "$relay_server"
  [[ -z "$udp_relay_server" ]] || printf 'MINI_TUNNEL_UDP_RELAY_SERVER=%q\n' "$udp_relay_server"
  [[ -z "$ca_runtime_path" ]] || printf 'MINI_TUNNEL_COORDINATOR_CA_CERT_FILE=%q\n' "$ca_runtime_path"
} >"$config_tmp"
chown root:"$pm2_group" "$config_tmp"
chmod 0640 "$config_tmp"
mv -- "$config_tmp" "$config_path"

runner_tmp=$(mktemp "$(dirname "$runner_path")/.peer-${instance}.XXXXXX")
cat >"$runner_tmp" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
unset MINI_TUNNEL_ADMIN_TOKEN MINI_TUNNEL_INVITE_TOKEN MINI_TUNNEL_COORDINATOR_DATABASE_URL
unset MINI_TUNNEL_RELAY_TICKET_KEY MINI_TUNNEL_RELAY_TICKET_KEY_FILE
unset MINI_TUNNEL_RELAY_PREVIOUS_TICKET_KEY MINI_TUNNEL_RELAY_PREVIOUS_TICKET_KEY_FILE
unset MINI_TUNNEL_SUBNET_ROUTES MINI_TUNNEL_SUBNET_EXPORTS
source $(printf '%q' "$config_path")
export HOME="\$STATE_DIR" XDG_CONFIG_HOME="\$STATE_DIR/.config" XDG_DATA_HOME="\$STATE_DIR/.local/share"
export MINI_TUNNEL_STATE_DIR="\$STATE_DIR" NETWORK_ID BIND_ADDRESS STUN_SERVER
export MINI_TUNNEL_COORDINATOR_URL MINI_TUNNEL_STATUS_LISTEN RUST_LOG
export MINI_TUNNEL_SUBNET_ROUTES MINI_TUNNEL_SUBNET_EXPORTS
EOF
[[ -z "$relay_server" ]] || printf 'export MINI_TUNNEL_RELAY_SERVER\n' >>"$runner_tmp"
[[ -z "$udp_relay_server" ]] || printf 'export MINI_TUNNEL_UDP_RELAY_SERVER\n' >>"$runner_tmp"
[[ -z "$ca_runtime_path" ]] || printf 'export MINI_TUNNEL_COORDINATOR_CA_CERT_FILE\n' >>"$runner_tmp"
cat >>"$runner_tmp" <<'EOF'
exec "$BINARY_PATH" peer tunnel mesh --bind "$BIND_ADDRESS" --network-id "$NETWORK_ID" --stun-server "$STUN_SERVER" --ice --manage-route
EOF
chown root:root "$runner_tmp"
chmod 0755 "$runner_tmp"
mv -- "$runner_tmp" "$runner_path"
install -d -o root -g root -m 0755 /usr/local/lib/mini-tunnel
install -o root -g root -m 0755 -- "$uninstaller_source" /usr/local/lib/mini-tunnel/uninstall-peer-pm2.sh

pm2_run() {
  runuser -u "$pm2_user" -- env -i HOME="$pm2_home" USER="$pm2_user" LOGNAME="$pm2_user" \
    PATH="$pm2_path" PM2_HOME="$pm2_home/.pm2" "$pm2_bin" "$@"
}
pm2_run start "$runner_path" --name "$process_name" --interpreter /bin/bash \
  --cwd /usr/local/lib/mini-tunnel/pm2 --restart-delay 3000 --max-restarts 10

status_url="http://${status_listen}"
ready=false
for _ in {1..25}; do
  if curl -fsS --connect-timeout 1 --max-time 2 "$status_url/status" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  die "PM2 started '$process_name' but peer status did not become ready; inspect with: sudo -u $pm2_user $pm2_bin logs $process_name"
fi
pm2_run save
pm2_run status
cat <<EOF

Peer installed and started by PM2: $process_name
PM2 user:      $pm2_user
Live status:   sudo -u $pm2_user $binary_path peer status --url $status_url
Logs:          sudo -u $pm2_user $pm2_bin logs $process_name
Restart:       sudo -u $pm2_user $pm2_bin restart $process_name
Stop:          sudo -u $pm2_user $pm2_bin stop $process_name
Uninstall:     sudo /usr/local/lib/mini-tunnel/uninstall-peer-pm2.sh --instance $instance
Config:        $config_path
State:         $state_dir (preserved by uninstall)
EOF

#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'USAGE'
Install mini-tunnel Coordinator and/or Relay as isolated Linux systemd services.

Usage:
  sudo deploy/install-server.sh --binary ./mini-tunnel --role coordinator|relay|both \
    [--coordinator-listen 127.0.0.1:8443] [--tls-cert /path/fullchain.pem] \
    [--tls-key /path/privkey.pem] [--setup-origin https://site.example] \
    [--relay-listen 127.0.0.1:42001] [--udp-relay-listen 127.0.0.1:42003] \
    [--validate-only]

The Relay-only install asks for the Coordinator's ticket key with hidden input
unless the shared local key file already exists. The script never builds code.
USAGE
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
path_absent() { [[ ! -e "$1" && ! -L "$1" ]]; }

binary=
role=
coordinator_listen=127.0.0.1:8443
tls_cert=
tls_key=
setup_origin=
relay_listen=127.0.0.1:42001
udp_relay_listen=127.0.0.1:42003
validate_only=false

while (($#)); do
  case "$1" in
    --binary) (($# >= 2)) || die "--binary needs a value"; binary=$2; shift 2 ;;
    --role) (($# >= 2)) || die "--role needs a value"; role=$2; shift 2 ;;
    --coordinator-listen) (($# >= 2)) || die "--coordinator-listen needs a value"; coordinator_listen=$2; shift 2 ;;
    --tls-cert) (($# >= 2)) || die "--tls-cert needs a value"; tls_cert=$2; shift 2 ;;
    --tls-key) (($# >= 2)) || die "--tls-key needs a value"; tls_key=$2; shift 2 ;;
    --setup-origin) (($# >= 2)) || die "--setup-origin needs a value"; setup_origin=$2; shift 2 ;;
    --relay-listen) (($# >= 2)) || die "--relay-listen needs a value"; relay_listen=$2; shift 2 ;;
    --udp-relay-listen) (($# >= 2)) || die "--udp-relay-listen needs a value"; udp_relay_listen=$2; shift 2 ;;
    --validate-only) validate_only=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$binary" && -f "$binary" && -x "$binary" ]] || die "--binary must name an executable regular file"
[[ "$role" == coordinator || "$role" == relay || "$role" == both ]] || die "--role must be coordinator, relay, or both"
valid_endpoint() {
  local value=$1 port
  [[ "$value" =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$ ]] || return 1
  port=${value##*:}
  ((10#$port >= 1 && 10#$port <= 65535)) || return 1
  local host=${value%:*}
  host=${host#[}
  host=${host%]}
  python3 - "$host" <<'PY' >/dev/null 2>&1
import ipaddress
import sys
ipaddress.ip_address(sys.argv[1])
PY
}
if [[ "$role" == coordinator || "$role" == both ]]; then
  valid_endpoint "$coordinator_listen" || die "invalid Coordinator listen endpoint"
  if [[ "$coordinator_listen" != 127.*:* && "$coordinator_listen" != localhost:* && "$coordinator_listen" != '[::1]:'* ]]; then
    [[ -n "$tls_cert" && -n "$tls_key" ]] || die "non-loopback Coordinator listeners require --tls-cert and --tls-key"
    [[ -f "$tls_cert" && -r "$tls_cert" && -f "$tls_key" && -r "$tls_key" ]] || die "TLS certificate and key must be readable regular files"
  elif [[ -n "$tls_cert" || -n "$tls_key" ]]; then
    [[ -n "$tls_cert" && -n "$tls_key" && -f "$tls_cert" && -r "$tls_cert" && -f "$tls_key" && -r "$tls_key" ]] || die "provide readable regular TLS certificate and key files together"
  fi
  if [[ -n "$setup_origin" && ! "$setup_origin" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
    die "--setup-origin must be one exact HTTPS origin without a path"
  fi
fi
if [[ "$role" == relay || "$role" == both ]]; then
  valid_endpoint "$relay_listen" || die "invalid TCP Relay listen endpoint"
  valid_endpoint "$udp_relay_listen" || die "invalid UDP Relay listen endpoint"
fi

if [[ "$validate_only" == true ]]; then
  printf 'Inputs valid. No files changed. Role: %s\n' "$role"
  exit 0
fi
[[ ${EUID:-$(id -u)} -eq 0 ]] || die "run as root (for example, sudo deploy/install-server.sh ...)"
[[ $(uname -s) == Linux ]] || die "server services require Linux"
command -v systemctl >/dev/null || die "systemd is required"
command -v getent >/dev/null || die "getent is required"
systemd_version=$(systemctl --version | awk 'NR == 1 { print $2 }')
[[ "$systemd_version" =~ ^[0-9]+$ ]] && ((systemd_version >= 247)) || die "systemd 247 or newer is required"

config_dir=/etc/mini-tunnel-server
state_dir=/var/lib/mini-tunnel-server
binary_root=/opt/mini-tunnel/server
key_file="$config_dir/relay-ticket-key"
coordinator_unit=/etc/systemd/system/mini-tunnel-server-coordinator.service
relay_unit=/etc/systemd/system/mini-tunnel-server-relay.service
key_temp=
cleanup() { [[ -z "$key_temp" || ! -e "$key_temp" ]] || rm -f -- "$key_temp"; }
trap cleanup EXIT

if [[ "$role" == coordinator || "$role" == both ]]; then
  path_absent "$coordinator_unit" || die "Coordinator service already exists; refusing to overwrite it"
  path_absent "$config_dir/coordinator" && path_absent "$binary_root/coordinator" || die "Coordinator files already exist; refusing to overwrite them"
fi
if [[ "$role" == relay || "$role" == both ]]; then
  path_absent "$relay_unit" || die "Relay service already exists; refusing to overwrite it"
  path_absent "$config_dir/relay" && path_absent "$binary_root/relay" || die "Relay files already exist; refusing to overwrite them"
fi

if [[ -e "$key_file" ]]; then
  [[ -f "$key_file" && ! -L "$key_file" && $(stat -c '%u' "$key_file") == 0 && $(stat -c '%a' "$key_file") == 600 ]] || die "existing Relay ticket key must be a root-owned regular file with mode 0600"
  if ! python3 - "$key_file" <<'PY'
import base64
import sys
try:
    value = open(sys.argv[1], "rb").read()
    decoded = base64.b64decode(value + b"=" * (-len(value) % 4), altchars=b"-_", validate=True)
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if len(decoded) == 32 else 1)
PY
  then
    die "existing Relay ticket key is invalid"
  fi
elif [[ -L "$key_file" ]]; then
  die "refusing to use a symlink as the Relay ticket key"
elif [[ "$role" == coordinator || "$role" == both ]]; then
  install -d -o root -g root -m 0700 "$config_dir"
  key_temp=$(mktemp "$config_dir/.relay-ticket-key.XXXXXX")
  python3 - "$key_temp" <<'PY'
import base64
import secrets
import sys
with open(sys.argv[1], "w", encoding="ascii") as output:
    output.write(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))
PY
  chmod 0600 "$key_temp"
elif [[ "$role" == relay ]]; then
  [[ -t 0 ]] || die "a terminal is required to enter the Relay ticket key securely"
  printf 'Paste the Coordinator Relay ticket key (input hidden): ' >&2
  IFS= read -r -s relay_ticket_key || die "could not read Relay ticket key"
  printf '\n' >&2
  printf '%s' "$relay_ticket_key" | python3 -c 'import base64,sys; value=sys.stdin.buffer.read(); decoded=base64.b64decode(value + b"=" * (-len(value) % 4), altchars=b"-_", validate=True); sys.exit(0 if len(decoded) == 32 else 1)' || die "Relay ticket key must be URL-safe base64 for exactly 32 bytes"
  install -d -o root -g root -m 0700 "$config_dir"
  key_temp=$(mktemp "$config_dir/.relay-ticket-key.XXXXXX")
  printf '%s' "$relay_ticket_key" >"$key_temp"
  unset relay_ticket_key
  chmod 0600 "$key_temp"
fi

if ! getent group mini-tunnel-server >/dev/null; then
  groupadd --system mini-tunnel-server
fi
if ! getent passwd mini-tunnel-server >/dev/null; then
  useradd --system --gid mini-tunnel-server --home-dir "$state_dir" --create-home --shell /usr/sbin/nologin mini-tunnel-server
fi
install -d -o root -g root -m 0755 "$binary_root" "$config_dir"
install -d -o mini-tunnel-server -g mini-tunnel-server -m 0750 "$state_dir"
if [[ -n "$key_temp" ]]; then
  install -o root -g root -m 0600 "$key_temp" "$key_file"
  rm -f "$key_temp"
  key_temp=
fi

install_coordinator() {
  local role_dir="$config_dir/coordinator" program_dir="$binary_root/coordinator" tls_args=() env_line=
  install -d -o root -g root -m 0755 "$role_dir" "$program_dir"
  install -o root -g root -m 0755 "$binary" "$program_dir/mini-tunnel"
  if [[ -n "$tls_cert" ]]; then
    install -d -o root -g mini-tunnel-server -m 0750 "$role_dir/tls"
    install -o root -g mini-tunnel-server -m 0644 "$tls_cert" "$role_dir/tls/fullchain.pem"
    install -o root -g mini-tunnel-server -m 0640 "$tls_key" "$role_dir/tls/privkey.pem"
    tls_args+=("--tls-cert $role_dir/tls/fullchain.pem" "--tls-key $role_dir/tls/privkey.pem")
  fi
  [[ -z "$setup_origin" ]] || env_line="Environment=MINI_TUNNEL_SETUP_ALLOWED_ORIGIN=$setup_origin"
  cat >"$coordinator_unit" <<UNIT
[Unit]
Description=mini-tunnel Coordinator (self-hosted)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mini-tunnel-server
Group=mini-tunnel-server
LoadCredential=relay-ticket-key:$key_file
Environment=MINI_TUNNEL_RELAY_TICKET_KEY_FILE=%d/relay-ticket-key
$env_line
ExecStart=$program_dir/mini-tunnel coordinator serve --listen $coordinator_listen --state-file $state_dir/coordinator-state.json --trusted-proxies 127.0.0.1/32 ${tls_args[*]}
Restart=on-failure
RestartSec=3s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
StateDirectory=mini-tunnel-server
StateDirectoryMode=0750
CapabilityBoundingSet=
AmbientCapabilities=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectKernelLogs=true
ProtectHostname=true
ProtectClock=true
ProtectProc=invisible
ProcSubset=pid
LockPersonality=true
RestrictSUIDSGID=true
RestrictRealtime=true
RestrictNamespaces=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$coordinator_unit"
}

install_relay() {
  local role_dir="$config_dir/relay" program_dir="$binary_root/relay"
  install -d -o root -g root -m 0755 "$role_dir" "$program_dir"
  install -o root -g root -m 0755 "$binary" "$program_dir/mini-tunnel"
  cat >"$relay_unit" <<UNIT
[Unit]
Description=mini-tunnel Relay (self-hosted)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mini-tunnel-server
Group=mini-tunnel-server
LoadCredential=relay-ticket-key:$key_file
Environment=MINI_TUNNEL_RELAY_TICKET_KEY_FILE=%d/relay-ticket-key
ExecStart=$program_dir/mini-tunnel relay serve --listen $relay_listen --udp-listen $udp_relay_listen --metrics-listen 127.0.0.1:42002
Restart=on-failure
RestartSec=3s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
StateDirectory=mini-tunnel-server
StateDirectoryMode=0750
CapabilityBoundingSet=
AmbientCapabilities=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectKernelLogs=true
ProtectHostname=true
ProtectClock=true
ProtectProc=invisible
ProcSubset=pid
LockPersonality=true
RestrictSUIDSGID=true
RestrictRealtime=true
RestrictNamespaces=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitNOFILE=65536
TimeoutStopSec=25s

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$relay_unit"
}

[[ "$role" == relay ]] || install_coordinator
[[ "$role" == coordinator ]] || install_relay
systemctl daemon-reload
if [[ "$role" == coordinator || "$role" == both ]]; then
  systemctl enable --now mini-tunnel-server-coordinator.service
fi
if [[ "$role" == relay || "$role" == both ]]; then
  systemctl enable --now mini-tunnel-server-relay.service
fi
printf 'Installed role: %s\n' "$role"
[[ "$role" == coordinator || "$role" == both ]] && printf 'Coordinator: systemctl status mini-tunnel-server-coordinator.service\n'
[[ "$role" == relay || "$role" == both ]] && printf 'Relay:       systemctl status mini-tunnel-server-relay.service\n'
printf 'Logs:        sudo journalctl -fu mini-tunnel-server-coordinator.service (or mini-tunnel-server-relay.service)\n'
printf 'Ticket key file: %s (keep private; do not paste it into a peer installer)\n' "$key_file"

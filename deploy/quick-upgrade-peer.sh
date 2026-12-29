#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Download and verify one release artifact, then upgrade one or all installed Linux
peer instances. Use --manager pm2 with --instance for a PM2 peer. Batch mode replaces the shared binary once and validates
instances serially, with rollback if any instance fails.

Usage:
  deploy/quick-upgrade-peer.sh [download options] --instance <name> [--health-timeout <seconds>]
  deploy/quick-upgrade-peer.sh [download options] --all-instances [--dry-run] [--health-timeout <seconds>]

Download options (choose exactly one source):
  --release <tag>        Exact published release
  --commit <full-sha>    Successful CI artifact for a source commit
  --run-id <id>          Successful CI artifact for a workflow run
  --arch <auto|x86_64|aarch64>
  --repo <owner/name>

CI artifact mode requires GITHUB_TOKEN in the environment. The downloader
verifies the artifact checksums and, when GitHub CLI is present, Sigstore provenance.
Batch mode downloads and verifies one artifact for all active systemd peer instances
on the host. Dry run prints the exact instances without downloading. The previous
shared binary is retained under /usr/local/lib/mini-tunnel/backups.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
download_args=()
upgrade_args=()
instance=
all_instances=0
manager=systemd
dry_run=0
health_timeout=120
source_count=0
source_description=

while (($#)); do
  case "$1" in
    --release|--commit|--run-id|--arch|--repo)
      (($# >= 2)) || die "$1 needs a value"
      case "$1" in
        --release|--commit|--run-id)
          source_count=$((source_count + 1))
          source_description="$1 $2"
          ;;
      esac
      if [[ "$1" == --release && "$2" == latest ]]; then
        die "peer upgrades require a fixed release tag; 'latest' may be older than the installed build"
      fi
      download_args+=("$1" "$2")
      shift 2
      ;;
    --instance|--health-timeout)
      (($# >= 2)) || die "$1 needs a value"
      upgrade_args+=("$1" "$2")
      [[ "$1" != --instance ]] || instance=$2
      [[ "$1" != --health-timeout ]] || health_timeout=$2
      shift 2
      ;;
    --manager)
      (($# >= 2)) || die "$1 needs a value"
      manager=$2
      [[ "$manager" == systemd || "$manager" == pm2 ]] || die "invalid peer manager"
      upgrade_args+=("$1" "$2")
      shift 2
      ;;
    --all-instances)
      all_instances=1
      upgrade_args+=(--all-instances)
      shift
      ;;
    --dry-run)
      dry_run=1
      upgrade_args+=(--dry-run)
      shift
      ;;
    --binary) die "--binary is selected by the verified downloader" ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1" ;;
  esac
done

if (( all_instances )); then
  [[ "$manager" == systemd ]] || die "PM2 upgrades require --instance"
  [[ -z "$instance" ]] || die "choose either --instance or --all-instances"
else
  [[ -n "$instance" ]] || die "--instance or --all-instances is required"
  [[ "$instance" =~ ^[A-Za-z0-9_-]{1,48}$ ]] || die "invalid instance name"
  (( dry_run == 0 )) || die "--dry-run is available with --all-instances"
fi
[[ "$health_timeout" =~ ^[1-9][0-9]{0,2}$ ]] || die "--health-timeout must be a positive integer"
(( health_timeout <= 300 )) || die "--health-timeout must not exceed 300 seconds"
(( source_count == 1 )) || die "select exactly one explicit source: --release, --commit, or --run-id"
[[ "$(uname -s)" == Linux ]] || die "systemd peer upgrades require Linux"
for argument in "${upgrade_args[@]}"; do
  [[ "$argument" != "--binary" ]] || die "--binary is selected by the verified downloader"
done

if (( dry_run )); then
  printf 'Dry run for source %s.\n' "$source_description"
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    python3 "$script_dir/upgrade_peer.py" "${upgrade_args[@]}" --health-timeout "$health_timeout"
  else
    command -v sudo >/dev/null || die "sudo is required to inspect systemd peer instances"
    sudo python3 "$script_dir/upgrade_peer.py" "${upgrade_args[@]}" --health-timeout "$health_timeout"
  fi
  exit 0
fi

temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/mini-tunnel-quick-upgrade.XXXXXX")
cleanup() { rm -rf -- "$temp_dir"; }
trap cleanup EXIT

binary_dir="$temp_dir/download"
"$script_dir/download-peer.sh" --output-dir "$binary_dir" "${download_args[@]}"
binary="$binary_dir/mini-tunnel"
[[ -f "$binary" && -x "$binary" ]] || die "download did not produce an executable mini-tunnel binary"
unset GITHUB_TOKEN GH_TOKEN

if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
  python3 "$script_dir/upgrade_peer.py" --binary "$binary" "${upgrade_args[@]}"
else
  command -v sudo >/dev/null || die "sudo is required to upgrade the systemd peer service"
  sudo python3 "$script_dir/upgrade_peer.py" --binary "$binary" "${upgrade_args[@]}"
fi

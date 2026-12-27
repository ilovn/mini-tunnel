#!/usr/bin/env bash
set -Eeuo pipefail

die() { printf 'attestation verification failed: %s\n' "$*" >&2; exit 1; }
[[ $# == 5 ]] || die "usage: verify-peer-attestation-optional.sh <archive> <repository> <ci.yml|release.yml> <source-ref> <source-commit>"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if command -v gh >/dev/null 2>&1 && gh attestation verify --help >/dev/null 2>&1; then
  printf 'Verifying GitHub Sigstore provenance...\n' >&2
  exec "$script_dir/verify-peer-attestation.sh" "$@"
fi

printf 'Warning: gh is unavailable; Sigstore provenance was not verified. SHA-256 checks passed.\n' >&2

#!/usr/bin/env bash
set -euo pipefail

# Fails if open-source-ready graft-client contains private server references or leaked secrets.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root_dir}"

fail=0
check_absent() {
  local pattern="$1"
  local label="$2"
  if grep -rnE "${pattern}" cmd internal protocol extensions plugins README.md PLAYBOOK.md go.mod 2>/dev/null \
    | grep -v "check-oss-hygiene.sh" \
    | grep -v "100\\.64\\.0\\.0/10"; then
    echo "OSS hygiene violation (${label}): matched ${pattern}" >&2
    fail=1
  fi
}

check_absent "github\\.com/sautille-stroke/graft" "legacy private module import"
check_absent "103\\.236\\.[0-9]+\\.[0-9]+" "internal server IP"
check_absent "8\\.138\\.167\\.168" "edge gateway IP"
check_absent "-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----" "embedded private key"

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "oss-hygiene OK"

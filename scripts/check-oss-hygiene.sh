#!/usr/bin/env bash
set -euo pipefail

# Fails if open-source-ready graft-client contains private server references or leaked secrets.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root_dir}"

fail=0
check_absent() {
  local pattern="$1"
  local label="$2"
  if grep -rnE \
    --exclude-dir=node_modules \
    --exclude-dir=dist \
    --exclude-dir=dist-electron \
    "${pattern}" \
    cmd internal protocol extensions plugins desktop scripts skills README.md PLAYBOOK.md AGENTS.md CLAUDE.md go.mod .gitattributes .gitignore 2>/dev/null \
    | grep -v "check-oss-hygiene.sh" \
    | grep -v "100\\.64\\.0\\.0/10" \
    | grep -v "demo_local_token_not_for_production"; then
    echo "OSS hygiene violation (${label}): matched ${pattern}" >&2
    fail=1
  fi
}

check_absent "github\\.com/sautille-stroke/graft" "legacy private module import"
check_absent "103\\.236\\.[0-9]+\\.[0-9]+" "internal server IP"
check_absent "8\\.138\\.167\\.168" "edge gateway IP"
check_absent "-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----" "embedded private key"
check_absent "(^|[^A-Za-z0-9_])(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}([^A-Za-z0-9_]|$)" "embedded GitHub token"
check_absent "(^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}([^A-Za-z0-9_]|$)" "embedded GitHub fine-grained token"
check_absent "(^|[^A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,}([^A-Za-z0-9_-]|$)" "embedded GitLab token"
check_absent "(^|[^A-Za-z0-9_])gagt1_[A-Za-z0-9_-]{12,}([^A-Za-z0-9_-]|$)" "embedded graft agent token"
check_absent "(^|[^A-Za-z0-9_])gplg1_[A-Za-z0-9_-]{12,}([^A-Za-z0-9_-]|$)" "embedded graft plugin token"
check_absent "(^|[^A-Za-z0-9_])AKIA[0-9A-Z]{16}([^A-Za-z0-9_]|$)" "embedded AWS access key"
check_absent "(^|[^A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}([^A-Za-z0-9_-]|$)" "embedded Google API key"

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "oss-hygiene OK"

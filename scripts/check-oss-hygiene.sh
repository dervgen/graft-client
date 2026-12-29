#!/usr/bin/env bash
set -euo pipefail

# Fails if open-source-ready graft-client contains private server references or leaked secrets.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root_dir}"

scan_paths=()
for candidate in \
  cmd internal extensions plugins desktop deploy scripts skills docs \
  README.md PLAYBOOK.md AGENTS.md CLAUDE.md go.mod .gitattributes .gitignore; do
  if [[ -e "${candidate}" ]]; then
    scan_paths+=("${candidate}")
  fi
done

fail=0
check_absent() {
  local pattern="$1"
  local label="$2"
  local matches=""
  matches="$(grep -rnE \
    --exclude-dir=node_modules \
    --exclude-dir=dist \
    --exclude-dir=dist-electron \
    "${pattern}" \
    "${scan_paths[@]}" 2>/dev/null \
    | grep -v "check-oss-hygiene.sh" \
    | grep -v "100\\.64\\.0\\.0/10" \
    | grep -v "demo_local_token_not_for_production" || true)"
  if [[ -n "${matches}" ]]; then
    printf '%s\n' "${matches}" >&2
    echo "OSS hygiene violation (${label}): matched ${pattern}" >&2
    fail=1
  fi
}

# Extra organization-specific deny patterns (e.g. private module paths or internal IPs)
# are injected out-of-band via CI secrets in GRAFT_OSS_DENY_PATTERNS rather than stored in source.
if [[ -n "${GRAFT_OSS_DENY_PATTERNS:-}" ]]; then
  while IFS= read -r extra_pattern; do
    [[ -z "${extra_pattern}" ]] && continue
    check_absent "${extra_pattern}" "extra deny pattern"
  done <<< "${GRAFT_OSS_DENY_PATTERNS}"
fi
check_absent "FAKE_SENTINEL" "internal test sentinel marker"
check_absent "([A-Za-z0-9-]+\\.)+dervgen\\.com" "private internal service domain"
check_absent "100\\.64\\.0\\.[0-9]+" "private mesh CGNAT host IP"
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

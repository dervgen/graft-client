#!/usr/bin/env bash
set -euo pipefail

# Verifies high-signal SSOT counts, versions, and catalog parity in graft-client.
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root_dir}"

fail=0
check_contains() {
  local file="$1"
  local pattern="$2"
  local label="$3"
  if ! grep -Fq -- "${pattern}" "${file}"; then
    echo "SSOT mismatch in ${file} (${label}): expected to find '${pattern}'" >&2
    fail=1
  fi
}

graft_common_ver="$(awk '$1 == "github.com/dervgen/graft-common" {print $2; exit}' go.mod)"
if [[ -z "${graft_common_ver}" ]]; then
  echo "failed to extract github.com/dervgen/graft-common version from go.mod" >&2
  exit 1
fi

version="$(tr -d '[:space:]' < VERSION)"
if [[ -z "${version}" ]]; then
  echo "failed to read VERSION" >&2
  exit 1
fi

tools_json="protocol/tools.json"
if [[ ! -f "${tools_json}" ]]; then
  if [[ -n "${GRAFT_COMMON_DIR:-}" && -f "${GRAFT_COMMON_DIR}/protocol/tools.json" ]]; then
    tools_json="${GRAFT_COMMON_DIR}/protocol/tools.json"
  else
    common_dir="$(go list -m -f '{{.Dir}}' github.com/dervgen/graft-common 2>/dev/null || true)"
    if [[ -z "${common_dir}" || ! -f "${common_dir}/protocol/tools.json" ]]; then
      go mod download github.com/dervgen/graft-common >/dev/null 2>&1 || true
      common_dir="$(go list -m -f '{{.Dir}}' github.com/dervgen/graft-common 2>/dev/null || true)"
    fi
    if [[ -n "${common_dir}" && -f "${common_dir}/protocol/tools.json" ]]; then
      tools_json="${common_dir}/protocol/tools.json"
    elif [[ -f "../graft-common/protocol/tools.json" ]]; then
      tools_json="../graft-common/protocol/tools.json"
    fi
  fi
fi

tool_count="$(python3 - "${tools_json}" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
print(sum(1 for t in doc.get("active_tools", []) if t.get("scope") == "agent"))
PY
)"

preset_count="$(python3 - "plugins/catalog.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
items = doc.get("presets", doc) if isinstance(doc, dict) else doc
print(len(items))
PY
)"

check_contains "AGENTS.md" "(\`${graft_common_ver}\`)" "AGENTS graft-common version"
check_contains "AGENTS.md" "${tool_count}-tool local executor" "AGENTS tool count"
check_contains "AGENTS.md" "${preset_count} open-source MCP presets" "AGENTS preset count"
check_contains "README.md" "${tool_count} core development tools" "README tool count"
check_contains "README.md" "${preset_count} open-source MCP presets" "README preset count"
check_contains "README.md" "v${version}" "README release version"
check_contains "desktop/package.json" "\"version\": \"${version}\"" "desktop/package.json version"
check_contains "extensions/graft-web-plugin/README.md" "${tool_count} tools" "extension README tool count"
check_contains "skills/graft-client-install/SKILL.md" "v${version}" "install skill version"

if ! cmp -s "plugins/catalog.json" "internal/agent/plugin_catalog.json"; then
  echo "SSOT mismatch: internal/agent/plugin_catalog.json differs from plugins/catalog.json" >&2
  fail=1
fi

# Verify extensions/graft-web-plugin/shared/tools.js stays in sync with graft-common/protocol/tools.json.
if command -v node >/dev/null 2>&1 && [[ -f "extensions/graft-web-plugin/test/validate.mjs" ]]; then
  if ! node extensions/graft-web-plugin/test/validate.mjs >/dev/null; then
    echo "SSOT mismatch: extensions/graft-web-plugin/shared/tools.js failed validate.mjs drift check" >&2
    fail=1
  fi
fi

# Repository hygiene: forbid stray or committed .gotmp-* Go build cache directories.
if compgen -G ".gotmp-*" >/dev/null; then
  echo "Repository hygiene violation: .gotmp-* directory present in working tree; run 'just clean' and never commit Go build caches" >&2
  fail=1
fi

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "ssot-check OK: version=${version} graft_common=${graft_common_ver} tools=${tool_count} presets=${preset_count} plugin_catalog=identical"

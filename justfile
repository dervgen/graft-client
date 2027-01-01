set shell := ["bash", "-euo", "pipefail", "-c"]

export GOTOOLCHAIN := "local"

version := env_var_or_default("VERSION", `cat VERSION 2>/dev/null || echo "1.20.7"`)
git_commit := `c=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown"); if [ "$c" != "unknown" ] && [ -n "$(git status --porcelain 2>/dev/null)" ]; then echo "${c}-dirty"; else echo "$c"; fi`
update_pubkeys := env_var_or_default("GRAFT_UPDATE_PUBKEYS", "")
update_manifest_url := env_var_or_default("GRAFT_UPDATE_MANIFEST_URL", "https://graft.somlab.top/downloads/channels/%s/manifest.json")
# Prefer an external short temp root (GRAFT_GOTMP_ROOT, short TMPDIR, or /tmp) whenever >= 2 GiB is free so repo working trees stay clean;
# use a short directory prefix (gc.XXXXXX) so AF_UNIX t.TempDir() sockets never overflow the 104/108-byte sun_path limit,
# and fall back to $PWD/.gotmp-$$ (gitignored + EXIT-trapped) only inside compact bwrap tmpfs sandboxes.
# Reuse persistent host GOCACHE / GOLANGCI_LINT_CACHE (${XDG_CACHE_HOME:-$HOME/.cache}/{go-build,golangci-lint}) whenever writable
# with >= 2 GiB free (GRAFT_CACHE_MIN_KB default 2097152), falling back to ephemeral $d/c and $d/l only in tight/unwritable sandboxes.
gotmp_setup := 'if [ -n "${GRAFT_GOTMP_ROOT:-}" ]; then base="$GRAFT_GOTMP_ROOT"; mkdir -p "$base"; elif [ -n "${TMPDIR:-}" ] && [ "${#TMPDIR}" -le 20 ] && [ -d "${TMPDIR}" ] && [ -w "${TMPDIR}" ]; then base="${TMPDIR%/}"; base="${base:-/}"; elif [ -d /tmp ] && [ -w /tmp ]; then base="/tmp"; else base="${TMPDIR:-/tmp}"; fi; base_avail="$(df -Pk "$base" 2>/dev/null | awk "NR==2{print \$4+0}" || true)"; if [ -z "${GRAFT_GOTMP_ROOT:-}" ] && { [ ! -w "$base" ] || [ "${base_avail:-0}" -lt 2097152 ]; }; then d="$PWD/.gotmp-$$"; gotmp="$d/t"; else d="$(mktemp -d "${base%/}/gc.XXXXXX")"; gotmp="$base"; fi; mkdir -p "$d/t"; trap "chmod -R u+w \"$d\" 2>/dev/null || true; rm -rf \"$d\"" EXIT; _graft_resolve_cache() { local cand="$1" fb="$2" min_kb="${GRAFT_CACHE_MIN_KB:-2097152}" probe="" parent="" avail="" tf=""; if [ "$cand" = "off" ]; then printf "%s" "off"; return 0; fi; if [ -n "$cand" ]; then probe="$cand"; while [ -n "$probe" ] && [ ! -e "$probe" ]; do parent="${probe%/*}"; if [ "$parent" = "$probe" ]; then probe="."; break; fi; probe="${parent:-/}"; done; if [ -n "$probe" ] && [ -e "$probe" ]; then avail="$(df -Pk "$probe" 2>/dev/null | awk "NR==2{print \$4+0}" || true)"; if [ "${avail:-0}" -ge "$min_kb" ] && mkdir -p "$cand" 2>/dev/null && [ -d "$cand" ] && [ -w "$cand" ]; then tf="$cand/.graft-cache-probe.$$.$RANDOM"; if ( : > "$tf" ) 2>/dev/null; then rm -f "$tf" 2>/dev/null || true; printf "%s" "$cand"; return 0; fi; fi; fi; fi; mkdir -p "$fb"; printf "%s" "$fb"; }; cache_root="${XDG_CACHE_HOME:-${HOME:+$HOME/.cache}}"; cache_root="${cache_root%/}"; gocache="$(_graft_resolve_cache "${GOCACHE:-${cache_root:+$cache_root/go-build}}" "$d/c")" && lintcache="$(_graft_resolve_cache "${GOLANGCI_LINT_CACHE:-${cache_root:+$cache_root/golangci-lint}}" "$d/l")" && export GOCACHE="$gocache" GOLANGCI_LINT_CACHE="$lintcache" GOTMPDIR="$gotmp"'
gotmp_test_tmpdir := 'tmp_env=""; tmp_avail="$(df -Pk /tmp 2>/dev/null | awk "NR==2{print \$4+0}" || true)"; if [ "${tmp_avail:-0}" -lt 1048576 ] && [ "${#d}" -lt 20 ]; then tmp_env="$d/t"; elif [ -z "${TMPDIR:-}" ] || { [ "${#TMPDIR}" -gt 20 ] && [ -d /tmp ] && [ -w /tmp ]; }; then tmp_env="/tmp"; fi; export TMPDIR="${tmp_env:-${TMPDIR:-/tmp}}"'

default:
    @just --list

fmt:
    gofmt -s -w cmd internal plugins scripts

fmt-check:
    test -z "$(gofmt -s -l cmd internal plugins scripts)"

vet:
    {{gotmp_setup}} && go vet -buildvcs=false ./...

lint:
    {{gotmp_setup}} && golangci-lint run ./...

# Keep TMPDIR short (/tmp) on normal hosts so t.TempDir() avoids AF_UNIX 108-byte sun_path overflow and .git parent leakage;
# only route TMPDIR into $d/t inside compact bwrap tmpfs sandboxes (< 1 GiB free on /tmp and short $d).
# Reuses persistent GOCACHE for incremental package + test caching; pass `-count=1` or use `just test-nocache` / `just test-race` for uncached runs.
test *flags:
    {{gotmp_setup}} && {{gotmp_test_tmpdir}} && CGO_ENABLED=0 go test -buildvcs=false {{flags}} ./...

test-nocache:
    {{gotmp_setup}} && {{gotmp_test_tmpdir}} && CGO_ENABLED=0 go test -buildvcs=false -count=1 ./...

test-race:
    {{gotmp_setup}} && {{gotmp_test_tmpdir}} && CGO_ENABLED=1 go test -buildvcs=false -race -count=1 ./...

build-all:
    #!/usr/bin/env bash
    set -euo pipefail
    {{gotmp_setup}}
    pids=()
    names=()
    (CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false ./...) &
    pids+=($!); names+=("linux/amd64")
    (CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false ./...) &
    pids+=($!); names+=("darwin/arm64")
    (CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false ./...) &
    pids+=($!); names+=("windows/amd64")
    (CGO_ENABLED=0 go build -buildvcs=false -o "$d/graft-demo-mock-console" ./scripts/demo_mock_console.go) &
    pids+=($!); names+=("demo_mock_console")
    rc=0
    for i in "${!pids[@]}"; do
      if ! wait "${pids[$i]}"; then
        echo "build-all failed: ${names[$i]}" >&2
        rc=1
      fi
    done
    exit "$rc"

clean:
    rm -rf .gotmp-* bin dist

desktop-check:
    cd desktop && pnpm install --frozen-lockfile && pnpm run lint && pnpm run typecheck && pnpm run check && pnpm run build && pnpm run test

ext-check:
    node extensions/graft-web-plugin/scripts/build-mv3.mjs
    node --test extensions/graft-web-plugin/test/*.test.mjs
    node extensions/graft-web-plugin/test/validate.mjs --require-dist

ext-e2e:
    node extensions/graft-web-plugin/test/e2e-chrome.mjs

playwright-test:
    node --test plugins/playwright/test/*.test.mjs

ssot-check:
    bash scripts/check-ssot-sync.sh

hygiene:
    bash scripts/check-oss-hygiene.sh

# Build signed-update-ready cross-platform release binaries into dist/.
# Requires GRAFT_UPDATE_PUBKEYS (comma-separated 64-hex Ed25519 public keys).
release:
    #!/usr/bin/env bash
    set -euo pipefail
    pubkeys='{{update_pubkeys}}'
    manifest_url='{{update_manifest_url}}'
    if [[ -z "${pubkeys// }" ]]; then
      echo "error: GRAFT_UPDATE_PUBKEYS is required for release builds (fail-closed)." >&2
      echo "Generate an offline keypair with: go run ./scripts/sign_release.go keygen -priv-out <offline-path> -pub-out <pub-path>" >&2
      exit 1
    fi
    go run ./scripts/sign_release.go validate-pubkeys -pubkey-hex "${pubkeys}"
    rm -rf dist
    mkdir -p dist
    ldflags="-s -w -X 'main.version={{version}}' -X 'main.commit={{git_commit}}' -X 'github.com/dervgen/graft-client/internal/agent.DefaultUpdatePubKeys=${pubkeys}' -X 'github.com/dervgen/graft-client/internal/agent.DefaultUpdateManifestURL=${manifest_url}'"
    targets=("linux/amd64" "linux/arm64" "darwin/amd64" "darwin/arm64" "windows/amd64" "windows/arm64")
    for t in "${targets[@]}"; do
      os="${t%/*}"
      arch="${t#*/}"
      ext=""
      if [[ "${os}" == "windows" ]]; then ext=".exe"; fi
      out="dist/graft-agent-${os}-${arch}${ext}"
      echo "building ${out}"
      CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -trimpath -ldflags="${ldflags}" -o "${out}" ./cmd/graft-agent
    done
    (cd dist && find . -type f ! -name 'SHA256SUMS' | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS)
    echo "Release binaries ready in dist/ (sign manifest with: go run ./scripts/sign_release.go sign ...)"

check: ssot-check fmt-check vet lint test-race build-all hygiene

check-all: check desktop-check ext-check playwright-test

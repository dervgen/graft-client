set shell := ["bash", "-euo", "pipefail", "-c"]

export GOTOOLCHAIN := "local"

version := env_var_or_default("VERSION", `cat VERSION 2>/dev/null || echo "1.20.2"`)
git_commit := `c=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown"); if [ "$c" != "unknown" ] && [ -n "$(git status --porcelain 2>/dev/null)" ]; then echo "${c}-dirty"; else echo "$c"; fi`
update_pubkeys := env_var_or_default("GRAFT_UPDATE_PUBKEYS", "")
update_manifest_url := env_var_or_default("GRAFT_UPDATE_MANIFEST_URL", "https://graft.somlab.top/downloads/channels/%s/manifest.json")
# Prefer an external temp root (GRAFT_GOTMP_ROOT or TMPDIR/tmp) whenever >= 2 GiB is free so repo working trees stay clean;
# use a short directory prefix (gc.XXXXXX) so AF_UNIX t.TempDir() sockets never overflow the 108-byte sun_path limit,
# and fall back to $PWD/.gotmp-$$ (gitignored + EXIT-trapped) only inside compact bwrap tmpfs sandboxes.
gotmp_setup := 'base="${GRAFT_GOTMP_ROOT:-${TMPDIR:-/tmp}}" && if [ -z "${GRAFT_GOTMP_ROOT:-}" ] && [ "$(df -Pk "$base" 2>/dev/null | awk "NR==2{print \$4+0}")" -lt 2097152 ]; then d="$PWD/.gotmp-$$"; else d="$(mktemp -d "$base/gc.XXXXXX")"; fi && mkdir -p "$d/c" "$d/t" "$d/l" && trap "chmod -R u+w \"$d\" 2>/dev/null || true; rm -rf \"$d\"" EXIT'

default:
    @just --list

fmt:
    gofmt -s -w cmd internal plugins scripts

fmt-check:
    test -z "$(gofmt -s -l cmd internal plugins scripts)"

vet:
    {{gotmp_setup}} && GOCACHE="${GOCACHE:-$d/c}" GOTMPDIR="$d/t" go vet -buildvcs=false ./...

lint:
    {{gotmp_setup}} && GOCACHE="${GOCACHE:-$d/c}" GOTMPDIR="$d/t" GOLANGCI_LINT_CACHE="${GOLANGCI_LINT_CACHE:-$d/l}" golangci-lint run ./...

# Keep TMPDIR short (/tmp) on normal hosts so t.TempDir() avoids AF_UNIX 108-byte sun_path overflow and .git parent leakage;
# only route TMPDIR into $d/t inside compact bwrap tmpfs sandboxes (< 1 GiB free on /tmp and short $d).
test:
    {{gotmp_setup}} && tmp_env="" && if [ "$(df -Pk /tmp 2>/dev/null | awk 'NR==2{print $4+0}')" -lt 1048576 ] && [ "${#d}" -lt 20 ]; then tmp_env="$d/t"; fi && GOCACHE="${GOCACHE:-$d/c}" GOTMPDIR="$d/t" TMPDIR="${tmp_env:-${TMPDIR:-/tmp}}" CGO_ENABLED=0 go test -buildvcs=false -count=1 ./...

test-race:
    {{gotmp_setup}} && tmp_env="" && if [ "$(df -Pk /tmp 2>/dev/null | awk 'NR==2{print $4+0}')" -lt 1048576 ] && [ "${#d}" -lt 20 ]; then tmp_env="$d/t"; fi && GOCACHE="${GOCACHE:-$d/c}" GOTMPDIR="$d/t" TMPDIR="${tmp_env:-${TMPDIR:-/tmp}}" CGO_ENABLED=1 go test -buildvcs=false -race -count=1 ./...

build-all:
    {{gotmp_setup}} && GOCACHE="${GOCACHE:-$d/c}" GOTMPDIR="$d/t" bash -euo pipefail -c '\
      CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false ./... && \
      CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false ./... && \
      CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false ./... && \
      CGO_ENABLED=0 go build -buildvcs=false -o "'"$d"'/graft-demo-mock-console" ./scripts/demo_mock_console.go'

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

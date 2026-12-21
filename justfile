set shell := ["bash", "-euo", "pipefail", "-c"]

export GOTOOLCHAIN := "local"

default:
    @just --list

fmt:
    gofmt -s -w cmd internal protocol scripts

fmt-check:
    test -z "$(gofmt -s -l cmd internal protocol scripts)"

vet:
    go vet ./...

lint:
    golangci-lint run ./...

test:
    CGO_ENABLED=0 go test -count=1 ./...

test-race:
    CGO_ENABLED=1 go test -race -count=1 ./...

build-all:
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./...
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
    CGO_ENABLED=0 go build -o /tmp/graft-demo-mock-console ./scripts/demo_mock_console.go && rm -f /tmp/graft-demo-mock-console

desktop-check:
    cd desktop && pnpm install --frozen-lockfile && pnpm run lint && pnpm run typecheck && pnpm run check && pnpm run build && pnpm run test

ext-check:
    node --test extensions/graft-web-plugin/test/*.test.mjs
    node extensions/graft-web-plugin/test/validate.mjs

ext-e2e:
    node extensions/graft-web-plugin/test/e2e-chrome.mjs

playwright-test:
    node --test plugins/playwright/test/*.test.mjs

hygiene:
    bash scripts/check-oss-hygiene.sh

check: fmt-check vet lint test-race build-all hygiene

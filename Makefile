.PHONY: build test lint fmt install-hooks build-agent build-controller build-ui dev-ui

build:
	cargo build --workspace
	pnpm build

test:
	cargo test --workspace

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	pnpm lint
	pnpm typecheck

fmt:
	cargo fmt --all
	pnpm --filter @netqmon/controller-ui exec eslint . --fix

install-hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks installed. Rust formatting will be checked before each commit."

build-agent:
	cargo build --package netqmon-agent

build-controller:
	cargo build --package netqmon-collector

build-ui:
	pnpm build

dev-ui:
	pnpm dev:ui

.PHONY: check-quick check-changed check-full check-docs check-hardware
check-quick check-changed check-full check-docs check-hardware:
	@python3 scripts/checks/gate.py $(@:check-%=%)

.PHONY: check-branch check-worktree
check-branch:
	@python3 scripts/checks/contracts.py branch

check-worktree:
	@set -eu; \
	branch=$$(git symbolic-ref -q --short HEAD) || { echo "Create a topic branch before editing." >&2; exit 1; }; \
	test "$$branch" != main || { echo "Use a topic branch for development." >&2; exit 1; }; \
	python3 scripts/checks/contracts.py branch "$$branch"; \
	test "$$(git rev-parse --path-format=absolute --git-dir)" != "$$(git rev-parse --path-format=absolute --git-common-dir)" || { echo "Create a linked worktree before editing." >&2; exit 1; }; \
	echo "Development worktree: $$branch"

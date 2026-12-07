# Contributing to NetQmon

Thank you for your interest in contributing to NetQmon! We welcome community contributions, bug reports, documentation enhancements, and feature suggestions.

## Development Setup

Start with the [system map](docs/architecture.md) and [development workflow](docs/development.md).
Use the Rust stable toolchain, Python 3.11+, and Node 22 with the pnpm version in package.json.
Run `pnpm install --frozen-lockfile` for frontend work. The optional formatting hook is installed with `make install-hooks` (Git hook configuration may be shared between worktrees).

Run `make check-quick` before editing and `BASE=main make check-changed` before submission.
See [testing](docs/testing.md) for Linux, service and device requirements. Use conventional commit subjects and record actual results in the PR template.

## Reporting Issues

* Check existing issues to see if your problem or suggestion has already been discussed.
* Use the appropriate issue template (Bug Report or Feature Request).
* For security-sensitive issues, please follow our [Security Policy](SECURITY.md) instead of public issue trackers.

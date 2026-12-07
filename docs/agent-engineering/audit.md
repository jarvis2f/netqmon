# Agent-engineering audit

Snapshot: 2026-12-07. Baseline is `d85d088` (the worktree also contains the agent-facilities edits). Evidence is checked-in files, Git history, GitHub closed-issue API output, and the default branches of [deepseek-harness](https://github.com/deepseek-ai/deepseek-harness) and [dsh-superagent-prototype](https://github.com/deepseek-ai/dsh-superagent-prototype).

## 1. CI and release gates

`.github/workflows/ci.yml` has path filters, a version contract, Rust fmt/check/clippy/test, BPF context/token checks, privileged qdisc and sampling tests, collector feature checks, and UI/container checks. `openwrt.yml` blocks x86_64, aarch64 and armv7hf release artifacts; riscv64 is explicitly candidate and `continue-on-error`. Docker tags validate the Cargo version. The main gate caveat is host dependence: root, `unshare`, BPF, qdisc/IFB, iperf3, nftables and matching Linux tools are required. Local docs should distinguish ordinary tests from privileged gates.

## 2. Tests and benchmarks

Coverage includes Rust tests, shell/Python integration for flow lifecycle, interfaces, proxy, DNS, recognition, OpenWrt packaging/upgrades, release manifest/version tests and Playwright E2E. `scripts/benchmark/` provides deterministic synthetic data, process/storage metrics, accuracy scoring and a Debian 12 `systemd-run` baseline constrained to 2 CPU/1 GiB. Its README requires three sequential runs and a median, and labels macOS non-official. No workflow runs or trends these baselines; results are operator evidence. Accuracy replay has an explicit historical loadgen compatibility point (`e09bc5a`).

## 3. Hardware and eBPF validation

`scripts/test/validate-hardware.sh` probes architecture/OpenWrt, BPF modules, bpffs, agent version/doctor and a five-second `br-lan` smoke run. It is diagnostic and best-effort, not a release gate. CI BPF-context/token tests, cross builds and QEMU version checks are stronger build evidence but cannot prove target-kernel attach behavior. The platform matrix's Tier 1 x86_64/aarch64/armv7hf and candidate riscv64 match workflow semantics.

## 4. Build, documentation and release drift

The Makefile exposes `make build`, `test`, `lint`, `fmt`, `install-hooks`, and component builds. The prior contributor command `hooks` was invalid and is corrected. The UI is Vite (`vite build`/`vite preview`), not Next.js; stale references were corrected in root English/Chinese README and CONTRIBUTING, and the stale generated `apps/controller-ui/README.md` was corrected too. Version checks span Cargo, UI package metadata and OpenWrt Makefiles. Local docs still understate privileged/release prerequisites.

## 5. Reference study: agent guidance and AI/PR practice

DeepSeek Harness describes an everything-is-a-plugin architecture, developer-preview safety notice, `AGENTS.md` guidance, development and architecture notes, and a source contract (`pnpm install`, `pnpm run build`, `pnpm dsh web`). Its CI separates static checks, sharded coverage, platform lanes, E2E and release/package verification; releases verify packed-install layouts. Relevant guidance is in [AGENTS.md](https://github.com/deepseek-ai/deepseek-harness/blob/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/AGENTS.md), [development.md](https://github.com/deepseek-ai/deepseek-harness/blob/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/docs/development.md), [architecture.md](https://github.com/deepseek-ai/deepseek-harness/blob/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/docs/architecture.md), and [CONTRIBUTING.md](https://github.com/deepseek-ai/deepseek-harness/blob/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/CONTRIBUTING.md). It models scoped instructions, notes/architecture as maintained contracts, and skills/plugins as discoverable extension boundaries. Its PR automation and review-ownership workflows show AI-assisted changes must still pass deterministic checks and explicit approval policy; they do not replace human ownership.

The superagent prototype is explicitly research/reference-only. Its numbered notes cover philosophy, domain, authorization, execution, prompts, panel, deployment, architecture and a source cookbook. Its package contract is `pnpm check` = typecheck + tests + build, with focused Vitest suites. Its skills are scoped to repository work, while policy admission, per-ticket sessions and isolated work directories limit autonomous action. See [philosophy](https://github.com/deepseek-ai/dsh-superagent-prototype/blob/8c32a9dc5d72c033816c6a8110b37f40cf94fba4/docs/000-philosophy.md), [authorization](https://github.com/deepseek-ai/dsh-superagent-prototype/blob/8c32a9dc5d72c033816c6a8110b37f40cf94fba4/docs/002-authorization.md), [execution](https://github.com/deepseek-ai/dsh-superagent-prototype/blob/8c32a9dc5d72c033816c6a8110b37f40cf94fba4/docs/003-execution.md), [architecture](https://github.com/deepseek-ai/dsh-superagent-prototype/blob/8c32a9dc5d72c033816c6a8110b37f40cf94fba4/docs/007-architecture.md), and its [GitHub skill](https://github.com/deepseek-ai/dsh-superagent-prototype/blob/8c32a9dc5d72c033816c6a8110b37f40cf94fba4/skills/dsh-superagent-github/SKILL.md). Adopt explicit command contracts, evidence-linked notes, scoped skills, worktree isolation and review gates; do not treat prototype behavior as production authority for routers or repositories.

## Closed issues checked

GitHub REST/`gh issue list --state closed` returned: [#8](https://github.com/jarvis2f/netqmon/issues/8) GeoIP update error; [#7](https://github.com/jarvis2f/netqmon/issues/7) BPF classifier invalid argument; [#3](https://github.com/jarvis2f/netqmon/issues/3) DPI load; [#2](https://github.com/jarvis2f/netqmon/issues/2) ClickHouse support. These reinforce the need for explicit hardware/BPF and backend compatibility gates; closure alone is not proof of regression coverage.


## Baseline disposition

| Category | Findings and disposition |
|---|---|
| Existing | Seven Cargo members, Linux integration and SDK workflows, release contracts, Playwright, storage oracle and compatibility suites. See [architecture](../architecture.md) for module edges and the two subsystem traces. |
| Missing | No root agent router, shared decision lifecycle, changed-impact gate or machine-readable local results. This branch adds these facilities. |
| Partial | Baseline hardware probe suppressed CLI/doctor failures. Fixed invocation, required target selection and propagated status. Real device behavior remains open. |
| Stale/duplicated | Next starter guide conflicted with Vite manifest, hook example disagreed with Makefile, and contributor storage description conflated control-plane SQLite with traffic storage. Replaced duplicate setup instructions with links. |
| Unverified | Physical firmware/kernel combinations, downgrade across every historical format, benchmark trend, and issue reporter environments. Closure alone supplies no hardware evidence. |

Harness links activities to scoped instructions and persistent decisions, delegates checks to reusable skills, and records five stages of AI participation in the PR. NetQMon uses those stages with human-readable evidence instead of percentage estimates. Its rules route reviewers to traffic invariants, disk recovery, TC ownership and platform proofs. See the [reference rules](https://github.com/deepseek-ai/deepseek-harness/tree/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/docs/core-guidelines), [notes](https://github.com/deepseek-ai/deepseek-harness/tree/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/.agents/notes) and [PR template](https://github.com/deepseek-ai/deepseek-harness/blob/da0d9842537f4ce472691d53ad9467eaa5a0b0a8/.github/pull_request_template.md).

In issue #7 the reporter supplied a verifier trace rejecting the skb context passed to apply_flow_policy. The maintainer identified v1.1.1-beta.3 as the fix. The current bpf_context.py deliberately compiles a rejected control and checks the real programs separately. This connects the field failure to a testable kernel constraint.

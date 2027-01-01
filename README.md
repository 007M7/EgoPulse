# EgoPulse

EgoPulse is a local-first coding agent for supervised repository work. Start
with one request, confirm its scope and exact execution route, then inspect
the changes and the evidence behind them. The local owner (the **Founder**)
decides whether to accept, reject or request rework.

[Windows setup](WINDOWS-EARLY-ACCESS.md) · [中文使用指南](docs/product/personal-agent-usage.md) · [Repository workflow](docs/engineering/repository-work-loop.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

## Run a task

The Windows x64 engineering preview ships the CLI, TUI and `agentosd`. Use
matching binaries and a reviewed acceptance contract outside the execution
checkout. Follow the [installation guide](WINDOWS-EARLY-ACCESS.md) and
[repository setup](config/README.md#governed-repository-setup). Check for
`verification_preflight=repository_configured` and start the daemon.

Open another PowerShell window in the extracted package.

```powershell
.\bin\egopulse.exe status
.\bin\egopulse.exe work capabilities
.\bin\egopulse.exe ask "Inspect the export code and propose a regression test"
```

A conversation can return a reply, a clarification or a proposed change.
Review the preview before confirming execution. In the TUI, open the
conversation with Enter or `i` and use F4 to take a proposal into a work
draft. For scriptable work, see the [CLI example](docs/engineering/repository-work-loop.md#start-and-inspect-work).

```powershell
.\bin\egopulse.exe task get TASK_ID --json
.\bin\egopulse.exe content watch TASK_ID --frames 1 --json
.\bin\egopulse.exe task review TASK_ID --json
```

Replace `TASK_ID` with the ID returned when work starts. Inspect scope,
command results, discrepancies and missing evidence. A terminal event only
ends a Harness turn. Acceptance preserves governed artifacts. Integrating
them into your repository is a separate operation.

## What stays under your control

- **Execution.** The Provider supplies the model. The Harness runs a protocol
  and tool loop. The confirmed route fixes both identities and the exact
  model for that work, including recovery. Changing the default affects
  future work. Check [route selection](docs/decisions/0004-provider-model-runtime-selection.md)
  and the [configured catalog](config/README.md) before switching.
- **Context.** Only accepted, scoped Memory is eligible for retrieval. The
  lexical Worker receives a bounded snapshot and returns references. Use
  `--no-memory` with a real context source to explicitly omit retrieval.
  [Rework](docs/decisions/0006-rework-continuation.md) carries forward
  reviewed references and a new objective.
- **Evidence.** A supervised runner records command outcomes. Verification
  checks the sealed material. Missing evidence stays visible. Interrupted
  delivery requires reconciliation before another attempt.
- **Privacy.** Rust services own encrypted local state. The default Windows
  installer uses a DPAPI-protected key file. A configured remote Provider
  receives the context sent by its Harness. Review the [security policy](SECURITY.md)
  and [key recovery guide](docs/engineering/local-key-recovery.md).

The composition allowlist covers GPT through Codex and DeepSeek through
DSH, OpenCode or Codex. A specific deployment must still pass its checks.
Kimi and GLM remain held. Desktop and semantic retrieval remain experimental.
Use the commit in `BUILD-METADATA.json` to identify an unsigned candidate.
[Historical builds](docs/release/) describe their own revisions.

## Develop

Use the [pinned Rust toolchain](rust-toolchain.toml). On Windows the
SQLCipher build needs Visual C++ build tools and Perl for vendored OpenSSL.
For a focused Rust run without Python, use `cargo test-core` with a local
target or [isolate shared caches](docs/engineering/local-ci-cd.md#keep-checkouts-independent).

For repository checks, install Node.js 24 and the pnpm version in
[package.json](package.json). The integration gates also need uv and the
Worker Python environment. Start at the repository root.

```powershell
pnpm install --frozen-lockfile
pnpm run ci:core
```

| Command | Coverage |
| --- | --- |
| `pnpm run ci:core` | Architecture rules, Rust library and binary tests for the core, selected authority and recovery suites |
| `pnpm run check` | Public boundary, dependency direction, contracts, generated bindings, package integrity and TypeScript |
| `pnpm run ci:local` | Repository checks, full Rust gate, matched CLI/TUI/daemon, installer and all three Python projects |
| `pnpm run ci:full` | Local gate plus the Desktop frontend build |

Read [Contributing](CONTRIBUTING.md), [agent instructions](AGENTS.md) and
[CI and packaging](docs/engineering/local-ci-cd.md) before submitting a change.
Live Provider runs and user acceptance require separate evidence.

## Where to make a change

| Concern | Start here |
| --- | --- |
| Conversation and work preparation | [Intent ADR](docs/decisions/0005-personal-agent-intent.md), [work preparation](apps/agentosd/src/work_preparation.rs) |
| CLI, TUI and Desktop commands | [Shared operations](crates/client-operations/), [client kernel](crates/client-kernel/) |
| Protocol and execution | [Harness adapter](crates/harness-adapter/), [process supervision](crates/process-supervision/) |
| Evidence and review | [Repository checker](apps/agentosd/src/verification_repository.rs), [review port](apps/agentosd/src/verification_harness.rs), [Verification Authority](crates/verification-authority/) |
| Task, Memory and Context | [Cognition runtime](crates/cognition-runtime/), [Memory Worker](workers/memory-rag/) |
| Schema and compatibility | [Contract sources](contracts/README.md), [architecture decisions](docs/decisions/) |

The [implementation notes](docs/architecture/README.md) include earlier designs and
experiments. For current behavior, check the matching contract, code and
test for the revision you are using.

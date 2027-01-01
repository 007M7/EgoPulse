# Local CI/CD and repository classification

## Choose the smallest useful check

Use a fresh PowerShell process from the repository root. Rust and SQLCipher
prerequisites are listed in [Contributing](../../CONTRIBUTING.md). For pnpm
commands use Node 24, pnpm 11.21.0 and `pnpm install --frozen-lockfile` once
per checkout. For integration use uv and CPython 3.14. The Rust suites share
build targets, processes and IPC fixtures. Run one gate at a time.

| Change | Command | Result |
| --- | --- | --- |
| Rust logic, no Worker environment | `cargo test-core` | Core library and binary tests, selected integration tests |
| Dependency edges and source rules | `pnpm run check:boundaries` | Negative controls, Cargo workspace graph and source scan |
| Both of the above | `pnpm run ci:core` | Fast development feedback only |
| Contract or client changes | `pnpm run check` | Public boundary, dependency rules, contracts, code generation, build isolation, Windows package integrity and TypeScript |
| Integration or packaging | `pnpm run ci:local` | Full Rust workspace, installer, all three Python projects and repository checks |
| Include the Desktop frontend | `pnpm run ci:full` | Local CI with an additional frontend build |

The [Cargo alias](../../.cargo/config.toml) lists the focused targets. It
excludes TUI, Desktop and the code generator. It deliberately includes
storage, verification intake, capture and recovery. Selecting `--lib` and
`--bins` alone would omit the Authority integration tests. A new integration
test is discovered by the full gate even when absent from this short list.
The [test-only ACP peer](../../tools/acp-test-peer/) exercises the OpenCode
and DSH adapters over stdio without sharing the Memory Worker's interpreter.
Run `cargo test --locked -p egopulse-acp-test-peer --tests` to check read-only
turns, delivery uncertainty and isolation between successive dispatches.
The peer is excluded from product packaging.

The core commands never write packaging evidence. They do not demonstrate
a Worker-free installation or a live Provider call.

On a bare checkout, pnpm can install workspace dependencies before running
a script. For a check without a Node package installation, run these commands
directly. Cargo still needs the locked Rust dependencies and native build tools.

```powershell
node --test scripts/workspace-rules.test.mjs
node scripts/check-boundaries.mjs
node scripts/test-core.mjs
```

[Local CI](../../scripts/local-ci.ps1) checks for the installed pnpm manifest,
then runs the repository checks. It syncs and tests the locked Memory Worker
**before** the Rust fixtures that launch its interpreter. It respects an
explicit `UV_CACHE_DIR` and otherwise uses `.cache/uv`. The other Workers
have independent projects. To run [the Rust gate](../../scripts/check-rust.ps1)
directly on a new checkout, prepare that interpreter first.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File setup-memory-worker.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check-rust.ps1
```

## Standalone contract checks

The workspace excludes [the SQLCipher crash suite](../../contracts/toolchain/fault-conformance/).
Run `pwsh -NoProfile -File contracts/scripts/verify-faults.ps1` separately
in a disposable clone with its own parent directory. That script puts
Cargo caches in the parent and tests recovery after process termination.

The frozen [toolchain check](../../contracts/scripts/verify-toolchain.ps1)
regenerates its own files in place. Use a separate clone for this check too.
Its Rust module list and Python module count predate Memory. They currently
fail even when the product bindings pass. Keep its result separate from
`pnpm run check` and the [contract revision process](../../contracts/IMPLEMENTATION-SSOT.md).

## Keep checkouts independent

A shared Cargo directory can reuse a test executable from another checkout
when package names, source paths and timestamps match. The
[focused launcher](../../scripts/test-core.mjs), [Rust gate](../../scripts/check-rust.ps1),
contract generator and Windows packager use the same
[Cargo template](../../scripts/cargo-output.toml). Cargo resolves the
[workspace path key](https://doc.rust-lang.org/cargo/reference/config.html#buildbuild-dir).
Both intermediate files and final binaries go under `ep-ci/<key>` inside
the effective target directory. Set `CARGO_TARGET_DIR` to keep that cache
on another drive. Allow space for one build per checkout.

The [installer check](../../scripts/test-install-egopulse.ps1) receives the
debug path selected for that build. Packaging copies the matching release
binaries. Run `pnpm run check:build-isolation` to exercise both launchers.
The [regression](../../scripts/test-cargo-output.ps1) builds two same-name
projects against one cache. For each project it checks that the launchers
agree on the output path and both debug and release binaries produce that
project's own result.

Direct Cargo commands such as `cargo test-core` use your own Cargo settings.
Keep their target and build directories private to one checkout. A workspace
path key identifies a location. The CI report separately binds the commit
and clean working tree. Recreate a cache if you replace a checkout in place.

## Push and integration

Install the tracked hook once in each independent clone.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install-git-hooks.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/pre-push-check.ps1
```

The hook checks staged and unstaged diff integrity and runs `pnpm run check`.
Keep the full local result with the change. On Windows, if the Git transport
or the hook shell fails, inspect the selected transport and process proxy.
The repository's [GitHub push helper](../../scripts/push-github.ps1) runs the
same pre-push gate, then uses GitHub CLI credentials for that process.
Use `pnpm run push:github -- -DryRun` first. Keep credentials out of URLs and
logs. Avoid global transport changes.

[GitHub Actions](../../.github/workflows/ci.yml) runs Rust, TypeScript/contracts
and Python checks on pull requests, main pushes and version tags. Inspect the
actual results for the current revision before integration. A service outage
and a failing test need different follow-up. A previous quota exception
does not waive current required checks.

## Evidence and Windows packaging

The archive README lists the operator guides included with the package.
Add a guide to `Copy-EgoPulseOperatorGuides` to ship it and link it from that
index. The repository README also links to source and development material.

Both integration profiles record a timestamped file and `latest.json` in
`.local-ci/evidence/`. These files are ignored by Git. A dirty development
run can pass tests. Local CD requires a clean checkout and a successful
schema 2 report for the exact commit and native Windows x64 MSVC target.
[The evidence reader](../../scripts/ci-evidence.ps1) checks the profile, status,
clean start and finish, and the complete ordered step list. A Desktop
candidate requires the full profile. Rerun local CI for older reports or
after changing the source. These checks address accidental reuse of
different runs. A local JSON file provides no signed provenance.

- `pnpm run cd:local` runs local CI, packages the Windows candidate and
  verifies the directory and archive it just created.
- `pnpm run cd:local:skip-ci` reuses eligible local evidence for the same
  clean revision.
- `pnpm run package:windows` only packages. With no CI evidence supplied,
  it cannot establish a verified local CD result.

The Windows package includes the CLI, TUI, daemon, configuration templates,
locked Memory Worker sources, Python bindings and setup scripts. The verifier
checks the binaries, TUI probe, missing configuration handling, Worker profile
and package inventory. The result is an unsigned engineering candidate.
Signing, SBOM, release approval and Provider admission remain separate.

The remote Windows build requires the three jobs from the same workflow
run. Manual dispatch with `publish_candidate=true` creates a candidate
artifact. A `v*` tag also publishes a prerelease. Normal pushes and pull
requests should never be used to infer release approval.

## Repository classification

Keep product code, contracts, generated bindings, public implementation
decisions and operator documentation in EgoPulse. Keep private governance,
approval records, research, raw runtime material and personal data outside
the product repository. [ADR 0001](../decisions/0001-repository-boundary.md)
describes this boundary.

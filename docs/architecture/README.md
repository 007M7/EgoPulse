# How to read the implementation notes

Start with the [architecture](../../ARCHITECTURE.md), the applicable
[decision](../decisions/) and the [contract sources](../../contracts/).
For a running system, match its revision to the implementation and the
tests that exercise it. A dated observation applies to that build and
configuration. A proposal records a question that may have been settled
later.

| Question | Current reference | Earlier design or experiment |
| --- | --- | --- |
| When can a request start work? | [Intent and confirmation](../decisions/0005-personal-agent-intent.md) | [Guided work start](phase-2-68-shared-guided-work-start-evidence-20260903.md) |
| Which Provider, Harness and model can run it? | [Route selection](../decisions/0004-provider-model-runtime-selection.md) | [Harness selection matrix](phase-2-03-harness-selection-matrix.md) |
| Which context can a task use? | [Cognition runtime](../../crates/cognition-runtime/) | [Memory consumption](phase-2-84-m13-governed-memory-context-consumption-decision-20260905.md) |
| What happens if delivery is interrupted? | [Adapter Edge](../../crates/harness-adapter/src/edge.rs) | [Recovery read contract](phase-2-71-u05-execution-recovery-read-contract-20260904.md) |
| How does a result become evidence? | [Repository verification](../../apps/agentosd/src/verification_repository.rs) | [Return intake](phase-2-17-governed-return-intake.md) |
| What may follow a decision? | [Rework](../decisions/0006-rework-continuation.md) | [Task settlement](g4-07-founder-verdict-task-settlement.md) |
| Which checks ran for this build? | [CI and packaging](../engineering/local-ci-cd.md) | [Restart measurements](../engineering/restart-baseline.md) |

When changing behavior, update the owning contract or decision as required,
its regression tests and the relevant [operator instructions](../engineering/repository-work-loop.md).
Preserve the original conditions of past experiments so later readers can
tell which conclusions still apply.

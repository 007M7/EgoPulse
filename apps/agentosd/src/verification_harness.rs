//! One review execution, scoped to a sealed Verification request. Native drivers
//! have no access to the material resolver, Artifact intake or Verdict owner.
//! The host controls order and evidence roles. The connector validates its
//! protocol and produces observations, never a criterion or a verdict.

mod codex;
#[cfg(test)]
mod tests;
pub(crate) use codex::CodexReviewHarness;

use egopulse_artifact_authority::content_address;
use egopulse_harness_adapter::{DriverErrorCertainty, NativeHarnessFuture, ReadOnlyTurnStatus};
use egopulse_verification_authority::{
    CheckerOutputRole, CheckerProcessFailure, GovernedVerificationCheckerError as Error,
};
use serde_json::Value;
use std::{path::Path, time::Duration};

pub(crate) struct ReviewTurn<'a> {
    pub(crate) execution_id: &'a str,
    pub(crate) model: &'a str,
    pub(crate) working_directory: &'a Path,
    pub(crate) prompt: String,
    pub(crate) timeout: Duration,
    pub(crate) output_limit_bytes: usize,
}

pub(crate) struct Probe {
    ready: bool,
    receipt: Value,
}

pub(crate) enum Skip {
    InputBudget,
    ProbeNotReady,
}

// These fields must come from the connector's native receipt. A receipt
// validated for one turn cannot be used to satisfy a later host request.
pub(crate) struct CallBinding {
    execution_id: String,
    model: String,
    output_bytes: usize,
    output_digest: String,
}

impl CallBinding {
    fn matches(&self, id: &str, model: &str, limit: usize, bytes: &[u8]) -> bool {
        self.execution_id == id
            && self.model == model
            && !bytes.is_empty()
            && bytes.len() <= limit
            && self.output_bytes == bytes.len()
            && self.output_digest == content_address(bytes).digest
    }
}

pub(crate) enum Observation {
    // Constructed only after validation against the native execution,
    // terminal event, requested model and exact output bytes.
    Native {
        binding: CallBinding,
        receipt: Value,
        status: ReadOnlyTurnStatus,
        output: Vec<u8>,
    },
    Unconfirmed {
        receipt: Value,
        certainty: DriverErrorCertainty,
    },
}

pub(crate) trait ReviewHarness: Send + Sync {
    fn checker_id(&self) -> &'static str;
    fn probe(&self) -> NativeHarnessFuture<'_, Probe>;
    fn skipped(&self, turn: &ReviewTurn<'_>, reason: Skip) -> Value;
    fn invoke<'a>(&'a self, turn: ReviewTurn<'a>) -> NativeHarnessFuture<'a, Observation>;
}

/// Only sealed references and the exact bytes to pass to RawOutput intake.
/// A diagnostic receipt cannot become a successful model response.
pub(crate) struct ReviewEvidence {
    pub(crate) raw: Vec<u8>,
    pub(crate) failure: Option<CheckerProcessFailure>,
    pub(crate) tool_receipts: Vec<String>,
    pub(crate) model_receipts: Vec<String>,
}

pub(crate) async fn collect(
    harness: &dyn ReviewHarness,
    checker_id: &str,
    turn: ReviewTurn<'_>,
    input_limit_bytes: usize,
    mut seal: impl FnMut(CheckerOutputRole, &str, &[u8]) -> Result<String, Error>,
) -> Result<ReviewEvidence, Error> {
    if checker_id != harness.checker_id()
        || turn.execution_id.trim().is_empty()
        || turn.model.trim().is_empty()
        || turn.timeout.is_zero()
        || turn.output_limit_bytes == 0
        || input_limit_bytes == 0
    {
        return Err(Error);
    }
    let mut tool_receipts = Vec::new();
    let mut model_receipts = Vec::new();
    let skipped = if turn.prompt.len() > input_limit_bytes {
        Some(Skip::InputBudget)
    } else {
        let probe = harness.probe().await;
        // Failure to retain the probe must stop the call before delivery.
        let bytes = serde_json::to_vec(&probe.receipt).map_err(|_| Error)?;
        tool_receipts.push(seal(
            CheckerOutputRole::ToolReceipt,
            "native-probe",
            &bytes,
        )?);
        (!probe.ready).then_some(Skip::ProbeNotReady)
    };
    let (id, model, limit) = (turn.execution_id, turn.model, turn.output_limit_bytes);
    let observation = match skipped {
        Some(reason) => Observation::Unconfirmed {
            receipt: harness.skipped(&turn, reason),
            certainty: DriverErrorCertainty::ProvenNotSent,
        },
        None => harness.invoke(turn).await,
    };
    let (raw, failure) = match observation {
        Observation::Native {
            binding,
            receipt,
            status,
            output,
        } => {
            // A connector can return a valid but stale observation. Verify
            // against this request before linking any model-call receipt.
            if !binding.matches(id, model, limit, &output) {
                return Err(Error);
            }
            let bytes = serde_json::to_vec(&receipt).map_err(|_| Error)?;
            model_receipts.push(seal(
                CheckerOutputRole::ModelCallReceipt,
                "native-call",
                &bytes,
            )?);
            let failure =
                (status != ReadOnlyTurnStatus::Completed).then_some(CheckerProcessFailure::Crashed);
            (output, failure)
        }
        Observation::Unconfirmed { receipt, certainty } => {
            let bytes = serde_json::to_vec(&receipt).map_err(|_| Error)?;
            tool_receipts.push(seal(CheckerOutputRole::ToolReceipt, "native-call", &bytes)?);
            if certainty == DriverErrorCertainty::DeliveryUnknown {
                // The coordinator durably holds the existing run. Do not
                // trigger another attempt or map a diagnostic into a result.
                return Err(Error);
            }
            (bytes, Some(CheckerProcessFailure::Unavailable))
        }
    };
    Ok(ReviewEvidence {
        raw,
        failure,
        tool_receipts,
        model_receipts,
    })
}

//! Existing Codex-only admission and v1 receipts. No route fallback or
//! inference of a model observation from text, config or a successful probe.
use super::{CallBinding, Observation, Probe, ReviewHarness, ReviewTurn, Skip};
use crate::verification_profile::RepositoryCheckerRole;
use egopulse_codex_adapter::{
    CodexAppServerConfig, CodexAppServerDriver, CodexReadOnlyReviewOutcome,
    CodexReadOnlyReviewRequest, CodexReadOnlyReviewTerminalStatus,
};
use egopulse_domain_contracts::v01::egopulse::{
    common::v1::ContractReference,
    harness::v1::{HarnessErrorCode, HarnessReadiness, ProbeHarnessRequest, ProbeHarnessResult},
};
use egopulse_harness_adapter::{
    DriverError, DriverErrorCertainty, NativeHarnessDriver, NativeHarnessFuture, ReadOnlyTurnStatus,
};
use prost::Message;
use serde_json::{Value, json};

pub(crate) struct CodexReviewHarness {
    config: CodexAppServerConfig,
    probe_profile_ref: ContractReference,
    probe: tokio::sync::Mutex<Option<ProbeHarnessResult>>,
}

impl CodexReviewHarness {
    pub(crate) fn new(
        config: CodexAppServerConfig,
        probe_profile_ref: ContractReference,
    ) -> Result<Self, &'static str> {
        if probe_profile_ref.contract_id.trim().is_empty()
            || probe_profile_ref.version.trim().is_empty()
            || probe_profile_ref.sha256.len() != 64
            || !probe_profile_ref
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("repository Verification checker configuration");
        }
        Ok(Self {
            config,
            probe_profile_ref,
            probe: tokio::sync::Mutex::new(None),
        })
    }

    async fn observe_deployment(&self) -> Probe {
        // Reuse the existing native version/schema probe once per daemon
        // instance. Every task receives an honest receipt carrying its original
        // observation time; repeated tasks do not regenerate the schema.
        let mut cache = self.probe.lock().await;
        let reused = cache.is_some();
        let observed = if let Some(value) = cache.as_ref() {
            Ok(value.clone())
        } else {
            let mut driver = CodexAppServerDriver::new(self.config.clone());
            let probe_request = ProbeHarnessRequest {
                meta: None,
                adapter_id: egopulse_codex_adapter::CODEX_ADAPTER_ID.into(),
                expected_protocol_schema_sha256:
                    egopulse_codex_adapter::CODEX_APP_SERVER_SCHEMA_SHA256.into(),
                probe_profile_ref: Some(self.probe_profile_ref.clone()),
            };
            match tokio::time::timeout(self.config.request_timeout, driver.probe(&probe_request))
                .await
            {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => Err(error.safe_detail_code),
                Err(_) => Err("CODEX_DEPLOYMENT_PROBE_TIMEOUT".into()),
            }
        };
        let (ready, receipt) = match observed {
            Ok(value) => {
                let ready = value.readiness == HarnessReadiness::Ready as i32;
                if ready && cache.is_none() {
                    *cache = Some(value.clone());
                }
                (
                    ready,
                    json!({
                        "schema": "egopulse.codex-verification-probe/v1", "probe_id": value.probe_id,
                        "readiness": value.readiness, "reused_since_daemon_start": reused,
                        "observed_at_unix_seconds": value.observed_at.as_ref().map(|at| at.seconds),
                        "observed_protocol_protobuf_hex": value.observed_protocol.as_ref().map(|v| hex::encode(v.encode_to_vec())),
                        "safe_diagnostic_codes": value.safe_diagnostic_codes,
                        "model_called": false,
                    }),
                )
            }
            Err(reason) => (
                false,
                json!({
                    "schema": "egopulse.codex-verification-probe/v1", "ready": false,
                    "safe_reason_code": reason, "model_called": false,
                }),
            ),
        };
        drop(cache);
        Probe { ready, receipt }
    }
}

impl ReviewHarness for CodexReviewHarness {
    fn checker_id(&self) -> &'static str {
        RepositoryCheckerRole::Review.checker_id()
    }

    fn probe(&self) -> NativeHarnessFuture<'_, Probe> {
        Box::pin(self.observe_deployment())
    }

    fn skipped(&self, turn: &ReviewTurn<'_>, reason: Skip) -> Value {
        let reason = match reason {
            Skip::InputBudget => "SEALED_REVIEW_INPUT_EXCEEDS_BUDGET",
            Skip::ProbeNotReady => "CODEX_DEPLOYMENT_PROBE_NOT_READY",
        };
        json!({
            "schema": "egopulse.codex-verification-invocation-failure/v1",
            "execution_id": turn.execution_id, "model": turn.model,
            "native_call_receipt_available": false, "delivery_started": false, "reason_code": reason,
        })
    }

    fn invoke<'a>(&'a self, turn: ReviewTurn<'a>) -> NativeHarnessFuture<'a, Observation> {
        Box::pin(async move {
            let mut driver = CodexAppServerDriver::new(self.config.clone());
            let outcome = driver
                .run_read_only_review(CodexReadOnlyReviewRequest {
                    execution_id: turn.execution_id.into(),
                    working_directory: turn.working_directory.to_owned(),
                    model: turn.model.into(),
                    prompt: turn.prompt,
                    timeout: turn.timeout,
                    output_limit_bytes: turn.output_limit_bytes,
                })
                .await;
            bind_outcome(
                turn.execution_id,
                turn.model,
                turn.output_limit_bytes,
                outcome,
            )
        })
    }
}

pub(super) fn bind_outcome(
    execution_id: &str,
    model: &str,
    limit: usize,
    outcome: Result<CodexReadOnlyReviewOutcome, DriverError>,
) -> Observation {
    let value = match outcome {
        Ok(value) => value,
        Err(error) => return unconfirmed(execution_id, model, error),
    };
    let receipt = &value.receipt;
    let binding = CallBinding {
        execution_id: receipt.execution_id.clone(),
        model: receipt.model.clone(),
        output_bytes: receipt.output_bytes,
        output_digest: receipt.output_sha256.clone(),
    };
    // The adapter records the requested model after matching the thread
    // configuration. That alone is not independent proof of provider identity.
    if !value.delivery_started
        || !receipt.delivery_started
        || receipt.thread_id.trim().is_empty()
        || receipt.thread_id != value.thread_id
        || receipt.turn_id.trim().is_empty()
        || receipt.turn_id != value.turn_id
        || receipt.terminal_status != value.terminal_status
        || !binding.matches(execution_id, model, limit, &value.assistant_output)
    {
        // A mismatched receipt is not permission to replay an external call.
        return unconfirmed(
            execution_id,
            model,
            DriverError {
                certainty: DriverErrorCertainty::DeliveryUnknown,
                code: HarnessErrorCode::ProtocolMismatch,
                safe_detail_code: "CODEX_REVIEW_RECEIPT_MISMATCH".into(),
                error_fingerprint: None,
                raw_evidence: vec![],
            },
        );
    }
    let usage = receipt.usage.as_ref().map(|usage| {
        json!({
            "input_tokens": usage.input_tokens, "output_tokens": usage.output_tokens,
            "cached_input_tokens": usage.cached_input_tokens,
        })
    });
    let terminal = match value.terminal_status {
        CodexReadOnlyReviewTerminalStatus::Completed => "completed",
        CodexReadOnlyReviewTerminalStatus::Interrupted => "interrupted",
        CodexReadOnlyReviewTerminalStatus::Failed => "failed",
    };
    let receipt = json!({
        "schema": "egopulse.codex-verification-call/v1", "execution_id": receipt.execution_id,
        "model": receipt.model, "thread_id": receipt.thread_id, "turn_id": receipt.turn_id,
        "terminal_status": terminal, "duration_ms": receipt.duration.as_millis(),
        "output_bytes": receipt.output_bytes, "output_sha256": receipt.output_sha256,
        "usage": usage, "cost": Value::Null, "delivery_started": receipt.delivery_started,
    });

    Observation::Native {
        binding,
        receipt,
        status: match value.terminal_status {
            CodexReadOnlyReviewTerminalStatus::Completed => ReadOnlyTurnStatus::Completed,
            CodexReadOnlyReviewTerminalStatus::Interrupted => ReadOnlyTurnStatus::Interrupted,
            CodexReadOnlyReviewTerminalStatus::Failed => ReadOnlyTurnStatus::Failed,
        },
        output: value.assistant_output,
    }
}

fn unconfirmed(execution_id: &str, model: &str, error: DriverError) -> Observation {
    let receipt = json!({
        "schema": "egopulse.codex-verification-invocation-failure/v1", "execution_id": execution_id,
        "model": model, "delivery_unknown": error.certainty == DriverErrorCertainty::DeliveryUnknown,
        "native_call_receipt_available": false, "error_code": error.code as i32,
        "safe_detail_code": error.safe_detail_code, "safe_error_fingerprint": error.error_fingerprint,
    });
    Observation::Unconfirmed {
        receipt,
        certainty: error.certainty,
    }
}

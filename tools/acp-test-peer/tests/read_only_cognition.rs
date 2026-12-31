#![cfg(windows)]
use egopulse_harness_adapter::{ReadOnlyTurnDriver, ReadOnlyTurnRequest, ReadOnlyTurnStatus};
use egopulse_opencode_adapter::{OpenCodeAcpConfig, OpenCodeAcpDriver};
use serde_json::json;
use std::time::Duration;

async fn run(
    scenario: &str,
) -> Result<egopulse_harness_adapter::ReadOnlyTurnOutcome, egopulse_harness_adapter::DriverError> {
    let temp = tempfile::tempdir().unwrap();
    let peer = env!("CARGO_BIN_EXE_egopulse-acp-test-peer");
    let mut config = OpenCodeAcpConfig::new(peer, temp.path(), "test/exact-model");
    config.arguments.clear();
    config
        .environment_overrides
        .push(("EGOPULSE_READ_ONLY_SCENARIO".into(), scenario.into()));
    OpenCodeAcpDriver::new(config)
        .run_bounded_read_only_turn(ReadOnlyTurnRequest {
            execution_id: "intent:isolated-test".into(),
            working_directory: temp.path().to_owned(),
            model: "test/exact-model".into(),
            prompt: "Return an ordinary reply without work.".into(),
            output_schema: json!({"type":"object"}),
            timeout: Duration::from_secs(30),
            output_limit_bytes: 4096,
        })
        .await
}

#[tokio::test]
async fn fresh_cognition_uses_exact_model_without_inheriting_workspace_tools() {
    let outcome = run("reply").await.unwrap();
    assert_eq!(outcome.model, "test/exact-model");
    assert_eq!(outcome.terminal_status, ReadOnlyTurnStatus::Completed);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&outcome.assistant_output).unwrap()["reply"],
        "Ready"
    );
}

#[tokio::test]
async fn another_native_model_is_rejected_before_prompt() {
    let error = run("wrong-model").await.unwrap_err();
    assert!(error.safe_detail_code.contains("MODEL_MISMATCH"));
    assert_eq!(
        error.certainty,
        egopulse_harness_adapter::DriverErrorCertainty::ProvenNotSent
    );
}

#[tokio::test]
async fn permission_request_is_refused_and_the_fresh_process_is_disposed() {
    let error = run("permission").await.unwrap_err();
    assert_eq!(error.safe_detail_code, "READ_ONLY_SERVER_REQUEST_REFUSED");
    assert_eq!(
        error.certainty,
        egopulse_harness_adapter::DriverErrorCertainty::DeliveryUnknown
    );
}

#[tokio::test]
async fn assistant_output_cannot_exceed_the_cognition_budget() {
    let error = run("oversized").await.unwrap_err();
    assert_eq!(error.safe_detail_code, "READ_ONLY_OUTPUT_LIMIT");
    assert_eq!(
        error.certainty,
        egopulse_harness_adapter::DriverErrorCertainty::DeliveryUnknown
    );
}

#[tokio::test]
async fn another_sessions_chunk_cannot_satisfy_a_prompt() {
    let error = run("other-session").await.unwrap_err();
    assert_eq!(error.safe_detail_code, "READ_ONLY_SESSION_MISMATCH");
    assert_eq!(
        error.certainty,
        egopulse_harness_adapter::DriverErrorCertainty::DeliveryUnknown
    );
}

#[tokio::test]
async fn disconnect_after_prompt_is_not_permission_to_replay() {
    let error = run("disconnect").await.unwrap_err();
    assert_eq!(
        error.certainty,
        egopulse_harness_adapter::DriverErrorCertainty::DeliveryUnknown
    );
}

#[tokio::test]
async fn partial_text_does_not_turn_interruption_into_completion() {
    let outcome = run("interrupted").await.unwrap();
    assert_eq!(outcome.terminal_status, ReadOnlyTurnStatus::Interrupted);
    assert!(!outcome.assistant_output.is_empty());
}

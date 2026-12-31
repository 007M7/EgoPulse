use super::*;
use egopulse_artifact_authority::content_address;
use egopulse_codex_adapter::{
    CodexReadOnlyModelCallReceipt, CodexReadOnlyReviewOutcome,
    CodexReadOnlyReviewTerminalStatus as Terminal,
};
use egopulse_domain_contracts::v01::egopulse::harness::v1::HarnessErrorCode;
use egopulse_harness_adapter::DriverError;
use serde_json::json;
use std::sync::Mutex;

fn outcome() -> CodexReadOnlyReviewOutcome {
    let output = b"bounded".to_vec();
    CodexReadOnlyReviewOutcome {
        thread_id: "thread".into(),
        turn_id: "turn".into(),
        terminal_status: Terminal::Completed,
        receipt: CodexReadOnlyModelCallReceipt {
            execution_id: "execution".into(),
            model: "requested".into(),
            thread_id: "thread".into(),
            turn_id: "turn".into(),
            terminal_status: Terminal::Completed,
            duration: Duration::from_millis(1),
            output_bytes: output.len(),
            output_sha256: content_address(&output).digest,
            usage: None,
            delivery_started: true,
        },
        assistant_output: output,
        delivery_started: true,
    }
}

#[test]
fn only_bound_call_evidence_can_report_native_completion() {
    let bind = |value| codex::bind_outcome("execution", "requested", 7, Ok(value));
    let Observation::Native {
        receipt,
        output,
        status,
        ..
    } = bind(outcome())
    else {
        panic!("valid native receipt rejected")
    };
    assert_eq!(output, b"bounded");
    assert_eq!(status, ReadOnlyTurnStatus::Completed);
    assert_eq!(receipt["schema"], "egopulse.codex-verification-call/v1");
    assert_eq!(receipt["turn_id"], "turn");
    assert!(receipt["cost"].is_null() && receipt["usage"].is_null());

    let mutations: &[fn(&mut CodexReadOnlyReviewOutcome)] = &[
        |v| v.receipt.execution_id = "other".into(),
        |v| v.receipt.model = "other".into(),
        |v| v.thread_id.push('x'),
        |v| v.receipt.turn_id.push('x'),
        |v| {
            v.thread_id.clear();
            v.receipt.thread_id.clear();
        },
        |v| {
            v.turn_id.clear();
            v.receipt.turn_id.clear();
        },
        |v| v.receipt.terminal_status = Terminal::Failed,
        |v| v.delivery_started = false,
        |v| v.receipt.delivery_started = false,
        |v| v.receipt.output_bytes -= 1,
        |v| v.assistant_output[0] ^= 1,
        |v| {
            v.assistant_output.push(1);
            v.receipt.output_bytes += 1;
            v.receipt.output_sha256 = content_address(&v.assistant_output).digest;
        },
        |v| {
            v.assistant_output.clear();
            v.receipt.output_bytes = 0;
            v.receipt.output_sha256 = content_address(&[]).digest;
        },
    ];
    for (i, mutate) in mutations.iter().enumerate() {
        let mut value = outcome();
        mutate(&mut value);
        let Observation::Unconfirmed { receipt, certainty } = bind(value) else {
            panic!("admitted a mismatched or missing receipt at case {i}");
        };
        assert_eq!(certainty, DriverErrorCertainty::DeliveryUnknown);
        assert_eq!(receipt["safe_detail_code"], "CODEX_REVIEW_RECEIPT_MISMATCH");
        assert_eq!(receipt["native_call_receipt_available"], false);
        assert!(!receipt.to_string().contains("bounded"));
    }
}

#[test]
fn protocol_errors_keep_delivery_certainty_and_drop_raw_content() {
    for certainty in [
        DriverErrorCertainty::ProvenNotSent,
        DriverErrorCertainty::DeliveryUnknown,
    ] {
        let error = DriverError {
            certainty,
            code: HarnessErrorCode::ProtocolMismatch,
            safe_detail_code: "REVIEW_UNAVAILABLE".into(),
            error_fingerprint: None,
            raw_evidence: b"private-native-body".to_vec(),
        };
        let Observation::Unconfirmed {
            receipt,
            certainty: actual,
        } = codex::bind_outcome("execution", "requested", 99, Err(error))
        else {
            panic!("error became a successful model call");
        };
        assert_eq!(actual, certainty);
        assert_eq!(receipt["execution_id"], "execution");
        assert!(!receipt.to_string().contains("private-native-body"));
    }
}

struct Scripted {
    events: Mutex<Vec<&'static str>>,
    ready: bool,
    response: Mutex<Option<Observation>>,
}
impl Scripted {
    fn new(ready: bool, response: Option<Observation>) -> Self {
        Self {
            events: Mutex::default(),
            ready,
            response: Mutex::new(response),
        }
    }
    fn record(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }
    fn events(&self) -> Vec<&'static str> {
        self.events.lock().unwrap().clone()
    }
    fn capture(&self, role: CheckerOutputRole, key: &str, bytes: &[u8]) -> Result<String, Error> {
        assert!(!bytes.is_empty());
        let key = match (role, key) {
            (CheckerOutputRole::ToolReceipt, "native-probe") => "probe-sealed",
            (CheckerOutputRole::ToolReceipt, "native-call") => "diagnostic-sealed",
            (CheckerOutputRole::ModelCallReceipt, "native-call") => "call-sealed",
            _ => panic!("unexpected output"),
        };
        self.record(key);
        Ok(key.to_owned())
    }
}
impl ReviewHarness for Scripted {
    fn checker_id(&self) -> &'static str {
        "bound-checker"
    }
    fn probe(&self) -> NativeHarnessFuture<'_, Probe> {
        self.record("probe");
        Box::pin(async {
            Probe {
                ready: self.ready,
                receipt: json!({"probe":true}),
            }
        })
    }
    fn skipped(&self, _: &ReviewTurn<'_>, reason: Skip) -> Value {
        self.record(match reason {
            Skip::InputBudget => "budget",
            Skip::ProbeNotReady => "unavailable",
        });
        // An incidental property must not let a diagnostic select its authority role.
        json!({"thread_id":"untrusted"})
    }
    fn invoke<'a>(&'a self, _: ReviewTurn<'a>) -> NativeHarnessFuture<'a, Observation> {
        self.record("invoke");
        Box::pin(async {
            self.response
                .lock()
                .unwrap()
                .take()
                .expect("duplicate or forbidden invocation")
        })
    }
}

fn turn() -> ReviewTurn<'static> {
    ReviewTurn {
        execution_id: "execution",
        model: "requested",
        working_directory: Path::new("."),
        prompt: "文".into(),
        timeout: Duration::from_secs(1),
        output_limit_bytes: 64,
    }
}
async fn run(h: &Scripted, max: usize) -> Result<ReviewEvidence, Error> {
    collect(h, "bound-checker", turn(), max, |r, k, b| {
        h.capture(r, k, b)
    })
    .await
}

#[tokio::test]
async fn admission_budget_probe_and_intake_must_precede_the_model() {
    let h = Scripted::new(true, None);
    assert!(
        collect(&h, "different-checker", turn(), 3, |_, _, _| panic!())
            .await
            .is_err()
    );
    assert!(h.events().is_empty());
    let evidence = run(&h, 2).await.unwrap();
    assert!(evidence.model_receipts.is_empty());
    assert_eq!(evidence.failure, Some(CheckerProcessFailure::Unavailable));
    assert_eq!(h.events(), ["budget", "diagnostic-sealed"]);

    let h = Scripted::new(false, None);
    let evidence = run(&h, 3).await.unwrap();
    assert!(evidence.model_receipts.is_empty());
    assert_eq!(
        evidence.tool_receipts,
        ["probe-sealed", "diagnostic-sealed"]
    );
    assert_eq!(
        h.events(),
        ["probe", "probe-sealed", "unavailable", "diagnostic-sealed"]
    );

    let h = Scripted::new(true, None);
    assert!(
        collect(&h, "bound-checker", turn(), 3, |_, _, _| Err(Error))
            .await
            .is_err()
    );
    assert_eq!(h.events(), ["probe"]);
}

#[tokio::test]
async fn unknown_delivery_is_sealed_then_held_and_never_retried() {
    for certainty in [
        DriverErrorCertainty::ProvenNotSent,
        DriverErrorCertainty::DeliveryUnknown,
    ] {
        let h = Scripted::new(
            true,
            Some(Observation::Unconfirmed {
                receipt: json!({"thread_id":"not-a-receipt"}),
                certainty,
            }),
        );
        let result = run(&h, 3).await;
        assert_eq!(
            h.events(),
            ["probe", "probe-sealed", "invoke", "diagnostic-sealed"]
        );
        if certainty == DriverErrorCertainty::DeliveryUnknown {
            assert!(result.is_err());
        } else {
            let evidence = result.unwrap();
            assert!(evidence.model_receipts.is_empty());
            assert_eq!(evidence.failure, Some(CheckerProcessFailure::Unavailable));
        }
    }
}

#[tokio::test]
async fn a_valid_observation_cannot_be_replayed_under_a_different_host_request() {
    for (id, model, limit) in [
        ("another-execution", "requested", 64),
        ("execution", "another-model", 64),
        ("execution", "requested", 6),
    ] {
        // Capture a well-formed receipt for the old request and hand it to
        // the host after its current request or output limit has changed.
        let old = codex::bind_outcome("execution", "requested", 7, Ok(outcome()));
        let h = Scripted::new(true, Some(old));
        let request = ReviewTurn {
            execution_id: id,
            model,
            output_limit_bytes: limit,
            ..turn()
        };
        let result = collect(&h, "bound-checker", request, 3, |r, k, b| {
            h.capture(r, k, b)
        })
        .await;
        assert!(
            result.is_err(),
            "foreign call accepted for {id}, {model}, {limit}"
        );
        assert_eq!(h.events(), ["probe", "probe-sealed", "invoke"]);
    }
}

#[tokio::test]
async fn host_rechecks_response_bytes_before_capture() {
    let mut old = codex::bind_outcome("execution", "requested", 7, Ok(outcome()));
    let Observation::Native { output, .. } = &mut old else {
        panic!("expected native call")
    };
    output[0] ^= 1;
    let h = Scripted::new(true, Some(old));
    assert!(run(&h, 3).await.is_err());
    assert_eq!(h.events(), ["probe", "probe-sealed", "invoke"]);
}

#[tokio::test]
async fn terminal_evidence_and_review_success_are_independent() {
    for terminal in [Terminal::Completed, Terminal::Failed, Terminal::Interrupted] {
        let mut native = outcome();
        native.receipt.terminal_status = terminal;
        native.terminal_status = terminal;
        let h = Scripted::new(
            true,
            Some(codex::bind_outcome("execution", "requested", 7, Ok(native))),
        );
        let evidence = run(&h, 3).await.unwrap();
        assert_eq!(
            h.events(),
            ["probe", "probe-sealed", "invoke", "call-sealed"]
        );
        assert_eq!(evidence.model_receipts, ["call-sealed"]);
        assert_eq!(evidence.tool_receipts, ["probe-sealed"]);
        assert_eq!(evidence.raw, b"bounded");
        assert_eq!(
            evidence.failure,
            (terminal != Terminal::Completed).then_some(CheckerProcessFailure::Crashed)
        );
    }
    let h = Scripted::new(
        true,
        Some(codex::bind_outcome(
            "execution",
            "requested",
            7,
            Ok(outcome()),
        )),
    );
    assert!(
        collect(&h, "bound-checker", turn(), 3, |role, key, bytes| {
            if role == CheckerOutputRole::ModelCallReceipt {
                return Err(Error);
            }
            h.capture(role, key, bytes)
        })
        .await
        .is_err()
    );
    assert_eq!(h.events(), ["probe", "probe-sealed", "invoke"]);
}

use super::deterministic::{DeterministicObservation, command_evidence, covering_evidence};
use super::review::command_review_summary;
use super::*;
use crate::{
    repository_material::{RepositoryAcceptanceCommandV1, RepositoryCommandRequirement},
    verification_material::RepositoryCommandObservationOutcome,
};
use egopulse_domain_contracts::v01::egopulse::{
    artifact::v1::{Evidence, EvidenceProducerClass, EvidenceRelation},
    verification::v1::EvidenceCoverage,
};

fn profile(criterion: &str, assurance: CheckerAssuranceClass) -> CheckerProfile {
    CheckerProfile {
        checker_profile_id: format!("checker-{criterion}"),
        checker_id: "codex-review".into(),
        checker_version: "1".into(),
        profile_digest_sha256: "a".repeat(64),
        assurance_class: assurance as i32,
        supported_criterion_types: vec![criterion.into()],
        timeout_ms: 10_000,
        ..Default::default()
    }
}

fn mapper() -> SegoMapperPolicy {
    SegoMapperPolicy {
        criterion_id: "review".into(),
        requirement: CriterionRequirement::MustPass,
        checker_profile_ref: profile_ref(&profile("review", CheckerAssuranceClass::ModelAssisted)),
        contract_id: SEGO_REVIEW_ARTIFACT_CONTRACT_ID.to_owned(),
        contract_revision: SEGO_REVIEW_ARTIFACT_CONTRACT_REVISION,
        expected_scope: "scope:one".into(),
        expected_diff_hash: "b".repeat(64),
        expected_reviewer: "codex-review".into(),
        expected_engine_version: "1".into(),
        expected_review_mode: "model_code_review".into(),
        positive_acceptance: false,
        failure_threshold: DiscrepancySeverity::Major,
        raw_output_artifact_id: "actual-model-output".into(),
        raw_output_address: content_address(b"observed output"),
        finding_evidence: BTreeMap::new(),
    }
}

fn zero_review(id: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1, "id": id, "scope": "scope:one", "diff_hash": "b".repeat(64),
        "finding_count": 0, "highest_severity": null, "parse_status": "structured", "findings": [],
        "reviewer": "codex-review", "engine_version": "1", "review_mode": "model_code_review",
        "data_egress_class": "none", "compute_boundary": "local",
    }))
    .expect("review fixture")
}

#[test]
fn repository_review_rejects_other_execution_id_and_never_promotes_zero_findings() {
    let policy = mapper();
    let own = map_bound_review(&zero_review("run:one"), &policy, "run:one");
    assert_eq!(
        own.criterion_result.outcome,
        CriterionOutcome::Unverified as i32
    );
    assert!(own.criterion_result.evidence_ids.is_empty());
    let foreign = map_bound_review(&zero_review("run:other"), &policy, "run:one");
    assert_eq!(
        foreign.criterion_result.outcome,
        CriterionOutcome::Error as i32
    );
    // The rejected response still belongs to the original execution's
    // criterion. An untrusted response ID must not allocate another one.
    assert_eq!(
        foreign.criterion_result.criterion_result_id,
        own.criterion_result.criterion_result_id
    );
    let other_run = map_bound_review(&zero_review("run:other"), &policy, "run:other");
    assert_ne!(
        own.criterion_result.criterion_result_id,
        other_run.criterion_result.criterion_result_id
    );
}

#[test]
fn repository_deterministic_check_requires_evidence_and_complete_observations() {
    let request = VerificationRequest {
        verification_request_id: "request".into(),
        ..Default::default()
    };
    let profile = profile("tests", CheckerAssuranceClass::Deterministic);
    for (has_evidence, complete, fails, expected) in [
        (true, true, false, CriterionOutcome::Passed),
        (true, true, true, CriterionOutcome::Failed),
        (false, true, true, CriterionOutcome::Unverified),
        (true, false, false, CriterionOutcome::Unverified),
    ] {
        let observation = DeterministicObservation {
            criterion: "tests".into(),
            evidence_ids: if has_evidence {
                BTreeSet::from(["runner-evidence".into()])
            } else {
                BTreeSet::new()
            },
            refutations: if has_evidence && fails {
                BTreeSet::from(["runner-evidence".into()])
            } else {
                BTreeSet::new()
            },
            findings: if fails {
                vec![json!({"exit_code": 1})]
            } else {
                vec![]
            },
            limitations: if complete {
                vec![]
            } else {
                vec![json!({"reason": "missing command receipt"})]
            },
            observations: vec![],
        };
        let mapped = observation.into_result(&request, "run", &profile, "sealed-detail", 4);
        assert_eq!(mapped.criterion_result.outcome, expected as i32);
        assert_eq!(
            mapped.discrepancies.len(),
            usize::from(expected == CriterionOutcome::Failed)
        );
        assert_eq!(
            mapped.unverified_items.len(),
            usize::from(expected == CriterionOutcome::Unverified)
        );
    }
}

#[test]
fn independent_command_evidence_must_agree_with_the_sealed_exit_code() {
    let completed = RepositoryCommandObservationOutcome::Completed {
        exit_code: 1,
        stdout: vec![],
        stderr: vec![],
        duration_ms: 1,
    };
    let receipt = "receipt:fixture";
    let failed = Evidence {
        evidence_id: "evidence:failure".into(),
        producer_class: EvidenceProducerClass::SupervisedRunner as i32,
        independent_of_claim_proposer: true,
        artifact_ids: vec![receipt.into()],
        relation: EvidenceRelation::Refutes as i32,
        limitation_codes: vec!["COMMAND_EXIT_CODE_MISMATCH".into()],
        ..Default::default()
    };
    let passed = Evidence {
        evidence_id: "evidence:pass".into(),
        relation: EvidenceRelation::Supports as i32,
        limitation_codes: vec![],
        ..failed.clone()
    };
    let one = std::slice::from_ref(&failed);
    let other = std::slice::from_ref(&passed);
    assert_eq!(
        command_evidence(one, receipt, &completed, 0).unwrap(),
        "evidence:failure"
    );
    assert_eq!(
        command_evidence(other, receipt, &completed, 1).unwrap(),
        "evidence:pass"
    );
    assert!(command_evidence(one, receipt, &completed, 1).is_none());
    assert!(command_evidence(other, receipt, &completed, 0).is_none());
    for expected in [0, 1] {
        assert!(
            command_evidence(
                &[failed.clone(), passed.clone()],
                receipt,
                &completed,
                expected
            )
            .is_none()
        );
    }
}

#[test]
fn mixed_commands_retain_only_the_bound_counterexample_even_with_a_missing_receipt() {
    let request = VerificationRequest {
        verification_request_id: "request".into(),
        ..Default::default()
    };
    for missing in [false, true] {
        let mapped = DeterministicObservation {
            criterion: "tests".into(),
            evidence_ids: BTreeSet::from(["good".into(), "bad".into()]),
            refutations: BTreeSet::from(["bad".into()]),
            findings: vec![json!({"command_id":"broken","exit_code":1})],
            limitations: if missing {
                vec![json!({"reason":"COMMAND_RECEIPT_MISSING"})]
            } else {
                vec![]
            },
            observations: vec![],
        }
        .into_result(
            &request,
            "run",
            &profile("tests", CheckerAssuranceClass::Deterministic),
            "detail",
            2,
        );
        let expected = if missing {
            (CriterionOutcome::Unverified, EvidenceCoverage::Partial)
        } else {
            (CriterionOutcome::Failed, EvidenceCoverage::Complete)
        };
        assert_eq!(mapped.criterion_result.outcome, expected.0 as i32);
        assert_eq!(mapped.criterion_result.evidence_coverage, expected.1 as i32);
        assert_eq!(mapped.criterion_result.evidence_ids, ["bad", "good"]);
        assert_eq!(mapped.discrepancies.len(), 1);
        assert_eq!(mapped.discrepancies[0].evidence_ids, ["bad"]);
        assert_eq!(mapped.unverified_items.len(), usize::from(missing));
    }
}

#[test]
fn a_runner_record_must_bind_one_receipt_once() {
    let completed = RepositoryCommandObservationOutcome::Completed {
        exit_code: 0,
        stdout: vec![],
        stderr: vec![],
        duration_ms: 1,
    };
    let receipt = "receipt:one";
    let item = Evidence {
        evidence_id: "evidence:one".into(),
        producer_class: EvidenceProducerClass::SupervisedRunner as i32,
        independent_of_claim_proposer: true,
        artifact_ids: vec![receipt.into()],
        relation: EvidenceRelation::Supports as i32,
        ..Default::default()
    };
    let mut alias = item.clone();
    alias.evidence_id = "evidence:second".into();
    let mut shared = item.clone();
    shared.artifact_ids.push("receipt:two".into());
    let mut unnamed = item.clone();
    unnamed.evidence_id = "  ".into();
    for (name, records) in [
        ("shared", vec![shared]),
        ("duplicated", vec![item.clone(), item.clone()]),
        ("competing", vec![item, alias]),
        ("unnamed", vec![unnamed]),
    ] {
        assert!(
            command_evidence(&records, receipt, &completed, 0).is_none(),
            "{name}"
        );
    }
}

#[test]
fn refutation_cannot_stand_in_for_missing_or_untrusted_command_evidence() {
    let receipt = "receipt:fixture";
    let mut evidence = Evidence {
        evidence_id: "evidence:failure".into(),
        producer_class: EvidenceProducerClass::SupervisedRunner as i32,
        independent_of_claim_proposer: true,
        artifact_ids: vec![receipt.into()],
        relation: EvidenceRelation::Refutes as i32,
        limitation_codes: vec!["COMMAND_EXIT_CODE_MISMATCH".into()],
        ..Default::default()
    };
    let completed = RepositoryCommandObservationOutcome::Completed {
        exit_code: 1,
        stdout: vec![],
        stderr: vec![],
        duration_ms: 1,
    };
    let one = std::slice::from_ref(&evidence);
    assert!(command_evidence(one, "receipt:other", &completed, 0).is_none());
    assert!(
        command_evidence(
            one,
            receipt,
            &RepositoryCommandObservationOutcome::MissingReceipt,
            0
        )
        .is_none()
    );
    let timeout = RepositoryCommandObservationOutcome::SupervisionFailed {
        failure: crate::repository_command::RepositoryCommandSupervisionFailure::Timeout,
    };
    assert!(command_evidence(one, receipt, &timeout, 0).is_none());
    evidence.independent_of_claim_proposer = false;
    assert!(command_evidence(std::slice::from_ref(&evidence), receipt, &completed, 0).is_none());
    evidence.independent_of_claim_proposer = true;
    evidence.limitation_codes = vec!["COMMAND_SUPERVISION_FAILURE".into()];
    assert!(command_evidence(std::slice::from_ref(&evidence), receipt, &completed, 0).is_none());
}

#[test]
fn scope_accepts_only_independent_snapshot_context_without_relaxing_test_evidence() {
    let artifact_id = "artifact:repository-patch:dispatch-001";
    let snapshot_context = Evidence {
        evidence_id: "evidence:repository-capture:dispatch-001".into(),
        relation: EvidenceRelation::Context as i32,
        artifact_ids: vec![artifact_id.into()],
        producer_class: EvidenceProducerClass::AttemptSupervisor as i32,
        independent_of_claim_proposer: true,
        ..Default::default()
    };
    let command_support = Evidence {
        evidence_id: "evidence:repository-command:dispatch-001:0".into(),
        relation: EvidenceRelation::Supports as i32,
        artifact_ids: vec![artifact_id.into()],
        producer_class: EvidenceProducerClass::SupervisedRunner as i32,
        independent_of_claim_proposer: true,
        ..Default::default()
    };
    let evidence = [snapshot_context.clone(), command_support];

    assert_eq!(
        covering_evidence(
            &evidence,
            artifact_id,
            EvidenceProducerClass::AttemptSupervisor,
            EvidenceRelation::Context,
        ),
        Some(vec![snapshot_context.evidence_id.clone()])
    );
    assert!(
        covering_evidence(
            &evidence,
            artifact_id,
            EvidenceProducerClass::AttemptSupervisor,
            EvidenceRelation::Supports,
        )
        .is_none()
    );
    assert!(
        covering_evidence(
            &evidence,
            artifact_id,
            EvidenceProducerClass::SupervisedRunner,
            EvidenceRelation::Context,
        )
        .is_none()
    );

    let mut dependent_context = snapshot_context;
    dependent_context.independent_of_claim_proposer = false;
    assert!(
        covering_evidence(
            &[dependent_context],
            artifact_id,
            EvidenceProducerClass::AttemptSupervisor,
            EvidenceRelation::Context,
        )
        .is_none()
    );
}

#[test]
fn repository_review_command_success_does_not_replace_model_uncertainty() {
    let mut review = map_bound_review(&zero_review("run:one"), &mapper(), "run:one");
    let before = review.criterion_result.evidence_coverage;
    let request = VerificationRequest {
        verification_request_id: "request".into(),
        ..Default::default()
    };
    let prerequisites = DeterministicObservation {
        criterion: "review".into(),
        evidence_ids: BTreeSet::from(["runner-evidence".into()]),
        refutations: BTreeSet::new(),
        findings: vec![],
        limitations: vec![],
        observations: vec![],
    }
    .into_result(
        &request,
        "run",
        &profile("review", CheckerAssuranceClass::ModelAssisted),
        "sealed-command-summary",
        3,
    );
    merge_review_prerequisites(&mut review, prerequisites);
    assert_eq!(
        review.criterion_result.outcome,
        CriterionOutcome::Unverified as i32
    );
    assert_eq!(review.criterion_result.evidence_coverage, before);
    assert!(!review.unverified_items.is_empty());
}

#[test]
fn repository_review_prompt_excludes_argument_and_environment_values() {
    let command = RepositoryAcceptanceCommandV1 {
        command_id: "unit-test".into(),
        criterion_id: "tests".into(),
        requirement: RepositoryCommandRequirement::MustPass,
        executable: "C:\\tools\\runner.exe".into(),
        argv: vec!["--api-key=private-argument-value".into()],
        cwd: ".".into(),
        inherited_environment: vec!["SYSTEMROOT".into()],
        environment_overrides: BTreeMap::from([(
            "CREDENTIAL".into(),
            "private-environment-value".into(),
        )]),
        timeout_seconds: 5,
        output_limit_bytes: 1024,
        expected_exit_code: 0,
    };
    let projected = command_review_summary(&command).to_string();
    assert!(!projected.contains("private-argument-value"));
    assert!(!projected.contains("private-environment-value"));
    assert!(projected.contains("CREDENTIAL"));
    assert_eq!(command.argv, ["--api-key=private-argument-value"]);
}

//! Deterministic checks consume already resolved, sealed inputs. No native
//! process, database handle or model output participates in this evaluation.
use egopulse_domain_contracts::v01::egopulse::{
    artifact::v1::{Evidence, EvidenceProducerClass, EvidenceRelation},
    verification::v1::{
        CheckerProfile, CriterionOutcome, CriterionRequirement, CriterionResult, Discrepancy,
        DiscrepancySeverity, EvidenceCoverage, UnverifiedItem, UnverifiedReason,
        VerificationRequest,
    },
};
use egopulse_verification_authority::{SegoMappedResult, checker_output_execution_ref};
use serde_json::{Value, json};
use std::collections::BTreeSet;

use super::{profile_ref, stable_id};
use crate::{
    repository_material::RepositoryPathAccess,
    verification_material::{
        RepositoryChangedPath, RepositoryCommandObservationOutcome,
        RepositoryMaterialVerificationArea, VerifiedRepositoryVerificationMaterial,
    },
};

pub(super) struct DeterministicObservation {
    pub(super) criterion: String,
    pub(super) evidence_ids: BTreeSet<String>,
    // The criterion needs its entire coverage. A discrepancy may name only
    // the evidence establishing the violation, never an unrelated success.
    pub(super) refutations: BTreeSet<String>,
    pub(super) findings: Vec<Value>,
    pub(super) limitations: Vec<Value>,
    pub(super) observations: Vec<Value>,
}

impl DeterministicObservation {
    pub(super) fn summary(&self) -> Value {
        json!({ "schema": "egopulse.sealed-repository-check/v1", "criterion": self.criterion,
            "evidence_ids": self.evidence_ids, "findings": self.findings,
            "limitations": self.limitations, "observations": self.observations })
    }

    pub(super) fn into_result(
        self,
        request: &VerificationRequest,
        run_id: &str,
        profile: &CheckerProfile,
        detail: &str,
        duration_ms: u64,
    ) -> SegoMappedResult {
        let execution = checker_output_execution_ref(
            &request.verification_request_id,
            run_id,
            &profile.checker_profile_id,
        );
        let substantiated = !self.findings.is_empty()
            && !self.refutations.is_empty()
            && self.refutations.is_subset(&self.evidence_ids);
        let complete = self.limitations.is_empty()
            && !self.evidence_ids.is_empty()
            && (self.findings.is_empty() || substantiated);
        let failed = complete && substantiated;
        let evidence_ids = self.evidence_ids.into_iter().collect::<Vec<_>>();
        // A second command can be unverified while a specific counterexample
        // remains valid. Only complete coverage can fail the whole criterion.
        let discrepancies = if substantiated {
            vec![Discrepancy {
                discrepancy_id: stable_id("discrepancy", &execution, &self.criterion),
                criterion_id: self.criterion.clone(),
                severity: DiscrepancySeverity::Major as i32,
                evidence_ids: self.refutations.into_iter().collect(),
                description_artifact_id: detail.into(),
                suggested_fix_artifact_id: None,
            }]
        } else {
            vec![]
        };
        let unverified = if !complete {
            vec![UnverifiedItem {
                unverified_item_id: stable_id("unverified", &execution, &self.criterion),
                criterion_id: self.criterion.clone(),
                reason: UnverifiedReason::InsufficientEvidence as i32,
                evidence_ids: evidence_ids.clone(),
                context_artifact_id: Some(detail.into()),
            }]
        } else {
            vec![]
        };
        SegoMappedResult {
            criterion_result: CriterionResult {
                criterion_result_id: stable_id("criterion", &execution, &self.criterion),
                criterion_id: self.criterion,
                requirement: CriterionRequirement::MustPass as i32,
                outcome: if failed {
                    CriterionOutcome::Failed
                } else if complete {
                    CriterionOutcome::Passed
                } else {
                    CriterionOutcome::Unverified
                } as i32,
                assurance_class: profile.assurance_class,
                checker_profile_ref: Some(profile_ref(profile)),
                evidence_coverage: if complete {
                    EvidenceCoverage::Complete
                } else if evidence_ids.is_empty() {
                    EvidenceCoverage::Missing
                } else {
                    EvidenceCoverage::Partial
                } as i32,
                evidence_ids,
                discrepancy_ids: discrepancies
                    .iter()
                    .map(|v| v.discrepancy_id.clone())
                    .collect(),
                unverified_item_ids: unverified
                    .iter()
                    .map(|v| v.unverified_item_id.clone())
                    .collect(),
                duration_ms,
                safe_detail_artifact_id: Some(detail.into()),
            },
            discrepancies,
            unverified_items: unverified,
            review_id: execution,
        }
    }
}

pub(super) fn deterministic_observation(
    material: &VerifiedRepositoryVerificationMaterial,
    criterion: &str,
) -> DeterministicObservation {
    let mut result = DeterministicObservation {
        criterion: criterion.into(),
        evidence_ids: BTreeSet::new(),
        refutations: BTreeSet::new(),
        findings: vec![],
        limitations: vec![],
        observations: vec![],
    };
    for item in &material.unverified_items {
        let area = match item.area {
            RepositoryMaterialVerificationArea::Scope => "scope",
            RepositoryMaterialVerificationArea::Tests => "tests",
            RepositoryMaterialVerificationArea::Review => "review",
        };
        if item.criterion_id.as_deref().unwrap_or(area) == criterion {
            result
                .limitations
                .push(json!({"reason": item.reason_code, "material_item_id": item.item_id}));
        }
    }
    if criterion == "scope" {
        let mut snapshots_bound = true;
        for artifact_id in [
            &material.baseline.artifact.descriptor.artifact_id,
            &material.initial_manifest.descriptor.artifact_id,
            &material.patch.descriptor.artifact_id,
            &material.final_manifest.descriptor.artifact_id,
        ] {
            // The material resolver has already verified the exact owner,
            // lineage, integrity and claim binding of these snapshot facts.
            // Context establishes the sealed inputs; this checker still owns
            // the path-by-path acceptance decision below.
            match covering_evidence(
                &material.evidence,
                artifact_id,
                EvidenceProducerClass::AttemptSupervisor,
                EvidenceRelation::Context,
            ) {
                Some(ids) => result.evidence_ids.extend(ids),
                None => {
                    snapshots_bound = false;
                    result.limitations.push(json!({"reason": "INDEPENDENT_SCOPE_EVIDENCE_MISSING", "artifact_id": artifact_id}));
                }
            }
        }
        for path in &material.changed_paths {
            match path {
                RepositoryChangedPath::Utf8 { status, relative_path } => {
                    result.observations.push(json!({"status": status, "path": relative_path}));
                    if !matches!(material.frozen.path_access(relative_path), Ok(RepositoryPathAccess::Allowed)) {
                        result.findings.push(json!({"reason": "CHANGE_OUTSIDE_ALLOWED_SCOPE", "path": relative_path, "status": status}));
                    }
                }
                RepositoryChangedPath::UnverifiedNonUtf8 { status, path_hex } => result.limitations.push(json!({"reason": "PATH_ENCODING_UNVERIFIED", "status": status, "path_hex": path_hex})),
            }
        }
        if snapshots_bound && !result.findings.is_empty() {
            result.refutations.clone_from(&result.evidence_ids);
        }
    }
    let commands = material
        .command_observations
        .iter()
        .filter(|value| value.criterion_id == criterion)
        .collect::<Vec<_>>();
    if criterion == "tests" && commands.is_empty() {
        result
            .limitations
            .push(json!({"reason": "NO_FROZEN_TEST_COMMAND"}));
    }
    for command in commands {
        result.observations.push(json!({"command_id": command.command_id,
            "requirement": format!("{:?}", command.requirement),
            "intent_artifact_id": command.intent.as_ref().map(|intent| &intent.descriptor.artifact_id)}));
        if let Some(receipt) = &command.receipt {
            match command_evidence(
                &material.evidence,
                &receipt.descriptor.artifact_id,
                &command.outcome,
                command.expected_exit_code,
            ) {
                Some(id) => {
                    result.evidence_ids.insert(id.into());
                    if matches!(&command.outcome,
                        RepositoryCommandObservationOutcome::Completed { exit_code, .. }
                            if *exit_code != command.expected_exit_code)
                    {
                        result.refutations.insert(id.into());
                    }
                }
                None => result.limitations.push(json!({"reason": "INDEPENDENT_COMMAND_EVIDENCE_MISSING", "command_id": command.command_id})),
            }
        } else {
            result.limitations.push(
                json!({"reason": "COMMAND_RECEIPT_MISSING", "command_id": command.command_id}),
            );
        }
        match &command.outcome {
            RepositoryCommandObservationOutcome::Completed {
                exit_code,
                duration_ms,
                ..
            } => {
                result.observations.push(json!({"command_id": command.command_id, "spec_sha256": command.command_spec_sha256, "exit_code": exit_code, "duration_ms": duration_ms}));
                if *exit_code != command.expected_exit_code {
                    result.findings.push(json!({"reason": "REQUIRED_COMMAND_FAILED", "command_id": command.command_id, "expected_exit_code": command.expected_exit_code, "exit_code": exit_code}));
                }
            }
            RepositoryCommandObservationOutcome::SupervisionFailed { failure } => result.limitations.push(
                json!({"reason": "COMMAND_SUPERVISION_FAILED", "command_id": command.command_id, "failure": format!("{failure:?}")}),
            ),
            RepositoryCommandObservationOutcome::MissingReceipt => result.limitations.push(
                json!({"reason": "COMMAND_OUTCOME_UNVERIFIED", "command_id": command.command_id}),
            ),
        }
    }
    result
}

// Match the sealed runner receipt to the collector's disposition. A failed
// assertion has independent evidence too. Missing or conflicting observations
// cannot establish a result, even when another record appears to support it.
pub(super) fn command_evidence<'a>(
    evidence: &'a [Evidence],
    artifact_id: &str,
    outcome: &RepositoryCommandObservationOutcome,
    expected_exit_code: i32,
) -> Option<&'a str> {
    let RepositoryCommandObservationOutcome::Completed { exit_code, .. } = outcome else {
        return None;
    };
    // Return collection seals one runner record per command receipt. Do
    // not infer which command a shared or competing record was about.
    let mut records = evidence.iter().filter(|e| {
        e.producer_class == EvidenceProducerClass::SupervisedRunner as i32
            && e.artifact_ids.iter().any(|id| id == artifact_id)
    });
    let item = records.next()?;
    if records.next().is_some()
        || artifact_id.trim().is_empty()
        || item.artifact_ids.len() != 1
        || item.evidence_id.trim().is_empty()
        || !item.independent_of_claim_proposer
    {
        return None;
    }
    let matches = if *exit_code == expected_exit_code {
        item.relation == EvidenceRelation::Supports as i32 && item.limitation_codes.is_empty()
    } else {
        item.relation == EvidenceRelation::Refutes as i32
            && item.limitation_codes == ["COMMAND_EXIT_CODE_MISMATCH"]
    };
    matches.then_some(item.evidence_id.as_str())
}

pub(super) fn covering_evidence(
    evidence: &[Evidence],
    artifact_id: &str,
    class: EvidenceProducerClass,
    relation: EvidenceRelation,
) -> Option<Vec<String>> {
    let ids = evidence
        .iter()
        .filter(|item| {
            item.producer_class == class as i32
                && item.relation == relation as i32
                && item.independent_of_claim_proposer
                && item.artifact_ids.iter().any(|id| id == artifact_id)
        })
        .map(|item| item.evidence_id.clone())
        .collect::<Vec<_>>();
    (!ids.is_empty()).then_some(ids)
}

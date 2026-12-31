//! Coordinate sealed repository checks. Pure evidence evaluation, review
//! mapping and the native review transport have separate test boundaries.
mod deterministic;
mod review;
#[cfg(test)]
mod tests;

use deterministic::deterministic_observation;
use review::{map_bound_review, merge_review_prerequisites, review_prompt};

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use egopulse_artifact_authority::content_address;
use egopulse_domain_contracts::v01::egopulse::{
    common::v1::ContractReference,
    verification::v1::{
        CheckerAssuranceClass, CheckerProfile, CriterionOutcome, CriterionRequirement,
        DiscrepancySeverity, UnverifiedItem, UnverifiedReason, VerificationRequest,
    },
};
use egopulse_verification_authority::{
    CheckerOutputRole, GovernedVerificationCheckOutput, GovernedVerificationChecker,
    GovernedVerificationCheckerError, SEGO_REVIEW_ARTIFACT_CONTRACT_ID,
    SEGO_REVIEW_ARTIFACT_CONTRACT_REVISION, SegoMapperPolicy, checker_failure_result,
    checker_output_execution_ref,
};
use prost::Message;
use serde_json::json;

use crate::{
    verification_harness::{self, ReviewHarness, ReviewTurn},
    verification_material::RepositoryVerificationMaterialResolver,
    verification_output::{
        SealedVerificationOutput, VerificationOutputRequest, VerificationResultArtifactIntake,
    },
};

#[derive(Clone, Debug)]
pub(crate) struct RepositoryVerificationCheckerConfig {
    pub(crate) model: String,
    pub(crate) scope_profile_id: String,
    pub(crate) tests_profile_id: String,
    pub(crate) review_profile_id: String,
    pub(crate) max_prompt_bytes: usize,
    pub(crate) max_output_bytes: usize,
}

pub(crate) struct RepositoryVerificationChecker {
    material: Arc<RepositoryVerificationMaterialResolver>,
    output: Arc<VerificationResultArtifactIntake>,
    config: RepositoryVerificationCheckerConfig,
    harness: Box<dyn ReviewHarness>,
}

impl RepositoryVerificationChecker {
    pub(crate) fn new(
        material: Arc<RepositoryVerificationMaterialResolver>,
        output: Arc<VerificationResultArtifactIntake>,
        config: RepositoryVerificationCheckerConfig,
        harness: Box<dyn ReviewHarness>,
    ) -> Result<Self, &'static str> {
        let ids = [
            &config.scope_profile_id,
            &config.tests_profile_id,
            &config.review_profile_id,
        ];
        if config.model.trim().is_empty()
            || ids.iter().any(|id| id.trim().is_empty())
            || ids.into_iter().collect::<BTreeSet<_>>().len() != 3
            || config.max_prompt_bytes == 0
            || config.max_prompt_bytes > 16 * 1024 * 1024
            || config.max_output_bytes == 0
            || config.max_output_bytes > 16 * 1024 * 1024
        {
            return Err("repository Verification checker configuration");
        }
        Ok(Self {
            material,
            output,
            config,
            harness,
        })
    }

    fn capture(
        &self,
        request: &VerificationRequest,
        run_id: &str,
        profile: &CheckerProfile,
        role: CheckerOutputRole,
        key: &str,
        bytes: &[u8],
    ) -> Result<SealedVerificationOutput, GovernedVerificationCheckerError> {
        self.output
            .capture(VerificationOutputRequest {
                verification_request_id: &request.verification_request_id,
                verification_run_id: run_id,
                checker_profile_id: &profile.checker_profile_id,
                role,
                output_key: key,
                media_type: "application/json",
                bytes,
            })
            .map_err(|_| GovernedVerificationCheckerError)
    }

    async fn run(
        &self,
        request: &VerificationRequest,
        run_id: &str,
        profiles: &[CheckerProfile],
    ) -> Result<GovernedVerificationCheckOutput, GovernedVerificationCheckerError> {
        if request.criterion_ids != ["scope", "tests", "review"] {
            return Err(GovernedVerificationCheckerError);
        }
        let binding = request
            .binding
            .as_ref()
            .ok_or(GovernedVerificationCheckerError)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GovernedVerificationCheckerError)?;
        let material = self
            .material
            .resolve(
                binding,
                i64::try_from(now.as_secs()).map_err(|_| GovernedVerificationCheckerError)?,
            )
            .map_err(|_| GovernedVerificationCheckerError)?;
        let scope_profile = find_profile(
            profiles,
            &self.config.scope_profile_id,
            "scope",
            CheckerAssuranceClass::Deterministic,
        )?;
        let tests_profile = find_profile(
            profiles,
            &self.config.tests_profile_id,
            "tests",
            CheckerAssuranceClass::Deterministic,
        )?;
        let review_profile = find_profile(
            profiles,
            &self.config.review_profile_id,
            "review",
            CheckerAssuranceClass::ModelAssisted,
        )?;
        let mut results = Vec::new();
        let mut raw_outputs = Vec::new();
        let mut tool_receipts = Vec::new();
        for (criterion, profile) in [("scope", scope_profile), ("tests", tests_profile)] {
            let started = Instant::now();
            let observation = deterministic_observation(&material, criterion);
            let bytes = serde_json::to_vec(&observation.summary())
                .map_err(|_| GovernedVerificationCheckerError)?;
            let sealed = self.capture(
                request,
                run_id,
                profile,
                CheckerOutputRole::RawOutput,
                criterion,
                &bytes,
            )?;
            let duration = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let mapped =
                observation.into_result(request, run_id, profile, &sealed.artifact_id, duration);
            let receipt = serde_json::to_vec(&json!({
                "schema": "egopulse.repository-verification-evaluation/v1",
                "request_id": request.verification_request_id, "run_id": run_id,
                "checker_profile_id": profile.checker_profile_id, "criterion": criterion,
                "input_set_id": binding.artifact_set_id, "input_manifest_sha256": binding.artifact_set_manifest.as_ref().map(|address| &address.digest),
                "input_snapshot_id": material.baseline.input_snapshot_id,
                "input_bundle_sha256": material.baseline.input_bundle_sha256,
                "source_binding_ref": material.baseline.source_binding_ref,
                "evaluation": "sealed_material_evaluated", "process_spawned": false,
                "detail_artifact_id": sealed.artifact_id, "duration_ms": duration,
            })).map_err(|_| GovernedVerificationCheckerError)?;
            tool_receipts.push(
                self.capture(
                    request,
                    run_id,
                    profile,
                    CheckerOutputRole::ToolReceipt,
                    criterion,
                    &receipt,
                )?
                .artifact_id,
            );
            raw_outputs.push(sealed.artifact_id);
            results.push(mapped);
        }

        let execution_id = checker_output_execution_ref(
            &request.verification_request_id,
            run_id,
            &review_profile.checker_profile_id,
        );
        let scope = format!(
            "verification:{}",
            content_address(&binding.encode_to_vec()).digest
        );
        let subject_digest = binding
            .artifact_set_manifest
            .as_ref()
            .ok_or(GovernedVerificationCheckerError)?
            .digest
            .clone();
        let prompt = review_prompt(
            &material,
            &execution_id,
            &scope,
            &subject_digest,
            review_profile,
        )?;
        // No environment override values or Authority handles enter this prompt.
        // The explicit cap is checked before the native invocation.
        let review_started = Instant::now();
        let evidence = verification_harness::collect(
            self.harness.as_ref(),
            &review_profile.checker_id,
            ReviewTurn {
                execution_id: &execution_id,
                model: &self.config.model,
                working_directory: &material.workspace_root,
                prompt,
                timeout: Duration::from_millis(review_profile.timeout_ms),
                output_limit_bytes: self.config.max_output_bytes,
            },
            self.config.max_prompt_bytes,
            |role, key, bytes| {
                self.capture(request, run_id, review_profile, role, key, bytes)
                    .map(|sealed| sealed.artifact_id)
            },
        )
        .await?;
        tool_receipts.extend(evidence.tool_receipts);
        let model_receipts = evidence.model_receipts;
        let raw = evidence.raw;
        let failure = evidence.failure;
        let sealed_raw = self.capture(
            request,
            run_id,
            review_profile,
            CheckerOutputRole::RawOutput,
            "review",
            &raw,
        )?;
        let policy = SegoMapperPolicy {
            criterion_id: "review".into(),
            requirement: CriterionRequirement::MustPass,
            checker_profile_ref: profile_ref(review_profile),
            contract_id: SEGO_REVIEW_ARTIFACT_CONTRACT_ID.to_owned(),
            contract_revision: SEGO_REVIEW_ARTIFACT_CONTRACT_REVISION,
            expected_scope: scope,
            expected_diff_hash: subject_digest,
            expected_reviewer: review_profile.checker_id.clone(),
            expected_engine_version: review_profile.checker_version.clone(),
            expected_review_mode: "model_code_review".into(),
            positive_acceptance: false,
            failure_threshold: DiscrepancySeverity::Major,
            raw_output_artifact_id: sealed_raw.artifact_id.clone(),
            raw_output_address: sealed_raw.content,
            finding_evidence: BTreeMap::new(),
        };
        let mut mapped = match failure {
            Some(failure) => checker_failure_result(&policy, &execution_id, failure),
            None => map_bound_review(&raw, &policy, &execution_id),
        };
        // Model statements never acquire an Evidence ID. The existing mapper
        // keeps zero findings and unsupported findings explicitly unverified.
        mapped.criterion_result.duration_ms =
            u64::try_from(review_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if mapped.criterion_result.outcome == CriterionOutcome::Error as i32
            && mapped.unverified_items.is_empty()
        {
            let id = stable_id("unverified", &execution_id, "review");
            mapped.criterion_result.unverified_item_ids.push(id.clone());
            mapped.unverified_items.push(UnverifiedItem {
                unverified_item_id: id,
                criterion_id: "review".into(),
                reason: UnverifiedReason::InsufficientEvidence as i32,
                context_artifact_id: Some(sealed_raw.artifact_id.clone()),
                ..Default::default()
            });
        }
        if material
            .command_observations
            .iter()
            .any(|command| command.criterion_id == "review")
        {
            let prerequisites = deterministic_observation(&material, "review");
            let bytes = serde_json::to_vec(&prerequisites.summary())
                .map_err(|_| GovernedVerificationCheckerError)?;
            let detail = self.capture(
                request,
                run_id,
                review_profile,
                CheckerOutputRole::RawOutput,
                "review-command-prerequisites",
                &bytes,
            )?;
            let prerequisites =
                prerequisites.into_result(request, run_id, review_profile, &detail.artifact_id, 0);
            merge_review_prerequisites(&mut mapped, prerequisites);
            raw_outputs.push(detail.artifact_id);
        }
        raw_outputs.push(sealed_raw.artifact_id);
        results.push(mapped);
        Ok(GovernedVerificationCheckOutput {
            results,
            tool_receipt_artifact_ids: tool_receipts,
            model_call_receipt_artifact_ids: model_receipts,
            raw_output_artifact_ids: raw_outputs,
        })
    }
}

impl GovernedVerificationChecker for RepositoryVerificationChecker {
    fn check<'a>(
        &'a self,
        request: &'a VerificationRequest,
        run_id: &'a str,
        profiles: &'a [CheckerProfile],
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        GovernedVerificationCheckOutput,
                        GovernedVerificationCheckerError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(self.run(request, run_id, profiles))
    }
}

fn find_profile<'a>(
    profiles: &'a [CheckerProfile],
    id: &str,
    criterion: &str,
    assurance: CheckerAssuranceClass,
) -> Result<&'a CheckerProfile, GovernedVerificationCheckerError> {
    let mut matches = profiles
        .iter()
        .filter(|profile| profile.checker_profile_id == id);
    let profile = matches.next().ok_or(GovernedVerificationCheckerError)?;
    if matches.next().is_some()
        || profile.assurance_class != assurance as i32
        || !profile
            .supported_criterion_types
            .iter()
            .any(|value| value == criterion)
        || profile.timeout_ms == 0
    {
        return Err(GovernedVerificationCheckerError);
    }
    Ok(profile)
}

fn profile_ref(profile: &CheckerProfile) -> ContractReference {
    ContractReference {
        contract_id: profile.checker_profile_id.clone(),
        version: profile.checker_version.clone(),
        sha256: profile.profile_digest_sha256.clone(),
    }
}

fn stable_id(kind: &str, execution: &str, criterion: &str) -> String {
    format!(
        "{kind}:{}",
        content_address(json!([execution, criterion, kind]).to_string().as_bytes()).digest
    )
}

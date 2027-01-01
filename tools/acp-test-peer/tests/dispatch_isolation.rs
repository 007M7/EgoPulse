use egopulse_domain_contracts::v01::egopulse::harness::v1::{
    DispatchEnvelope, ObservationCriticality,
};
use egopulse_dsh_adapter::{DshAcpConfig, DshAcpDriver};
use egopulse_harness_adapter::{
    DriverErrorCertainty, NativeHarnessDriver, ResolvedDispatchMaterial,
};
use egopulse_opencode_adapter::{OpenCodeAcpConfig, OpenCodeAcpDriver};
use std::{fs, path::Path, time::Duration};

const MODEL: &str = "test/exact-model";

fn drivers(root: &Path) -> [Box<dyn NativeHarnessDriver>; 2] {
    configured_drivers(root, "normal")
}

fn configured_drivers(root: &Path, mode: &str) -> [Box<dyn NativeHarnessDriver>; 2] {
    let executable = env!("CARGO_BIN_EXE_egopulse-acp-test-peer");
    let mut opencode = OpenCodeAcpConfig::new(executable, root, MODEL);
    opencode.arguments = vec!["dispatch".into(), mode.into()];
    let dsh = DshAcpConfig::new(executable, root)
        .with_required_model(MODEL)
        .with_argument("dispatch")
        .with_argument(mode);
    [
        Box::new(OpenCodeAcpDriver::new(opencode)),
        Box::new(DshAcpDriver::new(dsh)),
    ]
}

struct Work {
    envelope: DispatchEnvelope,
    material: ResolvedDispatchMaterial,
}

impl Work {
    fn new(root: &Path, workspace: &str, prompt: &str) -> Self {
        let workspace_root = root.join(workspace);
        fs::create_dir_all(&workspace_root).unwrap();
        Self {
            envelope: DispatchEnvelope {
                dispatch_id: format!("dispatch-{prompt}"),
                ..Default::default()
            },
            material: ResolvedDispatchMaterial {
                canonical_input_bundle: Vec::new(),
                prompt: prompt.into(),
                workspace_root,
                model: Some(MODEL.into()),
            },
        }
    }

    async fn run_to_terminal(&self, driver: &mut dyn NativeHarnessDriver) -> String {
        tokio::time::timeout(Duration::from_secs(15), async {
            let delivery = driver
                .send_dispatch(&self.envelope, &self.material)
                .await
                .unwrap();
            for _ in 0..8 {
                let event = driver.next_event(&self.envelope).await.unwrap().unwrap();
                if event.criticality == ObservationCriticality::Terminal {
                    return delivery.native_session_ref;
                }
            }
            panic!("missing ACP terminal event")
        })
        .await
        .expect("bounded ACP dispatch")
    }

    async fn take(&self, driver: &mut dyn NativeHarnessDriver) -> Option<String> {
        driver
            .take_terminal_output_candidate(&self.envelope)
            .await
            .unwrap()
            .map(|candidate| {
                assert_eq!(candidate.dispatch_id, self.envelope.dispatch_id);
                String::from_utf8(candidate.content).unwrap()
            })
    }
}

#[tokio::test]
async fn a_foreign_read_and_an_early_dispatch_cannot_consume_the_previous_result() {
    let root = tempfile::tempdir().unwrap();
    let first = Work::new(root.path(), "a", "first");
    let second = Work::new(root.path(), "b", "next");
    for mut driver in drivers(root.path()) {
        let driver = driver.as_mut();
        first.run_to_terminal(driver).await;
        assert!(second.take(driver).await.is_none());
        assert!(!driver.is_dispatch_ready(), "output is still pending");
        let error = driver
            .send_dispatch(&second.envelope, &second.material)
            .await
            .unwrap_err();
        assert_eq!(error.certainty, DriverErrorCertainty::ProvenNotSent);
        assert_eq!(first.take(driver).await.as_deref(), Some("a/1/first"));
        assert!(first.take(driver).await.is_none());
        assert!(driver.is_dispatch_ready());
    }
}

#[tokio::test]
async fn new_work_has_its_own_workspace_and_no_prior_conversation() {
    let root = tempfile::tempdir().unwrap();
    for mut driver in drivers(root.path()) {
        let driver = driver.as_mut();
        for (workspace, prompt) in [("a", "first"), ("b", "second"), ("b", "third")] {
            let work = Work::new(root.path(), workspace, prompt);
            assert_eq!(work.run_to_terminal(driver).await, workspace);
            assert_eq!(
                work.take(driver).await.unwrap(),
                format!("{workspace}/1/{prompt}")
            );
        }
    }
}

#[tokio::test]
async fn interrupted_output_is_discarded_and_each_new_session_rechecks_the_model() {
    let root = tempfile::tempdir().unwrap();
    let cancelled = Work::new(root.path(), "a", "interrupt");
    let wrong = Work::new(root.path(), "wrong-route", "never-send");
    let valid = Work::new(root.path(), "b", "next");
    for mut driver in drivers(root.path()) {
        let driver = driver.as_mut();
        cancelled.run_to_terminal(driver).await;
        assert!(cancelled.take(driver).await.is_none());
        assert!(driver.is_dispatch_ready());
        let error = driver
            .send_dispatch(&wrong.envelope, &wrong.material)
            .await
            .unwrap_err();
        assert_eq!(error.certainty, DriverErrorCertainty::ProvenNotSent);
        assert!(driver.is_dispatch_ready());
        valid.run_to_terminal(driver).await;
        assert_eq!(valid.take(driver).await.as_deref(), Some("b/1/next"));
    }
}

#[tokio::test]
async fn disconnect_after_delivery_does_not_admit_a_replacement_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let lost = Work::new(root.path(), "a", "disconnect");
    let other = Work::new(root.path(), "b", "next");
    for mut driver in drivers(root.path()) {
        let driver = driver.as_mut();
        driver
            .send_dispatch(&lost.envelope, &lost.material)
            .await
            .unwrap();
        assert!(!driver.is_dispatch_ready());
        // The established session can be acknowledged even if the prompt
        // outcome is never observed. It cannot stand in for a terminal event.
        assert!(driver.next_event(&lost.envelope).await.unwrap().is_some());
        let event =
            tokio::time::timeout(Duration::from_secs(15), driver.next_event(&lost.envelope))
                .await
                .expect("bounded disconnect");
        assert!(event.is_err());
        assert!(lost.take(driver).await.is_none());
        assert!(!driver.is_dispatch_ready());
        let error = driver
            .send_dispatch(&other.envelope, &other.material)
            .await
            .unwrap_err();
        assert_eq!(error.certainty, DriverErrorCertainty::ProvenNotSent);
    }
}

#[tokio::test]
async fn foreign_handshake_responses_and_blank_session_ids_never_authorize_a_prompt() {
    let root = tempfile::tempdir().unwrap();
    let work = Work::new(root.path(), "a", "never-send");
    for mode in ["foreign-init", "foreign-session", "blank-session"] {
        for mut driver in configured_drivers(root.path(), mode) {
            let result = driver.send_dispatch(&work.envelope, &work.material).await;
            assert!(result.is_err(), "accepted {mode}");
            assert_eq!(
                result.unwrap_err().certainty,
                DriverErrorCertainty::ProvenNotSent
            );
            assert!(driver.is_dispatch_ready());
        }
    }
}

//! One real daemon restart and one dispatch after an accepted Memory change.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13_replaced_memory_invalidates_the_preview_across_restart_and_reaches_only_new_work() {
    const OLD: &str = "EgoPulse governed Memory is Founder accepted.";
    const NEW: &str = "EgoPulse governed Memory now requires the compact export.";
    const NEW_ID: &str = "memory-compact-export";
    const SCOPE: &str = "scope:founder";

    async fn prepare(instance: &str, key: &str) -> serde_json::Value {
        let output = run_m12_cli(
            instance,
            &[
                "work",
                "prepare",
                "--intent",
                "Use EgoPulse governed Memory for this repository change",
                "--scope",
                SCOPE,
                "--work-type",
                "governed_repository_change",
                "--context-ref",
                "context.md",
                "--idempotency-key",
                key,
                "--json",
            ],
        )
        .await;
        let preview = m12_memory_json(&output, "work preview");
        assert_eq!(preview["data"]["readyForFounderConfirmation"], true);
        preview
    }

    async fn confirm(
        instance: &str,
        preview: &serde_json::Value,
        key: &str,
    ) -> std::process::Output {
        run_m12_tui(
            instance,
            &[
                "--instance",
                instance,
                "work-confirm",
                preview["data"]["snapshotId"].as_str().expect("snapshot"),
                "--confirmation-binding-sha256",
                preview["data"]["confirmationBindingSha256"]
                    .as_str()
                    .expect("binding"),
                "--idempotency-key",
                key,
                "--json",
            ],
        )
        .await
    }

    fn memory_sources(preview: &serde_json::Value) -> Vec<&str> {
        preview["data"]["includedSources"]
            .as_array()
            .expect("sources")
            .iter()
            .filter(|s| s["authority"] == "memory")
            .map(|s| s["sourceRef"].as_str().expect("source reference"))
            .collect()
    }

    let root =
        M12RootGuard::new(std::env::temp_dir().join(format!("m13-change-{}", Uuid::now_v7())));
    let instance = format!("m13-change-{}", Uuid::now_v7());
    // An archived file is still present, but is not a selected project source.
    fs::write(root.path().join("archived.md"), OLD).expect("archive");
    fs::write(root.path().join("context.md"), "Export settings").expect("source");
    let mut first = M12DaemonGuard::new(
        spawn_fixture_with_mode(root.path(), &instance, M13_MEMORY_DISPATCH_MODE).await,
        "before replacement",
    );
    wait_for_m12_daemon(&instance, first.child_mut(), "before replacement").await;
    let old = prepare(&instance, "preview-before").await;
    assert_eq!(memory_sources(&old), ["memory-c5-accepted"]);

    let candidate = run_m12_cli(
        &instance,
        &[
            "memory",
            "candidate",
            "--memory-id",
            NEW_ID,
            "--content",
            NEW,
            "--source-ref",
            "source:export-change",
            "--scope",
            SCOPE,
            "--idempotency-key",
            "export-candidate",
            "--json",
        ],
    )
    .await;
    assert_eq!(
        m12_memory_json(&candidate, "candidate")["data"]["state"],
        "candidate"
    );
    assert_eq!(
        memory_sources(&prepare(&instance, "preview-proposed").await),
        ["memory-c5-accepted"]
    );
    for (op, id, revision, evidence, expected) in [
        (
            "memory-revoke",
            "memory-c5-accepted",
            "2",
            "evidence:old-withdrawn",
            "revoked",
        ),
        (
            "memory-accept",
            NEW_ID,
            "1",
            "evidence:new-approved",
            "accepted",
        ),
    ] {
        let change = run_m12_tui(
            &instance,
            &[
                "--instance",
                &instance,
                op,
                id,
                "--expected-revision",
                revision,
                "--evidence-ref",
                evidence,
                "--idempotency-key",
                op,
                "--json",
            ],
        )
        .await;
        let receipt = m12_memory_json(&change, op);
        assert_eq!(receipt["data"]["state"], expected);
        assert_eq!(receipt["data"]["acknowledgedAfterDurabilityBarrier"], true);
    }
    stop_u04c_fixture(first.child_mut(), "before replacement").await;
    let mut second = M12DaemonGuard::new(
        spawn_fixture_with_mode(root.path(), &instance, M13_MEMORY_DISPATCH_MODE).await,
        "after replacement",
    );
    wait_for_m12_daemon(&instance, second.child_mut(), "after replacement").await;
    let before = u04c_durability(root.path(), None, None).task;
    let stale = confirm(&instance, &old, "confirm-stale").await;
    assert!(
        !stale.status.success(),
        "withdrawn Memory must prevent Task creation"
    );
    let rejected = String::from_utf8_lossy(&stale.stderr);
    assert!(
        rejected.contains("LOCAL_API_ERROR_CODE_INTEGRITY_FAILURE"),
        "{rejected}"
    );
    assert_eq!(u04c_durability(root.path(), None, None).task, before);
    let record = root.path().join(R8A_DRIVER_RECORD);
    assert!(!record.exists());

    let current = prepare(&instance, "preview-current").await;
    assert_eq!(memory_sources(&current), [NEW_ID]);
    assert_ne!(old["data"]["snapshotId"], current["data"]["snapshotId"]);
    assert_ne!(
        old["data"]["memoryPackSnapshotSha256"],
        current["data"]["memoryPackSnapshotSha256"]
    );
    let started = confirm(&instance, &current, "confirm-current").await;
    let receipt = m12_memory_json(&started, "confirm current");
    assert_eq!(receipt["data"]["status"], TaskStatus::Active.as_str_name());
    let ids =
        RoutedWorkIds::from_preview(&current, receipt["data"]["taskId"].as_str().expect("Task"));
    timeout(Duration::from_secs(10), async {
        loop {
            if record.is_file() {
                let state = read_r8b2c_adapter_store(
                    &root.path().join("r8a-adapter.db"),
                    &[0x32; 32],
                    &ids.dispatch_id,
                )
                .expect("observation");
                if state.observation_count == 1 && state.pending_observation_count == 0 {
                    break;
                }
            }
            assert!(
                second
                    .child_mut()
                    .try_wait()
                    .expect("inspect daemon")
                    .is_none()
            );
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("durable dispatch observation");
    let driver: serde_json::Value =
        serde_json::from_slice(&fs::read(record).expect("driver output")).expect("driver JSON");
    assert_eq!(driver["dispatchCount"], 1);
    for field in ["canonicalInputBundleUtf8", "prompt"] {
        let text = driver[field].as_str().expect("dispatch input");
        assert!(text.contains(NEW));
        assert!(!text.contains(OLD));
    }
    assert_eq!(
        fs::read_to_string(root.path().join("archived.md")).expect("kept archive"),
        OLD
    );
    stop_u04c_fixture(second.child_mut(), "after replacement").await;
    root.remove();
}

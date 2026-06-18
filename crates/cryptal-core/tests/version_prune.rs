use cryptal_core::{CoreError, FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db", None)
        .unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

/// Push `n` versions of the secret, returning the secret's current_version.
fn push_versions(s: &Storage, n: usize) -> i64 {
    let mut ver = 0i64;
    for i in 1..=n {
        let sec = s
            .put_secret(
                "myapp",
                "dev",
                &p("/db"),
                "host",
                &format!("v{i}"),
                None,
                None,
            )
            .unwrap();
        ver = sec.current_version;
    }
    ver
}

#[test]
fn prune_keeps_last_n_versions() {
    let (_d, s) = store();
    push_versions(&s, 5);

    let deleted = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 2, None, None)
        .unwrap();

    assert_eq!(deleted, 3, "should have deleted v1, v2, v3");

    let versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].version, 5);
    assert_eq!(versions[1].version, 4);
}

#[test]
fn prune_current_version_never_deleted() {
    let (_d, s) = store();
    push_versions(&s, 3);

    let deleted = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 1, None, None)
        .unwrap();

    assert_eq!(deleted, 2);

    let got = s
        .get_secret("myapp", "dev", &p("/db"), "host", false, false)
        .unwrap();
    assert_eq!(got.value, "v3", "current version must survive and decrypt");

    let versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version, 3);
}

#[test]
fn prune_surviving_versions_still_decrypt() {
    let (_d, s) = store();
    push_versions(&s, 4);

    s.prune_versions("myapp", "dev", &p("/db"), "host", 2, None, None)
        .unwrap();

    let v4 = s.get_version("myapp", "dev", &p("/db"), "host", 4).unwrap();
    assert_eq!(v4.value, "v4");

    let v3 = s.get_version("myapp", "dev", &p("/db"), "host", 3).unwrap();
    assert_eq!(v3.value, "v3");
}

#[test]
fn prune_older_than_filter_respected() {
    let (_d, s) = store();
    push_versions(&s, 3);

    // older_than = 0 (epoch 0): no version has created_at < 0, so nothing deleted.
    let deleted_none = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 1, Some(0), None)
        .unwrap();
    assert_eq!(deleted_none, 0);

    // older_than = far future (year 9999): all prune candidates have created_at < that.
    let far_future = 253_402_300_799_000i64;
    let deleted_all = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 1, Some(far_future), None)
        .unwrap();
    assert_eq!(deleted_all, 2);

    // Verify the audit events include the correct older_than values.
    let events = s
        .list_audit_events(None, None, Some("secret_version:prune"), None, None, 10, 0)
        .unwrap();
    // There are now 2 prune events: one with older_than=0 (deleted 0) and
    // one with older_than=far_future (deleted 2). Find the far_future one.
    let far_future_ev = events
        .iter()
        .find(|ev| {
            let m: serde_json::Value =
                serde_json::from_str(ev.metadata_json.as_deref().unwrap_or("{}")).unwrap();
            m["older_than"] == serde_json::json!(far_future)
        })
        .expect("audit event with far_future older_than not found");
    let meta: serde_json::Value =
        serde_json::from_str(far_future_ev.metadata_json.as_deref().unwrap_or("{}")).unwrap();
    assert_eq!(meta["older_than"], serde_json::json!(far_future));

    let versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version, 3);
}

#[test]
fn prune_keep_last_clamped_to_1_never_deletes_current() {
    let (_d, s) = store();
    push_versions(&s, 3);

    // keep_last=0 → clamped to 1 → current (v3) survives
    let deleted = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 0, None, None)
        .unwrap();
    assert_eq!(deleted, 2, "clamped keep_last=1 deletes v1+v2");

    let got = s
        .get_secret("myapp", "dev", &p("/db"), "host", false, false)
        .unwrap();
    assert_eq!(got.value, "v3", "current version (v3) must still decrypt");
}

#[test]
fn prune_audit_event_recorded() {
    let (_d, s) = store();
    push_versions(&s, 3);

    s.prune_versions("myapp", "dev", &p("/db"), "host", 1, None, None)
        .unwrap();

    let events = s
        .list_audit_events(None, None, Some("secret_version:prune"), None, None, 10, 0)
        .unwrap();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.action, "secret_version:prune");
    let meta: serde_json::Value =
        serde_json::from_str(ev.metadata_json.as_deref().unwrap_or("{}")).unwrap();
    assert_eq!(meta["deleted"], 2);
    assert_eq!(meta["keep_last"], 1);
    assert_eq!(meta["older_than"], serde_json::Value::Null);
}

#[test]
fn prune_nonexistent_secret_returns_not_found() {
    let (_d, s) = store();
    let err = s
        .prune_versions("myapp", "dev", &p("/db"), "missing", 1, None, None)
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)));
}

#[test]
fn prune_leaves_single_version_untouched() {
    let (_d, s) = store();
    push_versions(&s, 1);

    let deleted = s
        .prune_versions("myapp", "dev", &p("/db"), "host", 5, None, None)
        .unwrap();
    assert_eq!(deleted, 0);

    let versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(versions.len(), 1);
}

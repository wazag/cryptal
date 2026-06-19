use cryptal_core::{AuthOutcome, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn list_audit_events_empty_returns_empty() {
    let (_dir, s) = new_store();
    let events = s
        .list_audit_events(None, None, None, None, None, 100, 0)
        .unwrap();
    assert!(events.is_empty());
}

#[test]
fn list_audit_events_returns_all_unfiltered() {
    let (_dir, s) = new_store();
    s.record_auth_event(
        Some("actor1"),
        AuthOutcome::Success,
        "/v1/secrets",
        None,
        Some("GET"),
    )
    .unwrap();
    s.record_auth_event(
        Some("actor2"),
        AuthOutcome::Forbidden,
        "/v1/projects",
        None,
        Some("POST"),
    )
    .unwrap();
    let events = s
        .list_audit_events(None, None, None, None, None, 100, 0)
        .unwrap();
    assert_eq!(events.len(), 2);
}

#[test]
fn list_audit_events_filter_by_actor() {
    let (_dir, s) = new_store();
    s.record_auth_event(
        Some("actor-a"),
        AuthOutcome::Success,
        "/v1/secrets",
        None,
        None,
    )
    .unwrap();
    s.record_auth_event(
        Some("actor-b"),
        AuthOutcome::Success,
        "/v1/secrets",
        None,
        None,
    )
    .unwrap();
    let events = s
        .list_audit_events(None, Some("actor-a"), None, None, None, 100, 0)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor_id.as_deref(), Some("actor-a"));
}

#[test]
fn list_audit_events_filter_by_action() {
    let (_dir, s) = new_store();
    s.record_auth_event(None, AuthOutcome::Success, "/v1/secrets", None, None)
        .unwrap();
    s.record_auth_event(None, AuthOutcome::Missing, "/v1/secrets", None, None)
        .unwrap();
    let events = s
        .list_audit_events(None, None, Some("auth:success"), None, None, 100, 0)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "auth:success");
}

#[test]
fn list_audit_events_time_range_filters() {
    use std::thread::sleep;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let (_dir, s) = new_store();

    // Insert the first event, then wait long enough that the next ms boundary
    // is guaranteed to be crossed before we capture `mid`.
    s.record_auth_event(None, AuthOutcome::Success, "/v1/a", None, None)
        .unwrap();
    sleep(Duration::from_millis(5));

    let mid = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    // Insert the second event after mid so its ts >= mid.
    s.record_auth_event(None, AuthOutcome::Success, "/v1/b", None, None)
        .unwrap();

    // since=mid should only return the second event (ts >= mid).
    let events = s
        .list_audit_events(None, None, None, Some(mid), None, 100, 0)
        .unwrap();
    // Should contain at least the second event (ts >= mid).
    assert!(!events.is_empty());

    // until=mid should only return the first event (ts < mid).
    let events = s
        .list_audit_events(None, None, None, None, Some(mid), 100, 0)
        .unwrap();
    // The first event was inserted before mid.
    assert!(!events.is_empty());
    for e in &events {
        assert!(e.ts < mid, "event ts {} should be < mid {}", e.ts, mid);
    }
}

#[test]
fn list_audit_events_limit_and_offset() {
    let (_dir, s) = new_store();
    for i in 0..5i32 {
        s.record_auth_event(
            Some(&format!("actor{i}")),
            AuthOutcome::Success,
            "/v1/secrets",
            None,
            None,
        )
        .unwrap();
    }
    let page1 = s
        .list_audit_events(None, None, None, None, None, 2, 0)
        .unwrap();
    let page2 = s
        .list_audit_events(None, None, None, None, None, 2, 2)
        .unwrap();
    let page3 = s
        .list_audit_events(None, None, None, None, None, 2, 4)
        .unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page2.len(), 2);
    assert_eq!(page3.len(), 1);
    // Confirm no overlap by id.
    let ids1: Vec<_> = page1.iter().map(|e| &e.id).collect();
    let ids2: Vec<_> = page2.iter().map(|e| &e.id).collect();
    assert!(ids1.iter().all(|id| !ids2.contains(id)));
}

#[test]
fn list_audit_events_order_is_descending_ts() {
    let (_dir, s) = new_store();
    for i in 0..3i32 {
        s.record_auth_event(
            Some(&format!("actor{i}")),
            AuthOutcome::Success,
            "/v1/secrets",
            None,
            None,
        )
        .unwrap();
    }
    let events = s
        .list_audit_events(None, None, None, None, None, 100, 0)
        .unwrap();
    // ts values should be non-increasing (DESC).
    for w in events.windows(2) {
        assert!(w[0].ts >= w[1].ts);
    }
}

#[test]
fn list_audit_events_metadata_round_trips() {
    let (_dir, s) = new_store();
    s.record_auth_event(
        None,
        AuthOutcome::Success,
        "/v1/secrets",
        Some("127.0.0.1:1234"),
        Some("GET"),
    )
    .unwrap();
    let events = s
        .list_audit_events(None, None, None, None, None, 100, 0)
        .unwrap();
    assert_eq!(events.len(), 1);
    let meta_str = events[0].metadata_json.as_deref().unwrap();
    let meta: serde_json::Value = serde_json::from_str(meta_str).unwrap();
    assert_eq!(meta["remote_addr"], "127.0.0.1:1234");
    assert_eq!(meta["method"], "GET");
}

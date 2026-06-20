//! Integration tests for `Storage::rotate_kms_key` and `Storage::rotate_root_key`.
//!
//! Each test opens a real on-disk SQLite database (via `tempfile`) and exercises the
//! full rotation path including persistence (reopen), atomicity, and the audit-log
//! invariant that no key material appears in event metadata.

use cryptal_core::{CoreError, crypto::Key32, path::FolderPath, storage::Storage};
use rusqlite::{Connection, params};
use tempfile::tempdir;

// ── helpers ──────────────────────────────────────────────────────────────────

/// Open a raw rusqlite connection to the same DB file (read-only for inspection).
fn raw_conn(path: &std::path::Path) -> Connection {
    Connection::open(path).expect("raw open failed")
}

/// Read the current `kms_key.key_wrapped` blob.
fn read_kms_wrapped(c: &Connection) -> Vec<u8> {
    c.query_row("SELECT key_wrapped FROM kms_key WHERE id = 1", [], |r| {
        r.get(0)
    })
    .expect("kms_key row missing")
}

/// Read `project.dek_wrapped` for the given project id.
fn read_dek_wrapped(c: &Connection, project_id: &str) -> Vec<u8> {
    c.query_row(
        "SELECT dek_wrapped FROM project WHERE id = ?1",
        params![project_id],
        |r| r.get(0),
    )
    .expect("project row missing")
}

// ── KMS key rotation ─────────────────────────────────────────────────────────

#[test]
fn rotate_kms_key_re_wraps_projects_atomically() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();
    let root = FolderPath::root();

    // 1. Create two projects + one secret each.
    let s = Storage::open(&db_path, rk.clone()).unwrap();
    let p1 = s.create_project("alpha", "Alpha", None).unwrap();
    let p2 = s.create_project("beta", "Beta", None).unwrap();
    s.put_secret("alpha", "dev", &root, "API_KEY", "v1-secret", None, None)
        .unwrap();
    s.put_secret("beta", "dev", &root, "DB_PASS", "hunter2", None, None)
        .unwrap();

    // 2. Capture pre-rotation blobs via a raw SQL connection.
    let raw = raw_conn(&db_path);
    let kms_before = read_kms_wrapped(&raw);
    let dek1_before = read_dek_wrapped(&raw, &p1.id);
    let dek2_before = read_dek_wrapped(&raw, &p2.id);
    drop(raw);

    // 3. Rotate.
    let count = s.rotate_kms_key(Some("admin")).unwrap();
    assert_eq!(count, 2, "should re-wrap exactly 2 projects");

    // 4a. Secrets still decrypt via the live Storage.
    let v1 = s
        .get_secret("alpha", "dev", &root, "API_KEY", false, false)
        .unwrap();
    assert_eq!(v1.value, "v1-secret");
    let v2 = s
        .get_secret("beta", "dev", &root, "DB_PASS", false, false)
        .unwrap();
    assert_eq!(v2.value, "hunter2");

    // 4b. Wrapped blobs changed.
    let raw2 = raw_conn(&db_path);
    let kms_after = read_kms_wrapped(&raw2);
    let dek1_after = read_dek_wrapped(&raw2, &p1.id);
    let dek2_after = read_dek_wrapped(&raw2, &p2.id);
    drop(raw2);

    assert_ne!(kms_before, kms_after, "kms_key blob must change");
    assert_ne!(dek1_before, dek1_after, "project alpha dek must change");
    assert_ne!(dek2_before, dek2_after, "project beta dek must change");

    // 4c. Drop + reopen with the SAME root key: secrets still readable.
    drop(s);
    let s2 = Storage::open(&db_path, rk).unwrap();
    let v1r = s2
        .get_secret("alpha", "dev", &root, "API_KEY", false, false)
        .unwrap();
    assert_eq!(
        v1r.value, "v1-secret",
        "secret survived reopen after KK rotation"
    );
    let v2r = s2
        .get_secret("beta", "dev", &root, "DB_PASS", false, false)
        .unwrap();
    assert_eq!(
        v2r.value, "hunter2",
        "secret survived reopen after KK rotation"
    );
}

#[test]
fn rotate_kms_key_zero_projects() {
    let dir = tempdir().unwrap();
    let rk = Key32::random();
    let s = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
    let count = s.rotate_kms_key(None).unwrap();
    assert_eq!(count, 0);
}

#[test]
fn rotate_kms_key_dek_values_unchanged() {
    // After KK rotation the DEK plaintext is identical — only the wrapping changes.
    // Verify: secrets sealed under the DEK survive across two rotation cycles
    // (each rotation re-wraps the DEK under the new KK but the DEK bytes stay the same,
    // so any successfully-read secret proves DEK plaintext is preserved).
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();

    let s = Storage::open(&db_path, rk.clone()).unwrap();
    s.create_project("myproj", "MyProject", None).unwrap();
    s.put_secret(
        "myproj",
        "dev",
        &FolderPath::root(),
        "SECRET",
        "plaintext",
        None,
        None,
    )
    .unwrap();

    // Rotate twice.
    s.rotate_kms_key(None).unwrap();
    s.rotate_kms_key(None).unwrap();

    // After two rotations the secret must still decrypt to the original value.
    let v = s
        .get_secret("myproj", "dev", &FolderPath::root(), "SECRET", false, false)
        .unwrap();
    assert_eq!(
        v.value, "plaintext",
        "DEK plaintext must be unchanged by KK rotation"
    );

    // Reopen with the original RK and confirm again.
    drop(s);
    let s2 = Storage::open(&db_path, rk).unwrap();
    let v2 = s2
        .get_secret("myproj", "dev", &FolderPath::root(), "SECRET", false, false)
        .unwrap();
    assert_eq!(v2.value, "plaintext");
}

// ── Root key rotation ─────────────────────────────────────────────────────────

#[test]
fn rotate_root_key_live_reads_still_work() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk_a = Key32::random();
    let rk_b = Key32::random();
    let root = FolderPath::root();

    let s = Storage::open(&db_path, rk_a.clone()).unwrap();
    s.create_project("proj", "P", None).unwrap();
    s.put_secret("proj", "dev", &root, "K", "secretval", None, None)
        .unwrap();

    s.rotate_root_key(rk_b.clone(), Some("admin")).unwrap();

    // Live reads still work.
    let v = s
        .get_secret("proj", "dev", &root, "K", false, false)
        .unwrap();
    assert_eq!(v.value, "secretval");
}

#[test]
fn rotate_root_key_reopen_with_new_rk_works() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk_a = Key32::random();
    let rk_b = Key32::random();
    let root = FolderPath::root();

    let s = Storage::open(&db_path, rk_a.clone()).unwrap();
    s.create_project("p", "P", None).unwrap();
    s.put_secret("p", "dev", &root, "S", "myval", None, None)
        .unwrap();
    s.rotate_root_key(rk_b.clone(), None).unwrap();
    drop(s);

    // Reopen with the NEW root key — must succeed + read secret.
    let s2 = Storage::open(&db_path, rk_b).unwrap();
    let v = s2.get_secret("p", "dev", &root, "S", false, false).unwrap();
    assert_eq!(v.value, "myval");
}

#[test]
fn rotate_root_key_reopen_with_old_rk_fails() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk_a = Key32::random();
    let rk_b = Key32::random();

    let s = Storage::open(&db_path, rk_a.clone()).unwrap();
    s.rotate_root_key(rk_b, None).unwrap();
    drop(s);

    // Reopen with OLD root key must fail (KK unwrap fails).
    let err = Storage::open(&db_path, rk_a).unwrap_err();
    assert!(
        matches!(err, CoreError::Crypto(_)),
        "expected Crypto error, got: {err:?}"
    );
}

// ── Combined ─────────────────────────────────────────────────────────────────

#[test]
fn kk_rotation_then_rk_rotation_then_read() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk_a = Key32::random();
    let rk_b = Key32::random();
    let root = FolderPath::root();

    let s = Storage::open(&db_path, rk_a.clone()).unwrap();
    s.create_project("c", "C", None).unwrap();
    s.put_secret("c", "dev", &root, "X", "combo", None, None)
        .unwrap();

    s.rotate_kms_key(None).unwrap();
    s.rotate_root_key(rk_b.clone(), None).unwrap();

    // Live read.
    let v = s.get_secret("c", "dev", &root, "X", false, false).unwrap();
    assert_eq!(v.value, "combo");
    drop(s);

    // Reopen with new RK.
    let s2 = Storage::open(&db_path, rk_b).unwrap();
    let v2 = s2.get_secret("c", "dev", &root, "X", false, false).unwrap();
    assert_eq!(v2.value, "combo");
}

#[test]
fn double_kk_rotation() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();
    let root = FolderPath::root();

    let s = Storage::open(&db_path, rk.clone()).unwrap();
    s.create_project("d", "D", None).unwrap();
    s.put_secret("d", "dev", &root, "Y", "dval", None, None)
        .unwrap();

    let c1 = s.rotate_kms_key(None).unwrap();
    let c2 = s.rotate_kms_key(None).unwrap();
    assert_eq!(c1, 1);
    assert_eq!(c2, 1);

    let v = s.get_secret("d", "dev", &root, "Y", false, false).unwrap();
    assert_eq!(v.value, "dval");
    drop(s);

    let s2 = Storage::open(&db_path, rk).unwrap();
    let v2 = s2.get_secret("d", "dev", &root, "Y", false, false).unwrap();
    assert_eq!(v2.value, "dval");
}

// ── Audit: no key material in metadata ────────────────────────────────────────

#[test]
fn audit_log_contains_no_key_material() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cryptal.db");
    let rk = Key32::random();

    let s = Storage::open(&db_path, rk.clone()).unwrap();
    s.create_project("e", "E", None).unwrap();
    s.put_secret(
        "e",
        "dev",
        &FolderPath::root(),
        "Z",
        "auditcheck",
        None,
        None,
    )
    .unwrap();

    let rk_b = Key32::random();
    s.rotate_kms_key(Some("actor1")).unwrap();
    s.rotate_root_key(rk_b.clone(), Some("actor2")).unwrap();
    drop(s);

    // Inspect audit rows via raw SQL.
    let conn = raw_conn(&db_path);
    let mut stmt = conn
        .prepare("SELECT metadata_json FROM audit_log WHERE action LIKE 'key:%' ORDER BY ts")
        .unwrap();
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(
        rows.len(),
        2,
        "expected exactly 2 key-rotation audit entries"
    );

    for meta in &rows {
        // The metadata must not contain base64 strings that look like keys
        // (44+ char base64 sequences — our Key32 encoded is 43 chars with STANDARD_NO_PAD).
        // We look for strings of 40+ alphanumeric/+/= chars as a conservative signal.
        let suspicious: Vec<&str> = meta
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
            .filter(|s| s.len() >= 40)
            .collect();
        assert!(
            suspicious.is_empty(),
            "audit metadata may contain key material: {meta}"
        );
    }

    // Check that the rotate-kms entry has the project count.
    let kms_meta: serde_json::Value = serde_json::from_str(&rows[0]).unwrap();
    assert!(
        kms_meta.get("rotated_projects").is_some(),
        "rotate-kms metadata should include rotated_projects"
    );
}

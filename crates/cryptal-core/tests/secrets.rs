use cryptal_core::{
    CoreError, FolderPath, PutPersonalSecretOptions, RestorePersonalVersionOptions, Storage,
    crypto::Key32,
};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db", None)
        .unwrap();
    s.create_folder(
        "myapp",
        "dev",
        &FolderPath::parse("/db").unwrap(),
        "postgres",
        None,
    )
    .unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn put_then_get_round_trip() {
    let (_d, s) = store();
    let put = s
        .put_secret(
            "myapp",
            "dev",
            &p("/db/postgres"),
            "host",
            "localhost",
            None,
            None,
        )
        .unwrap();
    assert_eq!(put.current_version, 1);
    let got = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host", false, false)
        .unwrap();
    assert_eq!(got.value, "localhost");
    assert_eq!(got.current_version, 1);
}

#[test]
fn put_again_bumps_version() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, None)
        .unwrap();
    let v2 = s
        .put_secret("myapp", "dev", &p("/db/postgres"), "host", "v2", None, None)
        .unwrap();
    assert_eq!(v2.current_version, 2);
    let got = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host", false, false)
        .unwrap();
    assert_eq!(got.value, "v2");
    assert_eq!(got.current_version, 2);
}

#[test]
fn list_folder_only() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "inner",
        None,
        None,
    )
    .unwrap();
    let outer = s
        .list_secrets("myapp", "dev", &p("/db"), false, false, &[], false)
        .unwrap();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].value, "outer");
}

#[test]
fn list_recursive_walks_subtree() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "inner",
        None,
        None,
    )
    .unwrap();
    let all = s
        .list_secrets("myapp", "dev", &p("/db"), true, false, &[], false)
        .unwrap();
    assert_eq!(all.len(), 2);
    let by_path: std::collections::HashMap<&str, &str> = all
        .iter()
        .map(|s| (s.path.as_str(), s.value.as_str()))
        .collect();
    assert_eq!(by_path.get("/db"), Some(&"outer"));
    assert_eq!(by_path.get("/db/postgres"), Some(&"inner"));
    let paths: Vec<&str> = all.iter().map(|x| x.path.as_str()).collect();
    assert!(paths.contains(&"/db"));
    assert!(paths.contains(&"/db/postgres"));
}

#[test]
fn delete_then_get_404() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.delete_secret("myapp", "dev", &p("/db"), "host", None)
        .unwrap();
    assert!(matches!(
        s.get_secret("myapp", "dev", &p("/db"), "host", false, false),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_folder_404() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/missing"), "x", "y", None, None),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn invalid_secret_name_rejected() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/db"), "Bad Name!", "x", None, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn tampered_ciphertext_fails() {
    use rusqlite::params;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db", None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "localhost", None, None)
        .unwrap();
    {
        let conn = rusqlite::Connection::open(dir.path().join("cryptal.db")).unwrap();
        conn.execute(
            "UPDATE secret
                SET value_ct = CAST((SELECT value_ct FROM secret LIMIT 1) || x'00' AS BLOB)",
            params![],
        )
        .unwrap();
    }
    let err = s
        .get_secret("myapp", "dev", &p("/db"), "host", false, false)
        .unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");
}

#[test]
fn list_recursive_does_not_match_underscore_wildcard_siblings() {
    // Regression: SQL LIKE treats `_` as a single-char wildcard.
    // Listing recursively from /db_test must NOT pick up /dbatest's secrets.
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db_test", None)
        .unwrap();
    s.create_folder("myapp", "dev", &p("/"), "dbatest", None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db_test"), "k", "u_value", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/dbatest"), "k", "a_value", None, None)
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &p("/db_test"), true, false, &[], false)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path, "/db_test");
    assert_eq!(listed[0].value, "u_value");
}

#[test]
fn comment_on_put_persists_to_version_row() {
    let (_d, s) = store();
    // store() already sets up /db and /db/postgres; use /db/postgres directly.
    let put = s
        .put_secret(
            "myapp",
            "dev",
            &p("/db/postgres"),
            "host",
            "v1",
            Some("initial setup"),
            None,
        )
        .unwrap();
    assert_eq!(put.current_version, 1);

    // Reach into the DB to confirm the version row has the comment.
    let path = _d.path().join("cryptal.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let comment: Option<String> = conn
        .query_row(
            "SELECT comment FROM secret_version WHERE secret_id = ?1 AND version = 1",
            rusqlite::params![put.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(comment.as_deref(), Some("initial setup"));
}

#[test]
fn list_versions_returns_desc_order() {
    let (_d, s) = store();
    // store() already creates /db and /db/postgres
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db"),
        "host",
        "v2",
        Some("dns flip"),
        None,
    )
    .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v3", None, None)
        .unwrap();

    let versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0].version, 3);
    assert_eq!(versions[1].version, 2);
    assert_eq!(versions[2].version, 1);
    assert_eq!(versions[1].comment.as_deref(), Some("dns flip"));
    assert_eq!(versions[0].comment, None);
}

#[test]
fn list_versions_excludes_other_secrets() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "h1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "h2", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "port", "5432", None, None)
        .unwrap();

    let host_versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    let port_versions = s.list_versions("myapp", "dev", &p("/db"), "port").unwrap();
    assert_eq!(host_versions.len(), 2);
    assert_eq!(port_versions.len(), 1);
}

#[test]
fn list_versions_missing_secret_404() {
    let (_d, s) = store();
    assert!(matches!(
        s.list_versions("myapp", "dev", &p("/db"), "missing"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn get_version_decrypts_old_value() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db"),
        "host",
        "v2",
        Some("rotation"),
        None,
    )
    .unwrap();

    let v1 = s.get_version("myapp", "dev", &p("/db"), "host", 1).unwrap();
    assert_eq!(v1.value, "v1");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.comment, None);

    let v2 = s.get_version("myapp", "dev", &p("/db"), "host", 2).unwrap();
    assert_eq!(v2.value, "v2");
    assert_eq!(v2.comment.as_deref(), Some("rotation"));
}

#[test]
fn get_version_missing_version_404() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    assert!(matches!(
        s.get_version("myapp", "dev", &p("/db"), "host", 99),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn get_version_missing_secret_404() {
    let (_d, s) = store();
    assert!(matches!(
        s.get_version("myapp", "dev", &p("/db"), "missing", 1),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn restore_version_creates_new_live_version() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v3", None, None)
        .unwrap();

    let restored = s
        .restore_version("myapp", "dev", &p("/db"), "host", 1, None, None)
        .unwrap();
    assert_eq!(restored.current_version, 4);

    // The live row now has v1's value.
    let live = s
        .get_secret("myapp", "dev", &p("/db"), "host", false, false)
        .unwrap();
    assert_eq!(live.value, "v1");
    assert_eq!(live.current_version, 4);

    // The new version row exists and is readable.
    let v4 = s.get_version("myapp", "dev", &p("/db"), "host", 4).unwrap();
    assert_eq!(v4.value, "v1");
}

#[test]
fn restore_version_default_comment() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None, None)
        .unwrap();
    s.restore_version("myapp", "dev", &p("/db"), "host", 1, None, None)
        .unwrap();

    let v3 = s.get_version("myapp", "dev", &p("/db"), "host", 3).unwrap();
    assert_eq!(v3.comment.as_deref(), Some("restored from v1"));
}

#[test]
fn restore_version_user_comment_overrides_default() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None, None)
        .unwrap();
    s.restore_version(
        "myapp",
        "dev",
        &p("/db"),
        "host",
        1,
        Some("reverting bad push"),
        None,
    )
    .unwrap();

    let v3 = s.get_version("myapp", "dev", &p("/db"), "host", 3).unwrap();
    assert_eq!(v3.comment.as_deref(), Some("reverting bad push"));
}

#[test]
fn restore_version_aad_binds_to_new_version_not_old() {
    // Proves the restore re-seals under the new version's AAD: if the
    // restore had naively copied the old ciphertext, get_secret on the
    // live row would fail AEAD verification (AAD says v3, ciphertext was
    // sealed for v1).
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None, None)
        .unwrap();
    s.restore_version("myapp", "dev", &p("/db"), "host", 1, None, None)
        .unwrap();

    // If AAD were wrong, get_secret would return CoreError::Crypto.
    let live = s
        .get_secret("myapp", "dev", &p("/db"), "host", false, false)
        .unwrap();
    assert_eq!(live.value, "v1");
    assert_eq!(live.current_version, 3);
}

#[test]
fn restore_version_missing_404() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None, None)
        .unwrap();
    assert!(matches!(
        s.restore_version("myapp", "dev", &p("/db"), "host", 99, None, None),
        Err(CoreError::NotFound(_))
    ));
}

use rusqlite::Connection;

#[test]
fn put_personal_then_get_personal_round_trip() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "alice-host",
            comment: None,
            owner_identity_id: &owner.id,
            actor_id: Some(&owner.id),
        },
    )
    .unwrap();
    let got = s
        .get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id)
        .unwrap();
    assert_eq!(got.value, "alice-host");
    assert_eq!(got.current_version, 1);
}

#[test]
fn put_personal_bumps_version() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "v1",
            comment: None,
            owner_identity_id: &owner.id,
            actor_id: None,
        },
    )
    .unwrap();
    let v2 = s
        .put_personal_secret(
            "myapp",
            "dev",
            PutPersonalSecretOptions {
                path: &p("/db/postgres"),
                name: "host",
                value: "v2",
                comment: None,
                owner_identity_id: &owner.id,
                actor_id: None,
            },
        )
        .unwrap();
    assert_eq!(v2.current_version, 2);
    let got = s
        .get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id)
        .unwrap();
    assert_eq!(got.value, "v2");
}

#[test]
fn get_personal_404_when_no_override() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn personal_and_shared_coexist_same_name() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "shared-val",
        None,
        None,
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "alice-val",
            comment: None,
            owner_identity_id: &owner.id,
            actor_id: None,
        },
    )
    .unwrap();
    let shared = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host", false, false)
        .unwrap();
    let personal = s
        .get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id)
        .unwrap();
    assert_eq!(shared.value, "shared-val");
    assert_eq!(personal.value, "alice-val");
}

#[test]
fn two_identities_independent_overrides() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    let b = s.create_identity("bob", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "A-val",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "B-val",
            comment: None,
            owner_identity_id: &b.id,
            actor_id: None,
        },
    )
    .unwrap();
    assert_eq!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id)
            .unwrap()
            .value,
        "A-val"
    );
    assert_eq!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &b.id)
            .unwrap()
            .value,
        "B-val"
    );
}

#[test]
fn put_personal_unknown_identity_rejected() {
    let (_d, s) = store();
    let err = s
        .put_personal_secret(
            "myapp",
            "dev",
            PutPersonalSecretOptions {
                path: &p("/db/postgres"),
                name: "host",
                value: "v",
                comment: None,
                owner_identity_id: "ident_nope",
                actor_id: None,
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, cryptal_core::CoreError::Invalid(_)),
        "got: {err:?}"
    );
}

#[test]
fn put_personal_records_audit_event() {
    let (dir, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "secret-val",
            comment: None,
            owner_identity_id: &owner.id,
            actor_id: Some(&owner.id),
        },
    )
    .unwrap();
    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let (action, actor, meta): (String, Option<String>, String) = c.query_row(
        "SELECT action, actor_id, metadata_json FROM audit_log WHERE action='personal_secret:put' ORDER BY rowid DESC LIMIT 1",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!(action, "personal_secret:put");
    assert_eq!(actor.as_deref(), Some(owner.id.as_str()));
    assert!(meta.contains("\"version\""));
    // Plaintext must never reach audit metadata.
    assert!(
        !meta.contains("secret-val"),
        "audit metadata leaked plaintext"
    );
}

#[test]
fn put_secret_persists_actor_id() {
    let (dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "localhost",
        None,
        Some("ident_abc"),
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor.as_deref(), Some("ident_abc"));
}

#[test]
fn put_secret_with_none_actor_persists_null() {
    let (dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "localhost",
        None,
        None,
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(actor.is_none(), "expected NULL, got {actor:?}");
}

#[test]
fn restore_version_persists_actor_id() {
    let (dir, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v2", None, None)
        .unwrap();
    s.restore_version(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        1,
        None,
        Some("ident_xyz"),
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY version DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor.as_deref(), Some("ident_xyz"));
}

fn latest_audit_row(
    db: &std::path::Path,
) -> (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
) {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT action, actor_id, project_id, environment_id, resource_path, metadata_json
               FROM audit_log
              ORDER BY rowid DESC LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap()
}

#[test]
fn put_secret_records_audit_event() {
    let (dir, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "localhost",
        None,
        Some("ident_abc"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "secret:put");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert!(row.2.is_some());
    assert!(row.3.is_some());
    assert_eq!(
        row.4.as_deref(),
        Some("projects/myapp/environments/dev/secrets/db/postgres/host")
    );
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["version"], 1);
}

#[test]
fn delete_secret_records_audit_event() {
    let (dir, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, None)
        .unwrap();
    s.delete_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        Some("ident_xyz"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "secret:delete");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    assert_eq!(
        row.4.as_deref(),
        Some("projects/myapp/environments/dev/secrets/db/postgres/host")
    );
}

#[test]
fn restore_version_records_audit_event() {
    let (dir, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, None)
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v2", None, None)
        .unwrap();
    s.restore_version(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        1,
        None,
        Some("ident_restorer"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "secret:restore");
    assert_eq!(row.1.as_deref(), Some("ident_restorer"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["restored_from"], 1);
    assert_eq!(m["new_version"], 3);
}

#[test]
fn list_personal_secrets_returns_only_owner_rows() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    let b = s.create_identity("bob", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "A1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "port",
            value: "A2",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "B1",
            comment: None,
            owner_identity_id: &b.id,
            actor_id: None,
        },
    )
    .unwrap();
    let alice_list = s
        .list_personal_secrets("myapp", "dev", &p("/db/postgres"), &a.id)
        .unwrap();
    assert_eq!(alice_list.len(), 2);
    assert!(alice_list.iter().all(|x| x.value.starts_with('A')));
}

#[test]
fn delete_personal_secret_round_trip() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "A1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.delete_personal_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        &a.id,
        Some(&a.id),
    )
    .unwrap();
    assert!(matches!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn delete_personal_secret_404_when_absent() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.delete_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id, None),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn delete_personal_secret_records_audit_event() {
    use rusqlite::Connection;
    let (dir, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "A1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.delete_personal_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        &a.id,
        Some(&a.id),
    )
    .unwrap();
    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let action: String = c.query_row(
        "SELECT action FROM audit_log WHERE action='personal_secret:delete' ORDER BY rowid DESC LIMIT 1",
        [], |r| r.get(0)).unwrap();
    assert_eq!(action, "personal_secret:delete");
}

#[test]
fn delete_identity_cascades_personal_secrets() {
    use rusqlite::Connection;
    let (dir, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "A1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.delete_identity(&a.id, None).unwrap();
    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let cnt: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM secret WHERE type='personal' AND owner_identity_id=?1",
            rusqlite::params![&a.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        cnt, 0,
        "personal secrets should cascade-delete with the identity"
    );
}

#[test]
fn restore_personal_version_restores_prior_value() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "v1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "v2",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    let restored = s
        .restore_personal_version(
            "myapp",
            "dev",
            RestorePersonalVersionOptions {
                path: &p("/db/postgres"),
                name: "host",
                version: 1,
                comment: None,
                owner_identity_id: &a.id,
                actor_id: Some(&a.id),
            },
        )
        .unwrap();
    assert_eq!(restored.current_version, 3);
    let got = s
        .get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id)
        .unwrap();
    assert_eq!(got.value, "v1");
}

#[test]
fn restore_personal_version_records_audit_event() {
    use rusqlite::Connection;
    let (dir, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "v1",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "v2",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    s.restore_personal_version(
        "myapp",
        "dev",
        RestorePersonalVersionOptions {
            path: &p("/db/postgres"),
            name: "host",
            version: 1,
            comment: None,
            owner_identity_id: &a.id,
            actor_id: Some(&a.id),
        },
    )
    .unwrap();
    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let (action, meta): (String, String) = c.query_row(
        "SELECT action, metadata_json FROM audit_log WHERE action='personal_secret:restore' ORDER BY rowid DESC LIMIT 1",
        [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(action, "personal_secret:restore");
    assert!(meta.contains("\"restored_from\""));
    assert!(meta.contains("\"new_version\""));
}

#[test]
fn restore_personal_version_404_when_no_personal_secret() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.restore_personal_version(
            "myapp",
            "dev",
            RestorePersonalVersionOptions {
                path: &p("/db/postgres"),
                name: "host",
                version: 1,
                comment: None,
                owner_identity_id: &a.id,
                actor_id: None,
            },
        ),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn resolved_returns_personal_when_override_exists() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "shared-val",
        None,
        None,
    )
    .unwrap();
    s.put_personal_secret(
        "myapp",
        "dev",
        PutPersonalSecretOptions {
            path: &p("/db/postgres"),
            name: "host",
            value: "alice-val",
            comment: None,
            owner_identity_id: &a.id,
            actor_id: None,
        },
    )
    .unwrap();
    let (sec, is_personal) = s
        .get_secret_resolved(
            "myapp",
            "dev",
            &p("/db/postgres"),
            "host",
            Some(&a.id),
            false,
        )
        .unwrap();
    assert_eq!(sec.value, "alice-val");
    assert!(is_personal);
}

#[test]
fn resolved_falls_back_to_shared_when_no_override() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "shared-val",
        None,
        None,
    )
    .unwrap();
    let (sec, is_personal) = s
        .get_secret_resolved(
            "myapp",
            "dev",
            &p("/db/postgres"),
            "host",
            Some(&a.id),
            false,
        )
        .unwrap();
    assert_eq!(sec.value, "shared-val");
    assert!(!is_personal);
}

#[test]
fn resolved_viewer_none_returns_shared() {
    let (_d, s) = store();
    s.put_secret(
        "myapp",
        "dev",
        &p("/db/postgres"),
        "host",
        "shared-val",
        None,
        None,
    )
    .unwrap();
    let (sec, is_personal) = s
        .get_secret_resolved("myapp", "dev", &p("/db/postgres"), "host", None, false)
        .unwrap();
    assert_eq!(sec.value, "shared-val");
    assert!(!is_personal);
}

#[test]
fn resolved_404_when_neither_exists() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.get_secret_resolved(
            "myapp",
            "dev",
            &p("/db/postgres"),
            "host",
            Some(&a.id),
            false
        ),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

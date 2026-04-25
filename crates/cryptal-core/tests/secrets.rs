use cryptal_core::{CoreError, FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db")
        .unwrap();
    s.create_folder(
        "myapp",
        "dev",
        &FolderPath::parse("/db").unwrap(),
        "postgres",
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
        .put_secret("myapp", "dev", &p("/db/postgres"), "host", "localhost")
        .unwrap();
    assert_eq!(put.current_version, 1);
    let got = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host")
        .unwrap();
    assert_eq!(got.value, "localhost");
    assert_eq!(got.current_version, 1);
}

#[test]
fn put_again_bumps_version() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1")
        .unwrap();
    let v2 = s
        .put_secret("myapp", "dev", &p("/db/postgres"), "host", "v2")
        .unwrap();
    assert_eq!(v2.current_version, 2);
    let got = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host")
        .unwrap();
    assert_eq!(got.value, "v2");
    assert_eq!(got.current_version, 2);
}

#[test]
fn list_folder_only() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer")
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "inner")
        .unwrap();
    let outer = s.list_secrets("myapp", "dev", &p("/db"), false).unwrap();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].value, "outer");
}

#[test]
fn list_recursive_walks_subtree() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer")
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "inner")
        .unwrap();
    let all = s.list_secrets("myapp", "dev", &p("/db"), true).unwrap();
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
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1")
        .unwrap();
    s.delete_secret("myapp", "dev", &p("/db"), "host").unwrap();
    assert!(matches!(
        s.get_secret("myapp", "dev", &p("/db"), "host"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_folder_404() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/missing"), "x", "y"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn invalid_secret_name_rejected() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/db"), "Bad Name!", "x"),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn tampered_ciphertext_fails() {
    use rusqlite::params;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db")
        .unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "localhost")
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
    let err = s.get_secret("myapp", "dev", &p("/db"), "host").unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");
}

#[test]
fn list_recursive_does_not_match_underscore_wildcard_siblings() {
    // Regression: SQL LIKE treats `_` as a single-char wildcard.
    // Listing recursively from /db_test must NOT pick up /dbatest's secrets.
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db_test").unwrap();
    s.create_folder("myapp", "dev", &p("/"), "dbatest").unwrap();
    s.put_secret("myapp", "dev", &p("/db_test"), "k", "u_value")
        .unwrap();
    s.put_secret("myapp", "dev", &p("/dbatest"), "k", "a_value")
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &p("/db_test"), true)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path, "/db_test");
    assert_eq!(listed[0].value, "u_value");
}

use rusqlite::Connection;

#[test]
fn v006_adds_owner_column_nullable() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let cols: Vec<(String, i64)> = conn
        .prepare("PRAGMA table_info(secret)")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let owner = cols.iter().find(|(n, _)| n == "owner_identity_id");
    assert!(owner.is_some(), "owner_identity_id missing: {cols:?}");
    assert_eq!(owner.unwrap().1, 0, "owner_identity_id should be nullable");
}

#[test]
fn v006_creates_both_partial_indexes() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let idx: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='secret'")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        idx.iter().any(|n| n == "secret_shared_unique"),
        "indexes: {idx:?}"
    );
    assert!(
        idx.iter().any(|n| n == "secret_personal_unique"),
        "indexes: {idx:?}"
    );
}

#[test]
fn v006_uniqueness_semantics() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

    let mk = |id: &str, name: &str, ty: &str, owner: Option<&str>| {
        conn.execute(
            "INSERT INTO secret
               (id, folder_id, name, value_ct, value_nonce, type, owner_identity_id,
                current_version, created_at, updated_at)
             VALUES (?1, 'f1', ?2, x'00', x'00', ?3, ?4, 1, 0, 0)",
            rusqlite::params![id, name, ty, owner],
        )
    };

    mk("s1", "host", "shared", None).unwrap();
    assert!(
        mk("s2", "host", "shared", None).is_err(),
        "dup shared allowed"
    );
    mk("p1", "host", "personal", Some("idA")).unwrap();
    mk("p2", "host", "personal", Some("idB")).unwrap();
    assert!(
        mk("p3", "host", "personal", Some("idA")).is_err(),
        "dup personal allowed"
    );
}

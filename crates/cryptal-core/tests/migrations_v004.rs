use rusqlite::Connection;

#[test]
fn v004_creates_identity_kind_table_and_seeds() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(identity_kind)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(cols.contains(&"slug".to_string()), "cols: {cols:?}");
    assert!(cols.contains(&"description".to_string()), "cols: {cols:?}");
    assert!(cols.contains(&"created_at".to_string()), "cols: {cols:?}");

    let kinds: Vec<String> = conn
        .prepare("SELECT slug FROM identity_kind ORDER BY slug")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        kinds,
        vec!["service-account".to_string(), "user".to_string()]
    );
}

#[test]
fn v004_identity_table_has_fk_to_identity_kind() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    conn.execute("PRAGMA foreign_keys = ON", []).unwrap();

    // FK should reject unknown kind.
    let err = conn
        .execute(
            "INSERT INTO identity (id, name, kind, created_at)
             VALUES ('01H0', 'x', 'nonexistent-kind', 0)",
            [],
        )
        .expect_err("expected FK rejection, got Ok");
    match err {
        rusqlite::Error::SqliteFailure(e, _) => {
            assert_eq!(
                e.code,
                rusqlite::ErrorCode::ConstraintViolation,
                "expected ConstraintViolation, got: {e:?}"
            );
        }
        other => panic!("expected ConstraintViolation, got: {other:?}"),
    }

    // FK should accept seeded kind.
    conn.execute(
        "INSERT INTO identity (id, name, kind, created_at)
         VALUES ('01H1', 'x', 'user', 0)",
        [],
    )
    .unwrap();
}

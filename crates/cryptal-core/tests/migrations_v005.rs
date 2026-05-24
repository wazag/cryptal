use rusqlite::Connection;

#[test]
fn v005_adds_actor_id_and_attached_at_to_secret_tag() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<(String, i64)> = conn
        .prepare("PRAGMA table_info(secret_tag)")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    let actor = cols.iter().find(|(n, _)| n == "actor_id");
    let attached = cols.iter().find(|(n, _)| n == "attached_at");
    assert!(actor.is_some(), "actor_id column missing: {cols:?}");
    assert!(attached.is_some(), "attached_at column missing: {cols:?}");
    // notnull flag in PRAGMA table_info is column index 3; 0 = nullable.
    assert_eq!(actor.unwrap().1, 0, "actor_id should be nullable");
    assert_eq!(attached.unwrap().1, 0, "attached_at should be nullable");
}

use rusqlite::Connection;

#[test]
fn migrations_apply_to_fresh_db() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='project'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

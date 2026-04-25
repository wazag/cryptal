use rusqlite::Connection;

#[test]
fn v002_adds_timestamps_to_environment_and_folder() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let env_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(environment)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        env_cols.contains(&"created_at".to_string()),
        "env cols: {env_cols:?}"
    );
    assert!(
        env_cols.contains(&"updated_at".to_string()),
        "env cols: {env_cols:?}"
    );

    let folder_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(folder)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        folder_cols.contains(&"updated_at".to_string()),
        "folder cols: {folder_cols:?}"
    );
}

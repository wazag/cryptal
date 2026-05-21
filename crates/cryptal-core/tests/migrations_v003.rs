use rusqlite::Connection;

#[test]
fn v003_adds_source_recursive_to_folder_import() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(folder_import)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        cols.contains(&"source_recursive".to_string()),
        "folder_import cols: {cols:?}"
    );
}

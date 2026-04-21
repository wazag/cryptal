use refinery::embed_migrations;

embed_migrations!("migrations");

pub fn run(conn: &mut rusqlite::Connection) -> crate::Result<()> {
    migrations::runner()
        .run(conn)
        .map_err(|e| crate::CoreError::Migration(e.to_string()))?;
    Ok(())
}

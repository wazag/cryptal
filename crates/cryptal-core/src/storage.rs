use crate::crypto::{aad_project_dek, unwrap_key, wrap_key, Key32, AAD_KMS_KEY};
use crate::domain::Project;
use crate::error::CoreError;
use crate::Result;
use rusqlite::{params, Connection, OpenFlags};
use ulid::Ulid;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Storage {
    conn: Mutex<Connection>,
    #[allow(dead_code)]
    kms_key: Key32,
    #[allow(dead_code)]
    root_key: Key32,
    #[allow(dead_code)]
    db_path: PathBuf,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl Storage {
    pub fn open(db_path: impl AsRef<Path>, root_key: Key32) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        crate::migrations::run(&mut conn)?;

        let kms_key = load_or_create_kms_key(&conn, &root_key)?;
        Ok(Self {
            conn: Mutex::new(conn),
            kms_key,
            root_key,
            db_path,
        })
    }

    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let guard = self.conn.lock().expect("storage mutex poisoned");
        f(&guard)
    }

    pub(crate) fn kms_key(&self) -> &Key32 {
        &self.kms_key
    }
}

fn load_or_create_kms_key(conn: &Connection, root_key: &Key32) -> Result<Key32> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT key_wrapped FROM kms_key WHERE id = 1", [], |r| r.get(0))
        .ok();
    if let Some(wrapped) = existing {
        return unwrap_key(root_key, &wrapped, AAD_KMS_KEY);
    }
    let new_kk = Key32::random();
    let wrapped = wrap_key(root_key, &new_kk, AAD_KMS_KEY)?;
    let now_ms = now_ms();
    conn.execute(
        "INSERT INTO kms_key (id, key_wrapped, created_at) VALUES (1, ?1, ?2)",
        params![wrapped, now_ms],
    )?;
    Ok(new_kk)
}

pub(crate) fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before epoch")
        .as_millis() as i64
}

impl Storage {
    pub fn create_project(&self, slug: &str, name: &str) -> Result<Project> {
        validate_slug(slug)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        let dek = Key32::random();
        let wrapped = wrap_key(self.kms_key(), &dek, &aad_project_dek(&id))?;
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO project (id, slug, name, dek_wrapped, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, slug, name, wrapped, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Project {
            id,
            slug: slug.to_string(),
            name: name.to_string(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_project(&self, slug: &str) -> Result<Project> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, slug, name, created_at, updated_at FROM project WHERE slug = ?1",
                params![slug],
                |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_projects(&self) -> Result<Vec<Project>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, slug, name, created_at, updated_at FROM project ORDER BY slug",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_project_name(&self, slug: &str, new_name: &str) -> Result<Project> {
        let now = now_ms();
        self.with_conn(|c| {
            let changed = c.execute(
                "UPDATE project SET name = ?1, updated_at = ?2 WHERE slug = ?3",
                params![new_name, now, slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            Ok(())
        })?;
        self.get_project(slug)
    }

    pub fn delete_project(&self, slug: &str) -> Result<()> {
        self.with_conn(|c| {
            let changed =
                c.execute("DELETE FROM project WHERE slug = ?1", params![slug])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            Ok(())
        })
    }
}

fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid(
            "slug must be 1..=64 chars".into(),
        ));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn open_creates_db_and_kms_key() {
        let dir = tempdir().unwrap();
        let rk = Key32::random();
        let s1 = Storage::open(dir.path().join("cryptal.db"), rk.clone()).unwrap();
        let kk1 = s1.kms_key().0;
        drop(s1);

        // Reopening with the same RK must recover the same KK.
        let s2 = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
        assert_eq!(s2.kms_key().0, kk1);
    }

    #[test]
    fn reopen_with_wrong_root_key_fails() {
        let dir = tempdir().unwrap();
        let rk1 = Key32::random();
        Storage::open(dir.path().join("cryptal.db"), rk1).unwrap();
        let rk2 = Key32::random();
        let err = Storage::open(dir.path().join("cryptal.db"), rk2).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)));
    }
}

mod audit;
mod environments;
mod folders;
mod identities;
mod identity_kinds;
mod imports;
mod pdk_cache;
mod projects;
mod roles;
mod secrets;
mod tags;
mod tokens;

use crate::Result;
use crate::crypto::{AAD_KMS_KEY, Key32, unwrap_key, wrap_key};
use pdk_cache::PdkCache;
use rusqlite::{Connection, OpenFlags, params};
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
    pdk_cache: PdkCache,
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
            pdk_cache: PdkCache::new(),
        })
    }

    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let guard = self.conn.lock().expect("storage mutex poisoned");
        f(&guard)
    }

    pub(crate) fn with_tx<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let mut guard = self.conn.lock().expect("storage mutex poisoned");
        let tx = guard.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub(crate) fn kms_key(&self) -> &Key32 {
        &self.kms_key
    }

    pub(crate) fn pdk_cache(&self) -> &PdkCache {
        &self.pdk_cache
    }
}

fn load_or_create_kms_key(conn: &Connection, root_key: &Key32) -> Result<Key32> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT key_wrapped FROM kms_key WHERE id = 1", [], |r| {
            r.get(0)
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreError;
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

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
use crate::crypto::{AAD_KMS_KEY, Key32, aad_project_dek, unwrap_key, wrap_key};
use pdk_cache::PdkCache;
use rusqlite::{Connection, OpenFlags, params};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

pub struct Storage {
    conn: Mutex<Connection>,
    /// Interior-mutable so that `rotate_kms_key` can swap it after committing
    /// the re-wrap transaction.  All accesses clone out of the lock; the write
    /// lock is held only in the rotate methods.
    kms_key: RwLock<Key32>,
    /// Interior-mutable for `rotate_root_key`.
    root_key: RwLock<Key32>,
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
            kms_key: RwLock::new(kms_key),
            root_key: RwLock::new(root_key),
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

    /// Returns a clone of the current KMS key.  The read-lock is scoped to
    /// this call; callers must NOT hold it across a `with_tx` to avoid
    /// deadlocking against `rotate_kms_key`.
    pub(crate) fn kms_key(&self) -> Key32 {
        self.kms_key
            .read()
            .expect("kms_key RwLock poisoned")
            .clone()
    }

    pub(crate) fn pdk_cache(&self) -> &PdkCache {
        &self.pdk_cache
    }

    // ── Key rotation ─────────────────────────────────────────────────────────

    /// Rotate the KMS key: generate a new KK, re-wrap every project DEK under
    /// it, and persist the new KK under the existing root key — all in a single
    /// transaction (atomic; any failure rolls back).
    ///
    /// Returns the number of projects whose `dek_wrapped` was updated.
    ///
    /// After the transaction commits the in-memory `kms_key` is swapped and the
    /// PDK cache is cleared so that subsequent DEK lookups use the new KK.
    pub fn rotate_kms_key(&self, actor_id: Option<&str>) -> Result<u64> {
        // Clone the keys we need BEFORE taking the DB lock so that
        // we never hold both the RwLock read-guard and the Mutex simultaneously.
        let old_kk = self.kms_key();
        let rk = self
            .root_key
            .read()
            .expect("root_key RwLock poisoned")
            .clone();

        let (new_kk, n) = self.with_tx(|c| {
            let new_kk = Key32::random();

            // 1. Re-wrap every project DEK.
            let projects: Vec<(String, Vec<u8>)> = {
                let mut stmt = c.prepare("SELECT id, dek_wrapped FROM project ORDER BY id")?;
                stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?
            };

            let now = now_ms();
            let n = projects.len() as u64;
            for (id, dek_wrapped) in projects {
                let aad = aad_project_dek(&id);
                let dek = unwrap_key(&old_kk, &dek_wrapped, &aad)?;
                let new_wrapped = wrap_key(&new_kk, &dek, &aad)?;
                c.execute(
                    "UPDATE project SET dek_wrapped = ?1, updated_at = ?2 WHERE id = ?3",
                    params![new_wrapped, now, id],
                )?;
            }

            // 2. Persist the new KK row (re-wrapped under the root key).
            let new_kk_wrapped = wrap_key(&rk, &new_kk, AAD_KMS_KEY)?;
            c.execute(
                "UPDATE kms_key SET key_wrapped = ?1, created_at = ?2 WHERE id = 1",
                params![new_kk_wrapped, now],
            )?;

            // 3. Audit (no key material — only counts).
            self.record_event(
                c,
                actor_id,
                "key:rotate-kms",
                None,
                None,
                "admin/rotate-kms-key",
                serde_json::json!({"rotated_projects": n}),
            )?;

            Ok((new_kk, n))
        })?;

        // Transaction committed — swap the in-memory KMS key and flush the PDK cache.
        *self.kms_key.write().expect("kms_key RwLock poisoned") = new_kk;
        self.pdk_cache().clear();

        Ok(n)
    }

    /// Rotate the root key: re-wrap the current KMS key under `new_root_key`
    /// and update the `kms_key` row — all in a single transaction (atomic).
    ///
    /// The KMS key, all DEKs, and all secret values are untouched.
    /// After commit the in-memory `root_key` is swapped.
    ///
    /// The caller is responsible for persisting `new_root_key` so that the next
    /// `Storage::open` can successfully unwrap the KMS key.
    pub fn rotate_root_key(&self, new_root_key: Key32, actor_id: Option<&str>) -> Result<()> {
        // Clone the current KMS key before touching the DB lock.
        let kk = self.kms_key();

        self.with_tx(|c| {
            let new_kk_wrapped = wrap_key(&new_root_key, &kk, AAD_KMS_KEY)?;
            let now = now_ms();
            c.execute(
                "UPDATE kms_key SET key_wrapped = ?1, created_at = ?2 WHERE id = 1",
                params![new_kk_wrapped, now],
            )?;

            self.record_event(
                c,
                actor_id,
                "key:rotate-root",
                None,
                None,
                "admin/rotate-root-key",
                serde_json::json!({}),
            )?;

            Ok(())
        })?;

        // Transaction committed — swap the in-memory root key.
        *self.root_key.write().expect("root_key RwLock poisoned") = new_root_key;

        Ok(())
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

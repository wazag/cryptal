use crate::Result;
use crate::crypto::{Key32, aad_project_dek, unwrap_key};
use lru::LruCache;
use rusqlite::{Connection, OptionalExtension, params};
use std::num::NonZeroUsize;
use std::sync::Mutex;

const CAPACITY: usize = 256;

pub(crate) struct PdkCache {
    inner: Mutex<LruCache<String, Key32>>,
}

impl PdkCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY).unwrap())),
        }
    }

    /// Returns a cloned PDK for `project_id`. Loads + unwraps from DB on miss.
    pub fn get_or_load(
        &self,
        conn: &Connection,
        kms_key: &Key32,
        project_id: &str,
    ) -> Result<Key32> {
        {
            let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
            if let Some(k) = guard.get(project_id) {
                return Ok(k.clone());
            }
        }
        let wrapped: Vec<u8> = conn
            .query_row(
                "SELECT dek_wrapped FROM project WHERE id = ?1",
                params![project_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| crate::CoreError::NotFound(format!("project_id:{project_id}")))?;
        let pdk = unwrap_key(kms_key, &wrapped, &aad_project_dek(project_id))?;
        let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
        guard.put(project_id.to_string(), pdk.clone());
        Ok(pdk)
    }

    pub fn invalidate(&self, project_id: &str) {
        let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
        guard.pop(project_id);
    }

    /// Evict every cached DEK. Used after KMS key rotation so that the next
    /// PDK lookup re-unwraps using the new KMS key.
    pub fn clear(&self) {
        let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
        guard.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AAD_KMS_KEY, Key32, wrap_key};
    use rusqlite::Connection;

    fn fresh_db_with_project(project_id: &str, pdk: &Key32, kms: &Key32) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrations::run(&mut conn).unwrap();
        let wrapped = wrap_key(kms, pdk, &aad_project_dek(project_id)).unwrap();
        conn.execute(
            "INSERT INTO kms_key(id, key_wrapped, created_at) VALUES (1, ?1, 0)",
            params![wrap_key(kms, kms, AAD_KMS_KEY).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO project(id, slug, name, dek_wrapped, created_at, updated_at)
             VALUES (?1, 'p', 'P', ?2, 0, 0)",
            params![project_id, wrapped],
        )
        .unwrap();
        conn
    }

    #[test]
    fn miss_then_hit() {
        let kms = Key32::random();
        let pdk = Key32::random();
        let conn = fresh_db_with_project("PROJ1", &pdk, &kms);
        let cache = PdkCache::new();
        let a = cache.get_or_load(&conn, &kms, "PROJ1").unwrap();
        let b = cache.get_or_load(&conn, &kms, "PROJ1").unwrap();
        assert_eq!(a.0, pdk.0);
        assert_eq!(b.0, pdk.0);
    }

    #[test]
    fn missing_project_returns_not_found() {
        let kms = Key32::random();
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrations::run(&mut conn).unwrap();
        let cache = PdkCache::new();
        let err = cache.get_or_load(&conn, &kms, "MISSING").unwrap_err();
        assert!(matches!(err, crate::CoreError::NotFound(_)));
    }

    #[test]
    fn invalidate_drops_entry() {
        let kms = Key32::random();
        let pdk = Key32::random();
        let conn = fresh_db_with_project("PROJ2", &pdk, &kms);
        let cache = PdkCache::new();
        cache.get_or_load(&conn, &kms, "PROJ2").unwrap();
        cache.invalidate("PROJ2");
        let again = cache.get_or_load(&conn, &kms, "PROJ2").unwrap();
        assert_eq!(again.0, pdk.0);
    }
}

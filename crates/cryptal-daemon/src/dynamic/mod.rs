// crates/cryptal-daemon/src/dynamic/mod.rs

pub mod postgres;

use crate::error::ApiError;
use cryptal_core::{DynamicLease, DynamicProviderConfig, Storage, now_ms};

#[async_trait::async_trait]
pub trait DynamicProvider: Send + Sync {
    async fn create_credential(
        &self,
        username: &str,
        password: &str,
        expiration: &str,
    ) -> anyhow::Result<()>;
    async fn revoke_credential(&self, username: &str) -> anyhow::Result<()>;
}

pub struct IssuedCredential {
    pub username: String,
    pub password: String,
    pub expires_at: i64,
}

/// Generate a Postgres-safe role name: "cryptal_" + lowercase ulid chars,
/// total ≤ 63 chars.
pub fn gen_username() -> String {
    let id = ulid::Ulid::new().to_string().to_lowercase();
    // "cryptal_" is 8 chars; ulid is 26 chars → 34 total, well within 63.
    // Keep only [a-z0-9] (ulid has no other chars when lowercased).
    format!("cryptal_{id}")
}

/// Generate a password of 32 chars from [A-Za-z0-9_].
/// Uses Key32::random() for randomness (already a dep via cryptal-core).
pub fn gen_password() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    let key = cryptal_core::crypto::Key32::random();
    key.0
        .iter()
        .map(|&b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

/// Format an epoch-ms timestamp as RFC3339 UTC (e.g. "2026-06-21T14:30:00Z").
/// Postgres accepts this for VALID UNTIL.
pub fn rfc3339_utc(epoch_ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(epoch_ms / 1000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Extract the `dsn` field from a `{"dsn":"..."}` JSON payload.
pub(crate) fn extract_dsn(conn_json: &[u8]) -> anyhow::Result<String> {
    #[derive(serde::Deserialize)]
    struct DsnOnly {
        dsn: String,
    }
    let parsed: DsnOnly = serde_json::from_slice(conn_json)?;
    Ok(parsed.dsn)
}

pub async fn issue_lease(
    storage: &Storage,
    provider: &dyn DynamicProvider,
    config: &DynamicProviderConfig,
    ttl_secs: i64,
    actor_id: Option<&str>,
) -> Result<IssuedCredential, ApiError> {
    let username = gen_username();
    let password = gen_password();
    let now = now_ms();
    let ttl_ms = ttl_secs.checked_mul(1000).ok_or_else(|| {
        ApiError::Core(cryptal_core::CoreError::Invalid("ttl_secs overflow".into()))
    })?;
    let expires_at = now.checked_add(ttl_ms).ok_or_else(|| {
        ApiError::Core(cryptal_core::CoreError::Invalid(
            "expires_at overflow".into(),
        ))
    })?;
    let exp = rfc3339_utc(expires_at);

    if let Err(e) = provider.create_credential(&username, &password, &exp).await {
        tracing::error!(error = %e, "dynamic provider create_credential failed");
        return Err(ApiError::Upstream("dynamic provider error".to_string()));
    }

    match storage.record_lease(
        &config.id,
        &config.project_id,
        &username,
        now,
        expires_at,
        actor_id,
    ) {
        Ok(_) => {}
        Err(e) => {
            // Best-effort revocation on DB failure.
            let _ = provider.revoke_credential(&username).await;
            return Err(ApiError::from(e));
        }
    }

    Ok(IssuedCredential {
        username,
        password,
        expires_at,
    })
}

pub async fn revoke_lease(
    storage: &Storage,
    provider: &dyn DynamicProvider,
    lease: &DynamicLease,
    actor_id: Option<&str>,
) -> Result<(), ApiError> {
    if lease.revoked_at.is_some() {
        return Ok(());
    }

    match provider.revoke_credential(&lease.username).await {
        Ok(()) => {
            storage.mark_lease_revoked(&lease.id, now_ms(), actor_id)?;
        }
        Err(e) => {
            tracing::error!(error = %e, lease_id = %lease.id, "dynamic provider revoke_credential failed");
            storage.mark_lease_revoke_error(&lease.id, &e.to_string())?;
            return Err(ApiError::Upstream("dynamic provider error".to_string()));
        }
    }
    Ok(())
}

// ── tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
pub mod mock {
    use super::DynamicProvider;
    use std::sync::Mutex;

    pub struct MockProvider {
        pub calls: Mutex<Vec<(String, String)>>,
        pub fail: bool,
    }

    impl MockProvider {
        pub fn new() -> Self {
            Self {
                calls: Mutex::new(vec![]),
                fail: false,
            }
        }
        pub fn failing() -> Self {
            Self {
                calls: Mutex::new(vec![]),
                fail: true,
            }
        }
    }

    #[async_trait::async_trait]
    impl DynamicProvider for MockProvider {
        async fn create_credential(
            &self,
            username: &str,
            _password: &str,
            _expiration: &str,
        ) -> anyhow::Result<()> {
            if self.fail {
                return Err(anyhow::anyhow!("mock create failure"));
            }
            self.calls
                .lock()
                .unwrap()
                .push(("create".to_string(), username.to_string()));
            Ok(())
        }
        async fn revoke_credential(&self, username: &str) -> anyhow::Result<()> {
            if self.fail {
                return Err(anyhow::anyhow!("mock revoke failure"));
            }
            self.calls
                .lock()
                .unwrap()
                .push(("revoke".to_string(), username.to_string()));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockProvider;
    use super::*;
    use cryptal_core::{PutProviderConfigOptions, Storage, crypto::Key32};
    use tempfile::tempdir;

    fn open_storage_with_project() -> (Storage, String) {
        let dir = tempdir().unwrap();
        let rk = Key32::random();
        let storage = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
        let project = storage.create_project("acme", "Acme Corp", None).unwrap();
        (storage, project.id)
    }

    fn put_config(storage: &Storage) -> DynamicProviderConfig {
        storage
            .put_provider_config(
                "acme",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 3600,
                    connection_json: br#"{"dsn":"postgres://admin:s3cr3t@localhost/db"}"#,
                    creation_sql: "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                    revocation_sql: "DROP ROLE IF EXISTS \"{{username}}\";",
                    actor_id: Some("operator"),
                },
            )
            .unwrap()
    }

    #[test]
    fn rfc3339_utc_formats_known_epoch() {
        // 2026-06-21T00:00:00Z = 1782000000 seconds = 1782000000000 ms
        let ms = 1_782_000_000_000i64;
        let s = rfc3339_utc(ms);
        assert_eq!(s, "2026-06-21T00:00:00Z", "unexpected: {s}");
    }

    #[test]
    fn gen_username_format() {
        let u = gen_username();
        assert!(u.starts_with("cryptal_"), "must start with cryptal_: {u}");
        assert!(u.len() <= 63, "must be ≤63 chars: {} chars", u.len());
        assert!(
            u.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "must match [a-z0-9_]: {u}"
        );
    }

    #[test]
    fn gen_password_format() {
        let p = gen_password();
        assert!(p.len() >= 32, "must be ≥32 chars: {} chars", p.len());
        assert!(
            p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "must match [A-Za-z0-9_]: {p}"
        );
    }

    #[tokio::test]
    async fn issue_lease_success() {
        let (storage, _) = open_storage_with_project();
        let config = put_config(&storage);
        let mock = MockProvider::new();

        let ttl = 3600i64;
        let before = now_ms();
        let cred = issue_lease(&storage, &mock, &config, ttl, Some("actor"))
            .await
            .unwrap();
        let after = now_ms();

        // Username format.
        assert!(
            cred.username.starts_with("cryptal_"),
            "username: {}",
            cred.username
        );
        assert!(cred.username.len() <= 63);
        assert!(
            cred.username
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );

        // Password format.
        assert!(cred.password.len() >= 32);
        assert!(
            cred.password
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        );

        // expires_at within reasonable bounds.
        let expected_expires = before + ttl * 1000;
        let expected_expires_max = after + ttl * 1000;
        assert!(cred.expires_at >= expected_expires && cred.expires_at <= expected_expires_max);

        // Mock saw exactly one create call.
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "create");
        assert_eq!(calls[0].1, cred.username);

        // Lease row exists in storage.
        let leases = storage.list_leases("acme", false).unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].username, cred.username);
        assert_eq!(leases[0].expires_at, cred.expires_at);
    }

    #[tokio::test]
    async fn issue_lease_create_failure_no_lease_recorded() {
        let (storage, _) = open_storage_with_project();
        let config = put_config(&storage);
        let mock = MockProvider::failing();

        let result = issue_lease(&storage, &mock, &config, 3600, None).await;
        assert!(result.is_err(), "should fail when provider fails");

        // No lease recorded.
        let leases = storage.list_leases("acme", true).unwrap();
        assert!(
            leases.is_empty(),
            "no lease should be recorded on create failure"
        );
    }

    #[tokio::test]
    async fn revoke_lease_success() {
        let (storage, _) = open_storage_with_project();
        let config = put_config(&storage);
        let create_mock = MockProvider::new();
        let cred = issue_lease(&storage, &create_mock, &config, 3600, None)
            .await
            .unwrap();

        let lease = storage
            .list_leases("acme", false)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let revoke_mock = MockProvider::new();
        revoke_lease(&storage, &revoke_mock, &lease, None)
            .await
            .unwrap();

        // Mock saw a revoke call.
        let calls = revoke_mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "revoke");
        assert_eq!(calls[0].1, cred.username);

        // Lease is now revoked.
        let fetched = storage.get_lease(&lease.id).unwrap();
        assert!(fetched.revoked_at.is_some(), "revoked_at should be set");
    }

    #[tokio::test]
    async fn revoke_lease_failure_sets_error() {
        let (storage, _) = open_storage_with_project();
        let config = put_config(&storage);
        let create_mock = MockProvider::new();
        let _ = issue_lease(&storage, &create_mock, &config, 3600, None)
            .await
            .unwrap();

        let lease = storage
            .list_leases("acme", false)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let revoke_mock = MockProvider::failing();
        let result = revoke_lease(&storage, &revoke_mock, &lease, None).await;
        assert!(result.is_err());

        // revoked_at is NULL, revoke_error is set.
        let fetched = storage.get_lease(&lease.id).unwrap();
        assert!(fetched.revoked_at.is_none(), "revoked_at must remain NULL");
        assert!(fetched.revoke_error.is_some(), "revoke_error must be set");
    }

    #[tokio::test]
    async fn revoke_lease_already_revoked_is_idempotent() {
        let (storage, _) = open_storage_with_project();
        let config = put_config(&storage);
        let create_mock = MockProvider::new();
        let _ = issue_lease(&storage, &create_mock, &config, 3600, None)
            .await
            .unwrap();

        let lease = storage
            .list_leases("acme", false)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        // Revoke once with a good mock.
        let revoke_mock = MockProvider::new();
        revoke_lease(&storage, &revoke_mock, &lease, None)
            .await
            .unwrap();

        // Get the updated lease (now has revoked_at).
        let revoked_lease = storage.get_lease(&lease.id).unwrap();
        // Revoke again with a failing mock — should still return Ok and not call provider.
        let failing_mock = MockProvider::failing();
        revoke_lease(&storage, &failing_mock, &revoked_lease, None)
            .await
            .unwrap();
        let calls = failing_mock.calls.lock().unwrap();
        assert!(
            calls.is_empty(),
            "should not call provider for already-revoked lease"
        );
    }
}

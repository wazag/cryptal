// crates/cryptal-daemon/src/dynamic/postgres.rs

use super::DynamicProvider;
use cryptal_core::DynamicProviderConfig;

pub struct PostgresProvider {
    dsn: String,
    creation_sql: String,
    revocation_sql: String,
}

impl PostgresProvider {
    pub fn from_config(dsn: &str, config: &DynamicProviderConfig) -> Self {
        Self {
            dsn: dsn.to_string(),
            creation_sql: config.creation_sql.clone(),
            revocation_sql: config.revocation_sql.clone(),
        }
    }
}

#[async_trait::async_trait]
impl DynamicProvider for PostgresProvider {
    async fn create_credential(
        &self,
        username: &str,
        password: &str,
        expiration: &str,
    ) -> anyhow::Result<()> {
        let sql = self
            .creation_sql
            .replace("{{username}}", username)
            .replace("{{password}}", password)
            .replace("{{expiration}}", expiration);

        let (client, connection) =
            tokio_postgres::connect(&self.dsn, tokio_postgres::NoTls).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client.batch_execute(&sql).await?;
        Ok(())
    }

    async fn revoke_credential(&self, username: &str) -> anyhow::Result<()> {
        let sql = self.revocation_sql.replace("{{username}}", username);

        let (client, connection) =
            tokio_postgres::connect(&self.dsn, tokio_postgres::NoTls).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client.batch_execute(&sql).await?;
        Ok(())
    }
}

// Optional: #[ignore]d integration test documented for local Postgres
#[cfg(test)]
mod tests {
    #[tokio::test]
    #[ignore = "requires a live Postgres: CRYPTAL_TEST_PG_DSN=postgres://admin:pw@localhost/testdb"]
    async fn postgres_provider_create_revoke_roundtrip() {
        let dsn = std::env::var("CRYPTAL_TEST_PG_DSN").expect("CRYPTAL_TEST_PG_DSN must be set");
        use super::super::DynamicProvider;
        let config = cryptal_core::DynamicProviderConfig {
            id: "test-id".to_string(),
            project_id: "p".to_string(),
            name: "test".to_string(),
            kind: "postgres".to_string(),
            default_ttl_secs: 3600,
            creation_sql:
                "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';"
                    .to_string(),
            revocation_sql: "DROP ROLE IF EXISTS \"{{username}}\";".to_string(),
            created_at: 0,
            updated_at: 0,
        };
        let provider = super::PostgresProvider::from_config(&dsn, &config);
        provider
            .create_credential(
                "cryptal_testuser99",
                "TestP4ss_word",
                "2099-01-01T00:00:00Z",
            )
            .await
            .unwrap();
        provider
            .revoke_credential("cryptal_testuser99")
            .await
            .unwrap();
    }
}

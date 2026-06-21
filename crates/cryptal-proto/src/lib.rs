use serde::{Deserialize, Serialize};
use std::fmt;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ProjectDto {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateProjectRequest {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateProjectRequest {
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListProjectsResponse {
    pub projects: Vec<ProjectDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    #[schema(rename = "type")]
    pub type_: String,
    pub title: String,
    pub status: u16,
    pub detail: Option<String>,
    pub instance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct EnvironmentDto {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub position: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateEnvironmentRequest {
    pub slug: String,
    pub name: String,
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateEnvironmentRequest {
    pub name: Option<String>,
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListEnvironmentsResponse {
    pub environments: Vec<EnvironmentDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct FolderDto {
    pub id: String,
    pub environment_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateFolderRequest {
    pub parent_path: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateFolderRequest {
    pub path: String,
    pub new_name: Option<String>,
    pub new_parent_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListFoldersResponse {
    pub folders: Vec<FolderDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SecretDto {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SecretWithValueDto {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub tags: Vec<TagDto>,
    #[serde(default)]
    pub imported_from: Option<ImportSourceDto>,
    #[serde(default)]
    pub is_personal: bool,
}

impl fmt::Debug for SecretWithValueDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretWithValueDto")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("path", &self.path)
            .field("name", &self.name)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("current_version", &self.current_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("tags", &self.tags)
            .field("imported_from", &self.imported_from)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PutSecretRequest {
    pub path: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListSecretsResponse {
    pub secrets: Vec<SecretWithValueDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SecretVersionMetaDto {
    pub id: String,
    pub version: i64,
    pub created_at: i64,
    pub comment: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct SecretVersionWithValueDto {
    pub id: String,
    pub version: i64,
    pub value: String,
    pub comment: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for SecretVersionWithValueDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVersionWithValueDto")
            .field("id", &self.id)
            .field("version", &self.version)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("comment", &self.comment)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListSecretVersionsResponse {
    pub versions: Vec<SecretVersionMetaDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RestoreVersionRequest {
    pub version: i64,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PruneVersionsRequest {
    pub keep_last: i64,
    #[serde(default)]
    pub older_than: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct PruneVersionsResponse {
    pub deleted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct TagDto {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateTagRequest {
    pub slug: String,
    #[serde(default)]
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateTagRequest {
    #[serde(default)]
    pub new_slug: Option<String>,
    #[serde(default)]
    pub new_color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListTagsResponse {
    pub tags: Vec<TagDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ImportSourceDto {
    pub env: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct FolderImportDto {
    pub id: String,
    pub folder_id: String,
    pub source_env_id: String,
    pub source_env_slug: String,
    pub source_path: String,
    pub source_recursive: bool,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateFolderImportRequest {
    pub source_env: String,
    pub source_path: String,
    pub source_recursive: bool,
    #[serde(default)]
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateFolderImportRequest {
    #[serde(default)]
    pub new_source_env: Option<String>,
    #[serde(default)]
    pub new_source_path: Option<String>,
    #[serde(default)]
    pub new_recursive: Option<bool>,
    #[serde(default)]
    pub new_position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListFolderImportsResponse {
    pub imports: Vec<FolderImportDto>,
}

// ---- Identity kinds ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct IdentityKindDto {
    pub slug: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateIdentityKindRequest {
    pub slug: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListIdentityKindsResponse {
    pub identity_kinds: Vec<IdentityKindDto>,
}

// ---- Identities ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct IdentityDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateIdentityRequest {
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateIdentityRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListIdentitiesResponse {
    pub identities: Vec<IdentityDto>,
}

// ---- Access tokens ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct AccessTokenMetaDto {
    pub id: String,
    pub identity_id: String,
    pub scope: Vec<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MintTokenRequest {
    pub scope: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// `token` is the plaintext, only ever returned at mint time. Manual `Debug`
/// impl redacts it so traceable code paths (tracing, panic messages, dbg!)
/// can't accidentally leak it.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct AccessTokenMintResponse {
    pub token: String,
    pub meta: AccessTokenMetaDto,
}

impl fmt::Debug for AccessTokenMintResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenMintResponse")
            .field("token", &"<redacted>")
            .field("meta", &self.meta)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListAccessTokensResponse {
    pub tokens: Vec<AccessTokenMetaDto>,
}

// ---- Audit ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct AuditEventDto {
    pub id: String,
    pub ts: i64,
    pub actor_id: Option<String>,
    pub action: String,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub resource_path: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListAuditEventsResponse {
    pub events: Vec<AuditEventDto>,
}

// ---- Members (RBAC role assignments) ----

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AssignRoleRequest {
    pub identity_id: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct RoleAssignmentDto {
    pub id: String,
    pub identity_id: String,
    /// Project slug, or `None` for instance-scope assignments.
    pub project: Option<String>,
    pub role: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListMembersResponse {
    pub members: Vec<RoleAssignmentDto>,
}

// ---- Key rotation ----

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateKmsResponse {
    pub rotated_projects: u64,
}

/// The `new_root_key` field holds operator-supplied key material. Manual
/// `Debug` impl redacts it so accidental logging cannot leak key material.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateRootKeyRequest {
    /// Base64-encoded new root key. If absent the daemon generates one.
    pub new_root_key: Option<String>,
}

impl fmt::Debug for RotateRootKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateRootKeyRequest")
            .field(
                "new_root_key",
                &self.new_root_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The `new_root_key` field is sensitive (only present when the daemon cannot
/// persist it to disk). Manual `Debug` impl redacts it so accident logging
/// cannot leak key material.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateRootKeyResponse {
    /// `true` when the daemon wrote the new key to `root.key`; `false` when
    /// the root key is sourced from `CRYPTAL_ROOT_KEY` env and the operator
    /// must update that variable.
    pub persisted: bool,
    /// Present **only** when `persisted = false`. The operator must save this
    /// value and restart with `CRYPTAL_ROOT_KEY=<value>`.
    pub new_root_key: Option<String>,
}

impl fmt::Debug for RotateRootKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateRootKeyResponse")
            .field("persisted", &self.persisted)
            .field(
                "new_root_key",
                &self.new_root_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

// ---- Rotation status ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct KeyRotationStatus {
    pub last_rotated_at: i64,
    pub age_days: u64,
    pub policy_days: Option<u32>,
    pub auto: bool,
    pub due: bool,
    pub rotation_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotationStatusResponse {
    pub kms: KeyRotationStatus,
    pub root: KeyRotationStatus,
}

// ---- SSE events ----

/// A serialisable event emitted after each successful secret mutation.
/// Streamed over SSE at `GET /v1/events`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServerEvent {
    /// Discriminant: `"secret.put"`, `"secret.delete"`, `"secret.restore"`,
    /// `"personal_secret.put"`, `"personal_secret.delete"`, `"personal_secret.restore"`.
    pub kind: String,
    pub project: String,
    pub env: String,
    pub path: String,
    pub name: String,
    /// Unix epoch milliseconds.
    pub ts: i64,
}

// ---- Dynamic secrets ----

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PutProviderRequest {
    pub kind: String,
    pub default_ttl_secs: i64,
    pub dsn: String,
    pub creation_sql: Option<String>,
    pub revocation_sql: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProviderConfigView {
    pub name: String,
    pub kind: String,
    pub default_ttl_secs: i64,
    pub creation_sql: String,
    pub revocation_sql: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProviderListResponse {
    pub providers: Vec<ProviderConfigView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IssueCredsRequest {
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IssuedCredsResponse {
    pub username: String,
    pub password: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LeaseView {
    pub id: String,
    pub config_id: String,
    pub username: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LeaseListResponse {
    pub leases: Vec<LeaseView>,
}

#[cfg(test)]
mod identity_dto_tests {
    use super::*;

    #[test]
    fn access_token_mint_response_debug_redacts_token() {
        let r = AccessTokenMintResponse {
            token: "cryp_super_secret_plaintext".into(),
            meta: AccessTokenMetaDto {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: None,
                created_at: 0,
                last_used_at: None,
            },
        };
        let dbg = format!("{r:?}");
        assert!(
            !dbg.contains("cryp_super_secret_plaintext"),
            "leaked: {dbg}"
        );
        assert!(dbg.contains("redacted"), "no marker: {dbg}");
    }

    #[test]
    fn secret_with_value_dto_defaults_is_personal_false() {
        let json = r#"{
            "id":"s1","folder_id":"f1","path":"/db","name":"host",
            "value":"v","current_version":1,"created_at":0,"updated_at":0,
            "tags":[],"imported_from":null
        }"#;
        let dto: SecretWithValueDto = serde_json::from_str(json).unwrap();
        assert!(
            !dto.is_personal,
            "is_personal must default to false when absent"
        );
    }

    #[test]
    fn rotate_root_key_response_debug_redacts_key() {
        let r = RotateRootKeyResponse {
            persisted: false,
            new_root_key: Some("base64keymaterial==".to_string()),
        };
        let dbg = format!("{r:?}");
        assert!(
            !dbg.contains("base64keymaterial"),
            "key must not appear in debug: {dbg}"
        );
        assert!(
            dbg.contains("redacted"),
            "must contain redacted marker: {dbg}"
        );
    }

    #[test]
    fn rotate_root_key_request_debug_redacts_key() {
        let r = RotateRootKeyRequest {
            new_root_key: Some("mysupersecretkey==".to_string()),
        };
        let dbg = format!("{r:?}");
        assert!(
            !dbg.contains("mysupersecretkey"),
            "key must not appear: {dbg}"
        );
        assert!(dbg.contains("redacted"), "must have redacted marker: {dbg}");
    }

    #[test]
    fn dtos_round_trip_via_serde() {
        let r = AccessTokenMintResponse {
            token: "cryp_x".into(),
            meta: AccessTokenMetaDto {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: Some(1735689600000),
                created_at: 1716336000000,
                last_used_at: None,
            },
        };
        let json = serde_json::to_string(&r).unwrap();
        let parsed: AccessTokenMintResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token, "cryp_x");
        assert_eq!(parsed.meta.scope, vec!["project:*:read"]);
    }
}

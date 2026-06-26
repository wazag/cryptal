use cryptal_proto::{
    AccessTokenMetaDto, AccessTokenMintResponse, AssignRoleRequest, AuditEventDto,
    CreateEnvironmentRequest, CreateFolderImportRequest, CreateFolderRequest,
    CreateIdentityKindRequest, CreateIdentityRequest, CreateProjectRequest, CreateTagRequest,
    EnvironmentDto, FolderDto, FolderImportDto, HealthResponse, IdentityDto, IdentityKindDto,
    ImportSourceDto, IssueCredsRequest, IssuedCredsResponse, KeyRotationStatus, LeaseListResponse,
    LeaseView, ListAccessTokensResponse, ListAuditEventsResponse, ListEnvironmentsResponse,
    ListFolderImportsResponse, ListFoldersResponse, ListIdentitiesResponse,
    ListIdentityKindsResponse, ListMembersResponse, ListProjectsResponse,
    ListSecretVersionsResponse, ListSecretsResponse, ListTagsResponse, MintTokenRequest,
    ProblemDetails, ProjectDto, ProviderConfigView, ProviderListResponse, PruneVersionsRequest,
    PruneVersionsResponse, PutProviderRequest, PutSecretRequest, RestoreVersionRequest,
    RoleAssignmentDto, RotateKmsResponse, RotateRootKeyRequest, RotateRootKeyResponse,
    RotationStatusResponse, SecretDto, SecretVersionMetaDto, SecretVersionWithValueDto,
    SecretWithValueDto, TagDto, UpdateEnvironmentRequest, UpdateFolderImportRequest,
    UpdateFolderRequest, UpdateIdentityRequest, UpdateProjectRequest, UpdateTagRequest,
};
use utoipa::{
    OpenApi,
    openapi::security::{Http, HttpAuthScheme, SecurityScheme},
};

struct BearerAuth;

impl utoipa::Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_token",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Cryptal API",
        version = "0.1.0",
        description = "Cryptal daemon REST API — secrets management, identities, tokens, and audit."
    ),
    paths(
        // Health
        crate::health::get_health,
        // Projects
        crate::projects::create,
        crate::projects::list,
        crate::projects::get_one,
        crate::projects::update,
        crate::projects::destroy,
        // Environments
        crate::environments::create,
        crate::environments::list,
        crate::environments::get_one,
        crate::environments::update,
        crate::environments::destroy,
        // Folders
        crate::folders::create,
        crate::folders::list,
        crate::folders::update,
        crate::folders::destroy,
        // Secrets
        crate::secrets::put_one,
        crate::secrets::get_one,
        crate::secrets::list,
        crate::secrets::destroy,
        crate::secrets::list_versions,
        crate::secrets::get_version,
        crate::secrets::restore_version,
        crate::secrets::prune_versions,
        crate::secrets::attach_tag,
        crate::secrets::detach_tag,
        // Personal secrets
        crate::secrets::put_personal,
        crate::secrets::get_personal,
        crate::secrets::list_personal,
        crate::secrets::destroy_personal,
        crate::secrets::restore_personal,
        // Tags
        crate::tags::create,
        crate::tags::list,
        crate::tags::get_one,
        crate::tags::update,
        crate::tags::destroy,
        // Imports
        crate::imports::create,
        crate::imports::list,
        crate::imports::update,
        crate::imports::destroy,
        // Identity kinds
        crate::identity_kinds::create,
        crate::identity_kinds::list,
        crate::identity_kinds::destroy,
        // Identities
        crate::identities::create,
        crate::identities::list,
        crate::identities::get_one,
        crate::identities::update,
        crate::identities::destroy,
        // Tokens
        crate::tokens::mint,
        crate::tokens::list,
        crate::tokens::revoke,
        // Members
        crate::members::assign_project,
        crate::members::list_project,
        crate::members::remove_project,
        crate::members::assign_instance,
        crate::members::list_instance,
        crate::members::remove_instance,
        // Audit
        crate::audit::list_events,
        // Events
        crate::events::stream_events,
        // Admin
        crate::admin::rotate_kms_key,
        crate::admin::rotate_root_key,
        crate::admin::rotation_status,
        // Dynamic secrets
        crate::dynamic_secrets::put_provider,
        crate::dynamic_secrets::list_providers,
        crate::dynamic_secrets::delete_provider,
        crate::dynamic_secrets::issue_creds,
        crate::dynamic_secrets::list_leases,
        crate::dynamic_secrets::revoke_lease_route,
    ),
    components(
        schemas(
            // Core DTOs
            ProjectDto,
            CreateProjectRequest,
            UpdateProjectRequest,
            ListProjectsResponse,
            HealthResponse,
            ProblemDetails,
            EnvironmentDto,
            CreateEnvironmentRequest,
            UpdateEnvironmentRequest,
            ListEnvironmentsResponse,
            FolderDto,
            CreateFolderRequest,
            UpdateFolderRequest,
            ListFoldersResponse,
            SecretDto,
            SecretWithValueDto,
            PutSecretRequest,
            ListSecretsResponse,
            SecretVersionMetaDto,
            SecretVersionWithValueDto,
            ListSecretVersionsResponse,
            RestoreVersionRequest,
            PruneVersionsRequest,
            PruneVersionsResponse,
            TagDto,
            CreateTagRequest,
            UpdateTagRequest,
            ListTagsResponse,
            ImportSourceDto,
            FolderImportDto,
            CreateFolderImportRequest,
            UpdateFolderImportRequest,
            ListFolderImportsResponse,
            IdentityKindDto,
            CreateIdentityKindRequest,
            ListIdentityKindsResponse,
            IdentityDto,
            CreateIdentityRequest,
            UpdateIdentityRequest,
            ListIdentitiesResponse,
            AccessTokenMetaDto,
            MintTokenRequest,
            AccessTokenMintResponse,
            ListAccessTokensResponse,
            AuditEventDto,
            ListAuditEventsResponse,
            AssignRoleRequest,
            RoleAssignmentDto,
            ListMembersResponse,
            // Admin
            RotateKmsResponse,
            RotateRootKeyRequest,
            RotateRootKeyResponse,
            RotationStatusResponse,
            KeyRotationStatus,
            // Dynamic secrets
            PutProviderRequest,
            ProviderConfigView,
            ProviderListResponse,
            IssueCredsRequest,
            IssuedCredsResponse,
            LeaseView,
            LeaseListResponse,
        )
    ),
    tags(
        (name = "Health", description = "Daemon health check"),
        (name = "Projects", description = "Project management"),
        (name = "Environments", description = "Environment management"),
        (name = "Folders", description = "Folder management"),
        (name = "Secrets", description = "Secret management and versioning"),
        (name = "PersonalSecrets", description = "Per-identity personal secret overrides"),
        (name = "Tags", description = "Tag management"),
        (name = "Imports", description = "Folder import management"),
        (name = "IdentityKinds", description = "Identity kind management"),
        (name = "Identities", description = "Identity management"),
        (name = "Tokens", description = "Access token management"),
        (name = "Members", description = "RBAC role assignment management"),
        (name = "Audit", description = "Audit log"),
        (name = "Events", description = "Server-Sent Events stream"),
        (name = "Admin", description = "Key rotation and rotation status"),
        (name = "DynamicSecrets", description = "Dynamic secret providers and leases"),
    ),
    modifiers(&BearerAuth)
)]
pub struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    /// Asserts that the generated OpenAPI spec includes all admin and
    /// dynamic-secrets paths and their key response schemas.
    #[test]
    fn spec_covers_admin_and_dynamic_secrets_paths() {
        let spec = ApiDoc::openapi();
        let json = serde_json::to_value(&spec).expect("ApiDoc must serialise to JSON");

        let paths = json
            .get("paths")
            .expect("spec must have a 'paths' key")
            .as_object()
            .expect("'paths' must be an object");

        // ── Admin paths ──────────────────────────────────────────────────────
        let required_paths = [
            "/v1/admin/rotate-kms-key",
            "/v1/admin/rotate-root-key",
            "/v1/admin/rotation-status",
            // ── Dynamic-secrets paths ────────────────────────────────────────
            "/v1/projects/{slug}/dynamic-secrets/providers",
            "/v1/projects/{slug}/dynamic-secrets/providers/{name}",
            "/v1/projects/{slug}/dynamic-secrets/providers/{name}/creds",
            "/v1/projects/{slug}/dynamic-secrets/leases",
            "/v1/projects/{slug}/dynamic-secrets/leases/{id}/revoke",
        ];

        let actual_keys: Vec<&str> = paths.keys().map(String::as_str).collect();
        for path in required_paths {
            assert!(
                paths.contains_key(path),
                "spec is missing path {path:?}; actual paths: {actual_keys:?}"
            );
        }

        // ── Schema components ────────────────────────────────────────────────
        let schemas = json
            .pointer("/components/schemas")
            .expect("spec must have components.schemas")
            .as_object()
            .expect("components.schemas must be an object");

        let required_schemas = [
            "RotationStatusResponse",
            "RotateKmsResponse",
            "RotateRootKeyRequest",
            "RotateRootKeyResponse",
            "KeyRotationStatus",
            "ProviderConfigView",
            "ProviderListResponse",
            "PutProviderRequest",
            "IssueCredsRequest",
            "IssuedCredsResponse",
            "LeaseView",
            "LeaseListResponse",
        ];

        let actual_schemas: Vec<&str> = schemas.keys().map(String::as_str).collect();
        for schema in required_schemas {
            assert!(
                schemas.contains_key(schema),
                "spec is missing schema {schema:?}; actual schemas: {actual_schemas:?}"
            );
        }
    }
}

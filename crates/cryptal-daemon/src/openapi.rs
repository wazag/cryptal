use cryptal_proto::{
    AccessTokenMetaDto, AccessTokenMintResponse, AuditEventDto, CreateEnvironmentRequest,
    CreateFolderImportRequest, CreateFolderRequest, CreateIdentityKindRequest,
    CreateIdentityRequest, CreateProjectRequest, CreateTagRequest, EnvironmentDto, FolderDto,
    FolderImportDto, HealthResponse, IdentityDto, IdentityKindDto, ImportSourceDto,
    ListAccessTokensResponse, ListAuditEventsResponse, ListEnvironmentsResponse,
    ListFolderImportsResponse, ListFoldersResponse, ListIdentitiesResponse,
    ListIdentityKindsResponse, ListProjectsResponse, ListSecretVersionsResponse,
    ListSecretsResponse, ListTagsResponse, MintTokenRequest, ProblemDetails, ProjectDto,
    PruneVersionsRequest, PruneVersionsResponse, PutSecretRequest, RestoreVersionRequest,
    SecretDto, SecretVersionMetaDto, SecretVersionWithValueDto, SecretWithValueDto, TagDto,
    UpdateEnvironmentRequest, UpdateFolderImportRequest, UpdateFolderRequest,
    UpdateIdentityRequest, UpdateProjectRequest, UpdateTagRequest,
    AssignRoleRequest, ListMembersResponse, RoleAssignmentDto,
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
    ),
    modifiers(&BearerAuth)
)]
pub struct ApiDoc;

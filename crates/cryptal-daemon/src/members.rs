//! Members management routes — assign, list, and remove role assignments.
//!
//! All routes require `members:*:admin` (enforced via RouteCapabilityTable).
//! Project-scoped routes: POST/GET/DELETE /v1/projects/{project}/members.
//! Instance-scoped routes: POST/GET/DELETE /v1/members.
//!
//! Project slug is taken from the path param as-is; the storage layer resolves
//! it to a project_id and returns NotFound if the project doesn't exist.

use crate::capability::{Domain, RouteCapabilityTable, RouterCapExt};
use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{Method, StatusCode},
    routing::{delete, post},
};
use cryptal_core::{Action, Identity, Role};
use cryptal_proto::{AssignRoleRequest, ListMembersResponse, RoleAssignmentDto};
use serde::Deserialize;

// ── DTO conversion ────────────────────────────────────────────────────────────

/// Convert a `RoleAssignment` (which carries a `project_id` UUID) into a
/// `RoleAssignmentDto` (which exposes the project *slug*).
///
/// The project_id→slug reverse lookup is a cheap point read.
fn to_dto(
    s: &cryptal_core::Storage,
    a: cryptal_core::RoleAssignment,
) -> Result<RoleAssignmentDto, ApiError> {
    let project_slug = a
        .project_id
        .as_deref()
        .map(|id| s.lookup_project_slug(id))
        .transpose()?;
    Ok(RoleAssignmentDto {
        id: a.id,
        identity_id: a.identity_id,
        project: project_slug,
        role: a.role,
        created_at: a.created_at,
    })
}

// ── Query params ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct RemoveQuery {
    role: Option<String>,
}

// ── Router ────────────────────────────────────────────────────────────────────

pub fn router(cap: &RouteCapabilityTable) -> Router<AppState> {
    // All members routes require members:*:admin regardless of HTTP method.
    // We register an explicit override for each (method, path) pair so that
    // POST (default: Write) and GET (default: Read) are also elevated to Admin.
    Router::new()
        // --- Project-scoped ---
        .route(
            "/v1/projects/{project}/members",
            post(assign_project).get(list_project),
        )
        .require_cap(
            cap,
            Method::POST,
            "/v1/projects/{project}/members",
            Domain::Members,
            Action::Admin,
        )
        .require_cap(
            cap,
            Method::GET,
            "/v1/projects/{project}/members",
            Domain::Members,
            Action::Admin,
        )
        .route(
            "/v1/projects/{project}/members/{identity_id}",
            delete(remove_project),
        )
        .require_cap(
            cap,
            Method::DELETE,
            "/v1/projects/{project}/members/{identity_id}",
            Domain::Members,
            Action::Admin,
        )
        // --- Instance-scoped ---
        .route("/v1/members", post(assign_instance).get(list_instance))
        .require_cap(
            cap,
            Method::POST,
            "/v1/members",
            Domain::Members,
            Action::Admin,
        )
        .require_cap(
            cap,
            Method::GET,
            "/v1/members",
            Domain::Members,
            Action::Admin,
        )
        .route("/v1/members/{identity_id}", delete(remove_instance))
        .require_cap(
            cap,
            Method::DELETE,
            "/v1/members/{identity_id}",
            Domain::Members,
            Action::Admin,
        )
}

// ── Project-scoped handlers ───────────────────────────────────────────────────

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/members",
    tag = "Members",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    request_body = AssignRoleRequest,
    responses(
        (status = 200, description = "Role assigned", body = RoleAssignmentDto),
    ),
    security(("bearer_token" = []))
)]
pub async fn assign_project(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(project): Path<String>,
    Json(req): Json<AssignRoleRequest>,
) -> Result<Json<RoleAssignmentDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let role = Role::parse(&req.role)?;
    let assignment = s
        .storage
        .assign_role(&req.identity_id, Some(&project), role, actor_id)?;
    Ok(Json(to_dto(&s.storage, assignment)?))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/members",
    tag = "Members",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    responses(
        (status = 200, description = "List of role assignments", body = ListMembersResponse),
    ),
    security(("bearer_token" = []))
)]
pub async fn list_project(
    State(s): State<AppState>,
    Path(project): Path<String>,
) -> Result<Json<ListMembersResponse>, ApiError> {
    let assignments = s.storage.list_role_assignments(None, Some(&project))?;
    let members = assignments
        .into_iter()
        .map(|a| to_dto(&s.storage, a))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(ListMembersResponse { members }))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/members/{identity_id}",
    tag = "Members",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("identity_id" = String, Path, description = "Identity ID"),
        ("role" = Option<String>, Query, description = "Specific role to remove (omit to remove all)"),
    ),
    responses(
        (status = 204, description = "Role(s) removed"),
    ),
    security(("bearer_token" = []))
)]
pub async fn remove_project(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, identity_id)): Path<(String, String)>,
    Query(q): Query<RemoveQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let role_opt = q.role.as_deref().map(Role::parse).transpose()?;
    s.storage
        .remove_role(&identity_id, Some(&project), role_opt, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Instance-scoped handlers ──────────────────────────────────────────────────

#[utoipa::path(
    post,
    path = "/v1/members",
    tag = "Members",
    request_body = AssignRoleRequest,
    responses(
        (status = 200, description = "Instance role assigned", body = RoleAssignmentDto),
    ),
    security(("bearer_token" = []))
)]
pub async fn assign_instance(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<AssignRoleRequest>,
) -> Result<Json<RoleAssignmentDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let role = Role::parse(&req.role)?;
    let assignment = s
        .storage
        .assign_role(&req.identity_id, None, role, actor_id)?;
    Ok(Json(to_dto(&s.storage, assignment)?))
}

#[utoipa::path(
    get,
    path = "/v1/members",
    tag = "Members",
    responses(
        (status = 200, description = "List of instance role assignments", body = ListMembersResponse),
    ),
    security(("bearer_token" = []))
)]
pub async fn list_instance(
    State(s): State<AppState>,
) -> Result<Json<ListMembersResponse>, ApiError> {
    // list_role_assignments(None, None) returns ALL scopes (instance + project).
    // For the instance route, we want only instance-scope (project_id IS NULL).
    let assignments = s.storage.list_role_assignments(None, None)?;
    let members = assignments
        .into_iter()
        .filter(|a| a.project_id.is_none())
        .map(|a| to_dto(&s.storage, a))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(ListMembersResponse { members }))
}

#[utoipa::path(
    delete,
    path = "/v1/members/{identity_id}",
    tag = "Members",
    params(
        ("identity_id" = String, Path, description = "Identity ID"),
        ("role" = Option<String>, Query, description = "Specific role to remove (omit to remove all)"),
    ),
    responses(
        (status = 204, description = "Instance role(s) removed"),
    ),
    security(("bearer_token" = []))
)]
pub async fn remove_instance(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(identity_id): Path<String>,
    Query(q): Query<RemoveQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let role_opt = q.role.as_deref().map(Role::parse).transpose()?;
    s.storage
        .remove_role(&identity_id, None, role_opt, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

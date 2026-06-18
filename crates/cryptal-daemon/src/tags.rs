use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_core::Identity;
use cryptal_proto::{CreateTagRequest, ListTagsResponse, TagDto, UpdateTagRequest};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/projects/{project}/tags", post(create).get(list))
        .route(
            "/v1/projects/{project}/tags/{tag}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(t: cryptal_core::Tag) -> TagDto {
    TagDto {
        id: t.id,
        project_id: t.project_id,
        slug: t.slug,
        color: t.color,
    }
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/tags",
    tag = "Tags",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    request_body = CreateTagRequest,
    responses(
        (status = 200, description = "Tag created", body = TagDto),
    )
)]
async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(project): Path<String>,
    Json(req): Json<CreateTagRequest>,
) -> Result<Json<TagDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.create_tag(
        &project,
        &req.slug,
        req.color.as_deref(),
        actor_id,
    )?)))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/tags",
    tag = "Tags",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    responses(
        (status = 200, description = "List of tags", body = ListTagsResponse),
    )
)]
async fn list(
    State(s): State<AppState>,
    Path(project): Path<String>,
) -> Result<Json<ListTagsResponse>, ApiError> {
    Ok(Json(ListTagsResponse {
        tags: s
            .storage
            .list_tags(&project)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/tags/{tag}",
    tag = "Tags",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("tag" = String, Path, description = "Tag slug"),
    ),
    responses(
        (status = 200, description = "Tag details", body = TagDto),
    )
)]
async fn get_one(
    State(s): State<AppState>,
    Path((project, tag)): Path<(String, String)>,
) -> Result<Json<TagDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_tag(&project, &tag)?)))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project}/tags/{tag}",
    tag = "Tags",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("tag" = String, Path, description = "Tag slug"),
    ),
    request_body = UpdateTagRequest,
    responses(
        (status = 200, description = "Updated tag", body = TagDto),
    )
)]
async fn update(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, tag)): Path<(String, String)>,
    Json(req): Json<UpdateTagRequest>,
) -> Result<Json<TagDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.update_tag(
        &project,
        &tag,
        req.new_slug.as_deref(),
        req.new_color.as_deref(),
        actor_id,
    )?)))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/tags/{tag}",
    tag = "Tags",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("tag" = String, Path, description = "Tag slug"),
    ),
    responses(
        (status = 204, description = "Tag deleted"),
    )
)]
async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, tag)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_tag(&project, &tag, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

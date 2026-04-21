use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use cryptal_core::CoreError;
use cryptal_proto::ProblemDetails;

pub struct ApiError(pub CoreError);

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, type_, title) = match &self.0 {
            CoreError::NotFound(_) => (StatusCode::NOT_FOUND, "/errors/not-found", "Not found"),
            CoreError::AlreadyExists(_) => (
                StatusCode::CONFLICT,
                "/errors/already-exists",
                "Already exists",
            ),
            CoreError::Invalid(_) => (
                StatusCode::BAD_REQUEST,
                "/errors/invalid",
                "Invalid input",
            ),
            CoreError::Crypto(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "/errors/crypto",
                "Crypto failure",
            ),
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "/errors/internal",
                "Internal error",
            ),
        };
        let body = ProblemDetails {
            type_: type_.to_string(),
            title: title.to_string(),
            status: status.as_u16(),
            detail: Some(self.0.to_string()),
            instance: None,
        };
        (status, Json(body)).into_response()
    }
}

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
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
        let (status, type_, title, detail) = match &self.0 {
            CoreError::NotFound(_) => (
                StatusCode::NOT_FOUND,
                "/errors/not-found",
                "Not found",
                Some(self.0.to_string()),
            ),
            CoreError::AlreadyExists(_) => (
                StatusCode::CONFLICT,
                "/errors/already-exists",
                "Already exists",
                Some(self.0.to_string()),
            ),
            CoreError::Invalid(_) => (
                StatusCode::BAD_REQUEST,
                "/errors/invalid",
                "Invalid input",
                Some(self.0.to_string()),
            ),
            CoreError::Crypto(_) => {
                tracing::error!(error = ?self.0, "crypto failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "/errors/crypto",
                    "Crypto failure",
                    None,
                )
            }
            _ => {
                tracing::error!(error = ?self.0, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "/errors/internal",
                    "Internal error",
                    None,
                )
            }
        };
        let body = ProblemDetails {
            type_: type_.to_string(),
            title: title.to_string(),
            status: status.as_u16(),
            detail,
            instance: None,
        };
        (status, Json(body)).into_response()
    }
}

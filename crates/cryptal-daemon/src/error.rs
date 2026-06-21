use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use cryptal_core::CoreError;
use cryptal_proto::ProblemDetails;

pub enum ApiError {
    Core(CoreError),
    Unauthorized,
    Forbidden { detail: String },
    Upstream(String),
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, type_, title, detail) = match &self {
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "/errors/unauthorized",
                "Unauthorized",
                None,
            ),
            ApiError::Forbidden { detail } => (
                StatusCode::FORBIDDEN,
                "/errors/forbidden",
                "Forbidden",
                Some(detail.clone()),
            ),
            ApiError::Core(CoreError::NotFound(_)) => (
                StatusCode::NOT_FOUND,
                "/errors/not-found",
                "Not found",
                Some(self.core_msg()),
            ),
            ApiError::Core(CoreError::AlreadyExists(_)) => (
                StatusCode::CONFLICT,
                "/errors/already-exists",
                "Already exists",
                Some(self.core_msg()),
            ),
            ApiError::Core(CoreError::Invalid(_)) => (
                StatusCode::BAD_REQUEST,
                "/errors/invalid",
                "Invalid input",
                Some(self.core_msg()),
            ),
            ApiError::Core(CoreError::Crypto(_)) => {
                tracing::error!(error = ?self, "crypto failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "/errors/crypto",
                    "Crypto failure",
                    None,
                )
            }
            ApiError::Core(_) => {
                tracing::error!(error = ?self, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "/errors/internal",
                    "Internal error",
                    None,
                )
            }
            ApiError::Upstream(msg) => {
                tracing::error!(error = %msg, "upstream provider error");
                (
                    StatusCode::BAD_GATEWAY,
                    "/errors/upstream",
                    "Upstream provider error",
                    Some(msg.clone()),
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

impl ApiError {
    fn core_msg(&self) -> String {
        match self {
            ApiError::Core(e) => e.to_string(),
            ApiError::Upstream(msg) => msg.clone(),
            _ => String::new(),
        }
    }
}

impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Core(e) => write!(f, "ApiError::Core({e:?})"),
            ApiError::Unauthorized => write!(f, "ApiError::Unauthorized"),
            ApiError::Forbidden { detail } => write!(f, "ApiError::Forbidden({detail})"),
            ApiError::Upstream(msg) => write!(f, "ApiError::Upstream({msg})"),
        }
    }
}

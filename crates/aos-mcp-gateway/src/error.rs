use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    GatewayTimeout(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl GatewayError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::GatewayTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Map an internal `anyhow::Error` from control-plane/workspace helpers onto the
    /// appropriate HTTP status code instead of returning an opaque `500`.
    pub fn from_anyhow(err: anyhow::Error) -> Self {
        let msg = err.to_string();
        let lower = msg.to_ascii_lowercase();
        if lower.contains("local_source_forbidden")
            || lower.contains("allows at most")
            || lower.contains("restricted to the server operator")
            || lower.contains("policy denied")
        {
            Self::Forbidden(msg)
        } else if lower.contains("timed out") || lower.contains("timeout") {
            Self::GatewayTimeout(msg)
        } else if lower.contains("3-way merge conflict")
            || lower.contains("already exists")
            || lower.contains("claim conflict")
            || lower.contains("toctou")
            || lower.contains("conflict")
        {
            Self::Conflict(msg)
        } else if lower.contains("not found")
            || lower.contains("not initialized")
            || lower.contains("does not exist")
            || lower.contains("missing .git")
        {
            Self::NotFound(msg)
        } else if lower.contains("invalid ")
            || lower.contains("unsupported")
            || lower.contains("refusing")
            || lower.contains("missing ")
            || lower.contains("empty ")
            || lower.contains("path traversal")
            || lower.contains("forbidden")
        {
            Self::BadRequest(msg)
        } else {
            Self::Internal(err)
        }
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let message = match &self {
            Self::Internal(err) => {
                eprintln!("[aegis-gateway] internal error: {err:#}");
                "internal server error".to_string()
            }
            other => other.to_string(),
        };
        let body = json!({ "error": message }).to_string();
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body,
        )
            .into_response()
    }
}

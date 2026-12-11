//! The hosted API's errors: one JSON shape and a status each. The answer is an RFC 9457 problem document (`application/problem+json`: `type`
//! `about:blank`, `title` the status phrase, `status`, `detail` the plain words) that also carries the members this API has always sent,
//! `error` (the plain words) and `code` (the machine code), as extension members so the console and the account app keep working (workspace
//! decision D178). Internal details (SQL, provider bodies) are logged, never returned.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Everything an API handler can fail with. Each kind has a status, a stable code and plain words; internal causes are logged, not returned.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The request is not understood.
    #[error("{0}")]
    BadRequest(String),
    /// Not signed in.
    #[error("sign in first")]
    Unauthorized,
    /// Signed in but not allowed, with the reason.
    #[error("{0}")]
    Forbidden(&'static str),
    /// There is nothing at this address that the caller may see.
    #[error("not found")]
    NotFound,
    /// No route has this path and method (the routers' fallback).
    #[error("no such route")]
    NoRoute,
    /// The request clashes with the current state.
    #[error("{0}")]
    Conflict(String),
    /// The request is understood but its content is refused.
    #[error("{0}")]
    Unprocessable(String),
    /// Validation problems with the page document, by path.
    #[error("the page document has problems")]
    Issues(Vec<link_in_bio_core::Issue>),
    /// A dependency is down.
    #[error("{0}")]
    Unavailable(&'static str),
    /// A per-account limit is reached: which one and when it resets, in plain words, and the seconds until then.
    #[error("{message}")]
    TooMany {
        /// Which limit was reached and when it resets, in plain words.
        message: String,
        /// The seconds until the limit resets (the `Retry-After` header).
        retry_after: u64,
    },
    /// Something unexpected; the cause is logged, not returned.
    #[error("something went wrong; try again")]
    Internal,
}

impl ApiError {
    /// The status and the stable code for each kind of error.
    fn status_code(&self) -> (StatusCode, &'static str) {
        match self {
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            ApiError::NoRoute => (StatusCode::NOT_FOUND, "no_route"),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            ApiError::Unprocessable(_) => (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable"),
            ApiError::Issues(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_page"),
            ApiError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            ApiError::TooMany { .. } => (StatusCode::TOO_MANY_REQUESTS, "limited"),
            ApiError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }
}

impl IntoResponse for ApiError {
    /// The JSON answer: the plain-words error, the machine code, any issues or the retry time, never cached.
    fn into_response(self) -> Response {
        // A rate limit also sets `Retry-After`.
        let (status, code) = self.status_code();
        let mut body = problem(status, &self.to_string(), code);
        if let ApiError::Issues(issues) = &self {
            body["issues"] = serde_json::to_value(issues).unwrap_or_default();
        }
        if let ApiError::TooMany { retry_after, .. } = &self {
            body["retryAfter"] = json!(retry_after);
        }
        let mut r = problem_response(status, body);
        if let ApiError::TooMany { retry_after, .. } = &self {
            r.headers_mut().insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from(*retry_after));
        }
        r
    }
}

/// The RFC 9457 problem document for a status, the plain words and the machine code (the older `error` and `code` members ride along).
pub fn problem(status: StatusCode, words: &str, code: &str) -> serde_json::Value {
    json!({
        "type": "about:blank",
        "title": status.canonical_reason().unwrap_or("Error"),
        "status": status.as_u16(),
        "detail": words,
        "error": words,
        "code": code,
    })
}

/// A problem answer: the document with its own media type (RFC 9457 section 6.1) and no caching.
pub fn problem_response(status: StatusCode, body: serde_json::Value) -> Response {
    let mut r = (status, Json(body)).into_response();
    r.headers_mut()
        .insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("application/problem+json"));
    r.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    r
}

impl From<link_in_bio_store::DbError> for ApiError {
    /// A database error is logged and answered as "unavailable", never with its text.
    fn from(e: link_in_bio_store::DbError) -> Self {
        tracing::error!(error = %e, "database");
        ApiError::Unavailable("the database is unavailable; try again shortly")
    }
}

/// A result that fails with an API error.
pub type ApiResult<T> = Result<T, ApiError>;

/// Unit tests for the problem form.
#[cfg(test)]
mod tests {
    use super::*;

    /// An error answers as an RFC 9457 problem document with the older `error` and `code` members kept.
    #[tokio::test]
    async fn an_error_is_a_problem_document_with_the_older_members() {
        // A 403 with a reason, as a handler returns it.
        let r = ApiError::Forbidden("not yours").into_response();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers().get("content-type").and_then(|v| v.to_str().ok()), Some("application/problem+json"));
        assert_eq!(r.headers().get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
        // The body is small JSON; read it whole.
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            (v["type"].as_str(), v["title"].as_str(), v["status"].as_u64()),
            (Some("about:blank"), Some("Forbidden"), Some(403))
        );
        assert_eq!(v["detail"], "not yours");
        // The members written before the problem form.
        assert_eq!((v["error"].as_str(), v["code"].as_str()), (Some("not yours"), Some("forbidden")));
    }

    /// A rate limit keeps `Retry-After` and the `retryAfter` member next to the problem members.
    #[tokio::test]
    async fn a_rate_limit_keeps_its_retry_time() {
        let r = ApiError::TooMany { message: "slow down".into(), retry_after: 30 }.into_response();
        assert_eq!(r.headers().get("retry-after").and_then(|v| v.to_str().ok()), Some("30"));
        let bytes = axum::body::to_bytes(r.into_body(), 4096).await.expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!((v["status"].as_u64(), v["retryAfter"].as_u64()), (Some(429), Some(30)));
    }
}

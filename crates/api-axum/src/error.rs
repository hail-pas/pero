use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use pero_error::AppError;

use crate::response::ApiResponse;

#[derive(Debug)]
pub struct AppErrorResponder(pub AppError);

impl From<AppError> for AppErrorResponder {
    fn from(err: AppError) -> Self {
        Self(err)
    }
}

impl IntoResponse for AppErrorResponder {
    fn into_response(self) -> Response {
        let err = self.0;
        let status = err.status_code();
        let public = !status.is_server_error();
        if !public {
            tracing::error!(
                code = err.code(),
                status = status.as_u16(),
                "API dependency failed"
            );
        }
        let body = crate::response::ErrorResponse {
            code: err.numeric_code(),
            message: err.message().to_owned(),
            detail: err.detail().filter(|_| public).map(str::to_owned),
            errors: (public && !err.errors().is_empty()).then(|| err.errors().to_vec()),
        };
        (status, axum::Json(body)).into_response()
    }
}

impl<T: serde::Serialize> IntoResponse for ApiResponse<T> {
    fn into_response(self) -> Response {
        (StatusCode::OK, axum::Json(self)).into_response()
    }
}

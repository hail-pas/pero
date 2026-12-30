use axum::extract::State;
use serde::Serialize;

use crate::service::authentication::provider;
use crate::state::app::AppState;
use pero_api_axum::{ApiResponse, AppErrorResponder};

#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub code: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub icon: String,
}

#[derive(Debug, Serialize)]
pub struct ProvidersResponse {
    pub providers: Vec<ProviderInfo>,
}

/// GET /api/providers
///
/// 返回已启用的 social providers 列表，供 OAuth2 客户端使用
pub async fn providers(
    State(state): State<AppState>,
) -> Result<ApiResponse<ProvidersResponse>, AppErrorResponder> {
    let rows = provider::login_options(&state.db, None)
        .await
        .map_err(|error| {
            AppErrorResponder(
                pero_error::AppError::new(
                    pero_error::ErrorKind::ServiceUnavailable,
                    "service_unavailable",
                    "Identity providers unavailable",
                )
                .with_source(error),
            )
        })?;

    let providers = rows
        .into_iter()
        .map(|p| ProviderInfo {
            icon: provider::normalize_icon(&p.icon).to_owned(),
            code: p.code,
            name: p.name,
        })
        .collect();

    Ok(ApiResponse::success(ProvidersResponse { providers }))
}

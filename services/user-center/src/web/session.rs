use axum::http::StatusCode;
use axum_extra::extract::cookie::CookieJar;

use crate::state::app::AppState;
use crate::state::session::SsoSession;

pub async fn extract_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<SsoSession>, StatusCode> {
    Ok(extract_account(state, jar, true)
        .await?
        .map(|(session, _)| session))
}

pub(super) async fn extract_account(
    state: &AppState,
    jar: &CookieJar,
    record_activity: bool,
) -> Result<Option<(SsoSession, crate::db::entity::users::Model)>, StatusCode> {
    let Some(cookie) = jar.get(&state.config.sso.session_cookie_name) else {
        return Ok(None);
    };
    state
        .session_service()
        .validate_account(cookie.value(), record_activity)
        .await
        .map_err(|error| {
            tracing::error!(%error, "Session validation unavailable");
            StatusCode::SERVICE_UNAVAILABLE
        })
}

/// Browser credential lookup for MFA/recovery and logout only. This does not
/// establish an authenticated session for application or protocol access.
pub(crate) async fn extract_browser_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<crate::db::entity::sso_sessions::Model>, StatusCode> {
    Ok(extract_browser_account(state, jar)
        .await?
        .map(|(session, _)| session))
}

pub(crate) async fn extract_browser_account(
    state: &AppState,
    jar: &CookieJar,
) -> Result<
    Option<(
        crate::db::entity::sso_sessions::Model,
        crate::db::entity::users::Model,
    )>,
    StatusCode,
> {
    let Some(cookie) = jar.get(&state.config.sso.session_cookie_name) else {
        return Ok(None);
    };
    state
        .session_service()
        .browser_account(cookie.value())
        .await
        .map_err(|error| {
            tracing::error!(%error, "Browser session lookup unavailable");
            StatusCode::SERVICE_UNAVAILABLE
        })
}

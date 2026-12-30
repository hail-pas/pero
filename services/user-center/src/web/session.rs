use axum::{
    extract::FromRequestParts,
    http::{StatusCode, request::Parts},
};
use axum_extra::extract::cookie::CookieJar;

use crate::db::entity::{sso_sessions, users};
use crate::state::app::AppState;
use crate::state::session::SsoSession;

/// Share the gate's lookup for this request. Mutations recheck under lock.
/// Recovery credentials still have to pass the primary-account check.
#[derive(Clone)]
pub(super) struct BrowserAccount(pub(super) Option<(sso_sessions::Model, users::Model)>);

impl FromRequestParts<AppState> for BrowserAccount {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, StatusCode> {
        if let Some(account) = parts.extensions.remove::<Self>() {
            return Ok(account);
        }
        let jar = CookieJar::from_headers(&parts.headers);
        extract_browser_account(state, &jar).await.map(Self)
    }
}

impl BrowserAccount {
    pub(super) async fn primary(
        self,
        state: &AppState,
        record_activity: bool,
    ) -> Result<Option<(SsoSession, users::Model)>, StatusCode> {
        state
            .session_service()
            .primary_account(self.0, record_activity)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: pero_error::AppError) -> StatusCode {
    tracing::error!(%error, "Session validation unavailable");
    StatusCode::SERVICE_UNAVAILABLE
}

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
) -> Result<Option<(SsoSession, users::Model)>, StatusCode> {
    BrowserAccount(extract_browser_account(state, jar).await?)
        .primary(state, record_activity)
        .await
}

/// Browser credential lookup for MFA/recovery and logout only. This does not
/// establish an authenticated session for application or protocol access.
pub(crate) async fn extract_browser_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<sso_sessions::Model>, StatusCode> {
    Ok(extract_browser_account(state, jar)
        .await?
        .map(|(session, _)| session))
}

pub(crate) async fn extract_browser_account(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<(sso_sessions::Model, users::Model)>, StatusCode> {
    let Some(cookie) = jar.get(&state.config.sso.session_cookie_name) else {
        return Ok(None);
    };
    state
        .session_service()
        .browser_account(cookie.value())
        .await
        .map_err(unavailable)
}

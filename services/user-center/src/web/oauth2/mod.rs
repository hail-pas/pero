pub mod access;
pub mod authorize;
pub mod device;
pub mod end_session;
pub mod select_account;
pub mod tenant;

use axum::routing::get;

pub fn routes() -> axum::Router<crate::state::app::AppState> {
    axum::Router::new()
        .route(
            "/oauth2/authorize",
            get(authorize::authorize).post(authorize::authorize_post),
        )
        .route(
            "/oauth2/diagnostic/authorize",
            get(crate::web::dashboard::integration::authorize),
        )
        .route(
            "/oauth2/diagnostic/callback",
            get(crate::web::dashboard::integration::callback),
        )
        .route("/oauth2/authorize/resume", get(authorize::resume))
        .route(
            "/oauth2/authorize/tenant",
            get(tenant::get).post(tenant::post),
        )
        .route(
            "/oauth2/authorize/access",
            get(access::get).post(access::post),
        )
        .route(
            "/oauth2/session/end",
            get(end_session::end_session).post(end_session::end_session_post),
        )
}

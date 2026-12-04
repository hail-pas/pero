use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;

use crate::state::app::AppState;
use crate::web::{navigation::UserLayout, session::extract_account, util};

#[derive(Debug, serde::Serialize)]
pub struct HomeView {
    pub layout: Option<UserLayout>,
}

pub async fn home(State(state): State<AppState>, jar: CookieJar) -> Response {
    let layout = match extract_account(&state, &jar, true).await {
        Ok(Some((_, user))) => match UserLayout::from_user(&state.db, &user).await {
            Ok(layout) => Some(layout),
            Err(error) => return util::dependency_error(error),
        },
        Ok(None) => None,
        Err(status) => return status.into_response(),
    };
    util::view_response("HomeView", HomeView { layout }, jar)
}

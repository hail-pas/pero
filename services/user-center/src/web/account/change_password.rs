use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;

use super::security::AccountContext;
use crate::service::account::AccountService;
use crate::service::password::PasswordIdentityService;
use crate::state::app::AppState;
use crate::web::account::dto::{ChangePasswordForm, ChangePasswordView};
use crate::web::util;

/// EP-22: GET /account/change-password
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
) -> Response {
    let has_password = match PasswordIdentityService::find(&state.db, account.user.id).await {
        Ok(identity) => identity.is_some(),
        Err(error) => return crate::web::util::dependency_error(error),
    };

    let layout = match super::dto::AccountLayout::from_user(&state.db, &account.user).await {
        Ok(layout) => layout,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);

    let tpl = ChangePasswordView {
        layout,
        csrf_token,
        has_password,
    };
    (jar, pero_api_axum::form::view("ChangePasswordView", tpl)).into_response()
}

/// EP-23: POST /account/change-password（AJAX）
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    axum::Form(form): axum::Form<ChangePasswordForm>,
) -> Response {
    if let Some(error) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return error;
    }
    util::management_response(
        AccountService::new(&state)
            .change_password(
                &account.session,
                form.old_password.as_deref(),
                &form.new_password,
                &form.confirm_password,
            )
            .await,
    )
}

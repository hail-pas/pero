use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use pero_api_axum::{json_ok, json_ok_with_error};

use super::security::AccountContext;
use crate::service::password::PasswordIdentityService;
use crate::service::{ManagementError, account::AccountService};
use crate::state::app::AppState;
use crate::web::account::dto::{ChangePasswordForm, ChangePasswordView};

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
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return json_ok_with_error("invalid_csrf");
    }

    match AccountService::new(&state)
        .change_password(
            &account.session,
            form.old_password.as_deref(),
            &form.new_password,
            &form.confirm_password,
        )
        .await
    {
        Ok(()) => json_ok(),
        Err(error @ ManagementError::Invalid("reauth_required")) => {
            crate::web::util::management_response(Err(error))
        }
        Err(ManagementError::Invalid(code)) => json_ok_with_error(code),
        Err(ManagementError::Validation(message)) => json_ok_with_error(&message),
        Err(error) => crate::web::util::dependency_error(error),
    }
}

use crate::web::navigation::UserLayout;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::{ActiveModelTrait, FromQueryResult, Set, TransactionTrait};

use super::security::AccountContext;
use crate::db::entity::users;
use crate::service::administration::permissions::{GRANTS_SQL, Role};
use crate::state::app::AppState;
use crate::web::account::dto::{ProfileForm, ProfileUser, ProfileView};
use crate::web::util;

/// EP-20: GET /account/profile
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
) -> Response {
    let user = account.user;
    // Read navigation grants and pending contacts in the same snapshot.
    #[derive(FromQueryResult)]
    struct ProfileStatus {
        #[sea_orm(nested)]
        role: Option<Role>,
        has_password: bool,
        pending_email_nonce: String,
        pending_email_value: String,
        pending_phone_nonce: String,
        pending_phone_value: String,
    }
    let status = match ProfileStatus::find_by_statement(crate::db::pg(
        format!("SELECT r.role,{GRANTS_SQL} AS grants,contact.* FROM (
            SELECT EXISTS (SELECT 1 FROM identities WHERE user_id=$1 AND kind='password'
                        AND unbound_at IS NULL) AS has_password,
            COALESCE(max(nonce) FILTER (WHERE change_type='email'), '') AS pending_email_nonce,
            COALESCE(max(new_value::text) FILTER (WHERE change_type='email'), '') AS pending_email_value,
            COALESCE(max(nonce) FILTER (WHERE change_type='phone'), '') AS pending_phone_nonce,
            COALESCE(max(new_value::text) FILTER (WHERE change_type='phone'), '') AS pending_phone_value
            FROM contact_change_requests WHERE user_id=$1 AND status='pending' AND expires_at>statement_timestamp()
         ) contact LEFT JOIN admin_roles r ON r.user_id=$1"),
        [user.id.into()],
    ))
    .one(&state.db)
    .await
    {
        Ok(Some(status)) => status,
        Ok(None) => return util::dependency_error("Missing profile status"),
        Err(error) => return util::dependency_error(error),
    };
    let layout = match status.role.map(Role::access).transpose() {
        Ok(access) => UserLayout::build(&user, access),
        Err(error) => return util::dependency_error(error),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);

    let profile_user = ProfileUser {
        username: user.username,
        email: user.email.unwrap_or_default(),
        email_verified: user.email_verified_at.is_some(),
        phone: user.phone.unwrap_or_default(),
        phone_verified: user.phone_verified_at.is_some(),
        nickname: user.nickname.unwrap_or_default(),
        avatar_url: user.avatar_url.unwrap_or_default(),
        created_at: user.created_at,
        pending_email_nonce: status.pending_email_nonce,
        pending_email_value: status.pending_email_value,
        pending_phone_nonce: status.pending_phone_nonce,
        pending_phone_value: status.pending_phone_value,
        has_password: status.has_password,
    };

    let tpl = ProfileView {
        layout,
        user: profile_user,
        csrf_token,
    };
    (jar, pero_api_axum::form::view("ProfileView", tpl)).into_response()
}

/// EP-21: POST /account/profile（AJAX）
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    axum::Form(form): axum::Form<ProfileForm>,
) -> Response {
    if let Some(error) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return (axum::http::StatusCode::FORBIDDEN, error).into_response();
    }

    let avatar = form.avatar_url.as_deref().map(util::empty_or_opt);
    if let Some(Some(url)) = avatar.as_ref()
        && let Err(error) = pero_utils::redirect::validate_public_http_url(url)
    {
        let code = match error {
            pero_utils::redirect::PublicHttpUrlError::InvalidScheme => "avatar_url_bad_scheme",
            _ => "avatar_url_invalid",
        };
        return util::management_response(Err(crate::service::ManagementError::Invalid(code)));
    }

    let result = async {
        let txn = state.db.begin().await?;
        let user = crate::service::accounts::account_security::lock_account_session(
            &txn,
            &account.session,
            &state.config.sso,
        )
        .await?;
        let mut active: users::ActiveModel = user.into();
        if let Some(nickname) = form.nickname.map(|name| (!name.is_empty()).then_some(name))
            && active.nickname.as_ref() != &nickname
        {
            active.nickname = Set(nickname);
        }
        if let Some(avatar) = avatar
            && active.avatar_url.as_ref() != &avatar
        {
            active.avatar_url = Set(avatar);
        }
        if active.is_changed() {
            active.updated_at = Set(time::OffsetDateTime::now_utc());
            active.update(&txn).await?;
        }
        txn.commit().await?;
        Ok(())
    }
    .await;
    util::management_response(result)
}

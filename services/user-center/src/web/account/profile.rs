use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, TransactionTrait};

use super::security::AccountContext;
use crate::db::entity::users;
use crate::service::password::PasswordIdentityService;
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
    let layout = match super::dto::AccountLayout::from_user(&state.db, &user).await {
        Ok(layout) => layout,
        Err(error) => return crate::web::util::dependency_error(error),
    };

    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);

    let pending_requests = match crate::db::entity::contact_change_requests::Entity::find()
        .filter(crate::db::entity::contact_change_requests::Column::UserId.eq(user.id))
        .filter(
            crate::db::entity::contact_change_requests::Column::Status
                .eq(crate::db::enums::ContactChangeStatus::Pending),
        )
        .filter(
            crate::db::entity::contact_change_requests::Column::ExpiresAt
                .gt(time::OffsetDateTime::now_utc()),
        )
        .all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(error) => return crate::web::util::dependency_error(error),
    };

    let (pending_email_nonce, pending_email_value) = pending_requests
        .iter()
        .find(|r| r.change_type == crate::db::enums::ContactChangeType::Email)
        .map(|r| (r.nonce.clone(), r.new_value.clone()))
        .unwrap_or_default();

    let (pending_phone_nonce, pending_phone_value) = pending_requests
        .iter()
        .find(|r| r.change_type == crate::db::enums::ContactChangeType::Phone)
        .map(|r| (r.nonce.clone(), r.new_value.clone()))
        .unwrap_or_default();

    let has_password = match PasswordIdentityService::find(&state.db, user.id).await {
        Ok(identity) => identity.is_some(),
        Err(error) => return util::dependency_error(error),
    };

    let profile_user = ProfileUser {
        username: user.username,
        email: user.email.unwrap_or_default(),
        email_verified: user.email_verified_at.is_some(),
        phone: user.phone.unwrap_or_default(),
        phone_verified: user.phone_verified_at.is_some(),
        nickname: user.nickname.unwrap_or_default(),
        avatar_url: user.avatar_url.unwrap_or_default(),
        created_at: user.created_at,
        pending_email_nonce,
        pending_email_value,
        pending_phone_nonce,
        pending_phone_value,
        has_password,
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
        let user = crate::service::account_security::lock_account_session(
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

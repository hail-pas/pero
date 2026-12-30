use super::guard::AdminContext;
use crate::{
    service::authentication::login,
    state::app::AppState,
    web::{
        account::security::{SessionRow, session_rows},
        navigation::UserLayout,
        util,
    },
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ListQuery {
    page: Option<u64>,
}
#[derive(Serialize)]
struct UserSecurityView {
    layout: UserLayout,
    csrf_token: String,
    user: super::dto::UserSummary,
    login_lock: login::LoginLockStatus,
    rows: Vec<SessionRow>,
    mfa_enabled: bool,
    can_recover: bool,
    page: u64,
    total_pages: u64,
}

pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    let user = crate::db::helper::admin::find_user_by_id(&state.db, id)
        .await?
        .filter(|u| u.deleted_at.is_none())
        .ok_or(crate::service::ManagementError::Invalid("not_found"))?;
    let login_lock = login::LoginService::new(&state.db, &state.cache)
        .lock_status(id)
        .await?;
    let mfa_enabled = crate::service::authentication::security::mfa_enabled(&state.db, id).await?;
    let can_recover =
        mfa_enabled && id != admin.user.id && user.status == crate::db::enums::UserStatus::Active;
    let page = crate::config::page_number(query.page);
    let (rows, total_pages) = session_rows(&state, id, admin.session.id, page).await?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "UserSecurityView",
        UserSecurityView {
            layout,
            csrf_token,
            user: user.into(),
            login_lock,
            mfa_enabled,
            can_recover,
            rows,
            page,
            total_pages,
        },
        jar,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    csrf_token: String,
    action: String,
    session_id: Option<Uuid>,
    reason: String,
}
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Form(input): Form<Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    if input.action == "recover_mfa" {
        return match crate::service::accounts::recovery::issue_assisted_recovery(
            &state,
            &admin.session,
            id,
            &input.reason,
        )
        .await
        {
            Ok(code) => pero_api_axum::json_ok_with_sensitive(
                serde_json::json!({"secret":code,"purpose":"mfa_recovery"}),
            ),
            Err(e) => util::management_response(Err(e)),
        };
    }
    util::management_response(
        crate::service::administration::admin_sessions::change(
            &state,
            &admin.session,
            id,
            &input.action,
            input.session_id,
            &input.reason,
        )
        .await,
    )
}

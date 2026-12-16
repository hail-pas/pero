use crate::service::permissions::Permission as P;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::db::enums::UserStatus;
use crate::state::app::AppState;
use crate::web::dashboard::dto::{
    GrantAppForm, ResetPasswordForm, RevokeAppForm, UserAccessRow, UserDetailView, UserFormData,
    UserFormView, UserStatusForm,
};
use crate::web::dashboard::guard::{AdminContext, AdminPage};
use crate::web::util::{self, view_response};
use pero_api_axum::{json_error, json_ok};

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub page: Option<u64>,
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
    admin: AdminContext,
) -> Response {
    let access = admin.access.clone();
    let AdminPage {
        layout,
        csrf_token,
        jar,
        ..
    } = AdminPage::new(&state, jar, admin);

    let page_num = crate::config::page_number(query.page);
    let q = query.q.unwrap_or_default();
    let status_filter = query.status.unwrap_or_default();

    let (users_list, total_pages) = match crate::db::helper::admin::list_users(
        &state.db,
        page_num,
        &q,
        &status_filter,
        &access,
    )
    .await
    {
        Ok(data) => data,
        Err(error) => return util::dependency_error(error),
    };

    let tpl = super::dto::UserListView {
        layout,
        csrf_token,
        users: users_list
            .into_iter()
            .map(|u| super::dto::UserSummary::from_authorized(u, &access))
            .collect(),
        page: page_num,
        total_pages,
        q,
        status_filter,
    };
    view_response("UserListView", tpl, jar)
}

pub async fn new_form(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> Response {
    let invitation_domains = match crate::service::enrollment::policy(&state.db, None).await {
        Ok(policy) => policy.invitations_open().then(|| {
            if admin.access.super_admin {
                policy.domains
            } else {
                Vec::new()
            }
        }),
        Err(error) => return util::management_response(Err(error)),
    };
    let AdminPage {
        layout,
        csrf_token,
        jar,
        ..
    } = AdminPage::new(&state, jar, admin);

    let tpl = UserFormView {
        layout,
        csrf_token,
        mode: "create".to_owned(),
        user_id: String::new(),
        form: UserFormData::default(),
        invitation_domains,
        error: String::new(),
    };
    view_response("UserFormView", tpl, jar)
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    axum::Form(form): axum::Form<CreateUserInput>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }

    super::enrollment::activation_response(
        crate::service::enrollment::invite(
            &state,
            &form.email,
            crate::service::enrollment::InvitationTarget::Platform,
            &admin.actor(&state),
            form.domain_exception,
            &form.reason,
            form.delivery,
        )
        .await,
    )
}

pub async fn detail(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> Response {
    let access = admin.access.clone();
    let AdminPage {
        layout,
        csrf_token,
        jar,
        ..
    } = AdminPage::new(&state, jar, admin);
    let user = match crate::db::helper::admin::find_user_by_id(&state.db, id).await {
        Ok(Some(u)) if u.deleted_at.is_none() => u,
        Err(error) => return util::dependency_error(error),
        _ => return axum::http::StatusCode::NOT_FOUND.into_response(),
    };

    let identities = if !access.super_admin {
        Vec::new()
    } else {
        match crate::db::helper::admin::list_user_identities(&state.db, user.id).await {
            Ok(data) => data,
            Err(error) => return util::dependency_error(error),
        }
    };
    let access_rows =
        match crate::db::helper::admin::list_user_access(&state.db, user.id, &access).await {
            Ok(data) => data,
            Err(error) => return util::dependency_error(error),
        };
    let access_list = access_rows
        .into_iter()
        .map(|(a, app)| UserAccessRow {
            access_revision: a.access_revision,
            direct: a.direct_source.is_some(),
            until: a.explicit_until,
            app_id: a.app_id,
            app_code: app.code,
            app_name: app.name,
            app_logo_url: app.logo_url,
            status: a.status.to_string(),
        })
        .collect();

    let all_apps =
        match crate::db::helper::admin::list_all_apps_brief(&state.db, Some(&access)).await {
            Ok(data) => data,
            Err(error) => return util::dependency_error(error),
        };

    let tenant_creation_policy = if access.super_admin {
        match crate::service::tenant_policy::read(&state.db, id).await {
            Ok(policy) => Some(policy),
            Err(error) => return util::management_response(Err(error)),
        }
    } else {
        None
    };
    let tpl = UserDetailView {
        tenant_creation_policy,
        layout,
        csrf_token,
        user: super::dto::UserSummary::from_authorized(user, &access),
        identities,
        access_list,
        all_apps,
        error: String::new(),
    };
    view_response("UserDetailView", tpl, jar)
}

pub async fn edit_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> Response {
    let access = admin.access.clone();
    let AdminPage {
        layout,
        csrf_token,
        jar,
        ..
    } = AdminPage::new(&state, jar, admin);
    let user = match crate::db::helper::admin::find_user_by_id(&state.db, id).await {
        Ok(Some(u)) if u.deleted_at.is_none() => u,
        Err(error) => return util::dependency_error(error),
        _ => return axum::http::StatusCode::NOT_FOUND.into_response(),
    };

    let tpl = UserFormView {
        layout,
        csrf_token,
        mode: "edit".to_owned(),
        user_id: user.id.to_string(),
        form: UserFormData {
            csrf_token: String::new(),
            username: user.username.clone(),
            email: if access.can_global(P::UsersSensitiveRead) {
                user.email.unwrap_or_default()
            } else {
                String::new()
            },
            phone: if access.can_global(P::UsersSensitiveRead) {
                user.phone.unwrap_or_default()
            } else {
                String::new()
            },
            nickname: user.nickname.unwrap_or_default(),
            avatar_url: user.avatar_url.unwrap_or_default(),
        },
        invitation_domains: None,
        error: String::new(),
    };
    view_response("UserFormView", tpl, jar)
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<UserEditInput>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    util::management_response(
        crate::service::user::update(
            &state.db,
            &admin.actor(&state),
            id,
            crate::service::user::UserUpdate {
                email: form.email.as_deref().map(util::empty_or_opt),
                phone: form.phone.map(|phone| (!phone.is_empty()).then_some(phone)),
                nickname: form.nickname.as_deref().map(util::empty_or_opt),
                avatar_url: form.avatar_url.as_deref().map(util::empty_or_opt),
            },
        )
        .await,
    )
}

pub async fn set_status(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
    axum::Form(form): axum::Form<UserStatusForm>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    let status = match UserStatus::try_from_str(&form.status) {
        Ok(value) => value,
        Err(_) => return json_error("invalid_status"),
    };
    match crate::service::user::set_status(&state.db, &admin.actor(&state), id, status).await {
        Ok(()) => json_ok(),
        Err(error) => util::management_response(Err(error)),
    }
}

pub async fn reset_password(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<ResetPasswordForm>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }

    util::management_response(
        crate::service::user::reset_password(
            &state.db,
            &admin.actor(&state),
            &state.config.password,
            id,
            &form.new_password,
        )
        .await,
    )
}

pub async fn grant_app(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<GrantAppForm>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    let app_id = match uuid::Uuid::parse_str(&form.app_id) {
        Ok(id) => id,
        Err(_) => return json_error("invalid_app_id"),
    };
    let actor = admin.actor(&state);
    let expires_at = match crate::service::access::deadline(&form.expires_at) {
        Ok(end) => end,
        Err(e) => return util::management_response(Err(e)),
    };
    let result = crate::service::access::manage_grant(
        &state.db,
        &actor,
        id,
        app_id,
        if form.restore { "restore" } else { "grant" },
        crate::service::access::Change {
            expires_at,
            revision: form.access_revision,
            ..Default::default()
        },
    )
    .await;
    util::management_response(result)
}

pub async fn revoke_app(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<RevokeAppForm>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    let app_id = match uuid::Uuid::parse_str(&form.app_id) {
        Ok(id) => id,
        Err(_) => return json_error("invalid_app_id"),
    };
    util::management_response(
        crate::service::access::manage_grant(
            &state.db,
            &admin.actor(&state),
            id,
            app_id,
            "revoke",
            crate::service::access::Change {
                revision: Some(form.access_revision),
                ..Default::default()
            },
        )
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantPolicyInput {
    csrf_token: String,
    enabled: bool,
    max_tenants: i32,
}

pub async fn tenant_policy(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<TenantPolicyInput>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    util::management_response(
        crate::service::tenant_policy::update(
            &state.db,
            &admin.actor(&state),
            id,
            form.enabled,
            form.max_tenants,
        )
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEditInput {
    csrf_token: String,
    email: Option<String>,
    phone: Option<String>,
    nickname: Option<String>,
    avatar_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserInput {
    csrf_token: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    delivery: crate::service::enrollment::InvitationDelivery,
    #[serde(default)]
    domain_exception: bool,
    #[serde(default)]
    reason: String,
}

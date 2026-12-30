use crate::{
    db::enums::UserStatus,
    service::{
        accounts::user,
        administration::{lifecycle, permissions::Permission as P},
        admission::{access, enrollment},
        organizations::tenant_policy,
    },
    state::app::AppState,
    web::{
        dashboard::{
            dto::{
                GrantAppForm, ResetPasswordForm, RevokeAppForm, UserDetailView, UserFormData,
                UserFormView, UserStatusForm,
            },
            guard::AdminContext,
        },
        util::{self, view_response},
    },
};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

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
) -> util::PageResult {
    let access = &admin.access;

    let page_num = crate::config::page_number(query.page);
    let q = query.q.unwrap_or_default();
    let status_filter = query.status.unwrap_or_default();

    let (users_list, total_pages) =
        crate::db::helper::admin::list_users(&state.db, page_num, &q, &status_filter, access)
            .await?;

    let users = users_list
        .into_iter()
        .map(|u| super::dto::UserSummary::from_authorized(u, access))
        .collect();
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let tpl = super::dto::UserListView {
        layout,
        csrf_token,
        users,
        page: page_num,
        total_pages,
        q,
        status_filter,
    };
    Ok(view_response("UserListView", tpl, jar))
}

pub async fn new_form(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> util::PageResult {
    let policy = enrollment::policy(&state.db, None).await?;
    let invitation_domains = policy.invitations_open().then(|| {
        if admin.access.super_admin {
            policy.domains
        } else {
            Vec::new()
        }
    });
    let (layout, csrf_token, jar) = admin.page(&state, jar);

    let tpl = UserFormView {
        layout,
        csrf_token,
        mode: "create".to_owned(),
        user_id: String::new(),
        form: UserFormData::default(),
        invitation_domains,
        error: String::new(),
    };
    Ok(view_response("UserFormView", tpl, jar))
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    axum::Form(form): axum::Form<CreateUserInput>,
) -> Response {
    util::require_csrf!(state, jar, form);

    super::enrollment::activation_response(
        enrollment::invite(
            &state,
            &form.email,
            enrollment::InvitationTarget::Platform,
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
) -> util::PageResult {
    let access = &admin.access;
    let Some(user) = crate::db::helper::admin::find_user_by_id(&state.db, id)
        .await?
        .filter(|u| u.deleted_at.is_none())
    else {
        return Ok(axum::http::StatusCode::NOT_FOUND.into_response());
    };

    let identities = if !access.super_admin {
        Vec::new()
    } else {
        crate::db::helper::admin::list_user_identities(&state.db, user.id).await?
    };
    let (access_list, all_apps) = tokio::try_join!(
        crate::db::helper::admin::list_user_access(&state.db, user.id, access),
        crate::db::helper::admin::list_all_apps_brief(&state.db, Some(access)),
    )?;
    let tenant_creation_policy = if access.super_admin {
        Some(tenant_policy::read(&state.db, id).await?)
    } else {
        None
    };
    let user = super::dto::UserSummary::from_authorized(user, access);
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let tpl = UserDetailView {
        tenant_creation_policy,
        layout,
        csrf_token,
        user,
        identities,
        access_list,
        all_apps,
        error: String::new(),
    };
    Ok(view_response("UserDetailView", tpl, jar))
}

pub async fn lifecycle(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<uuid::Uuid>,
    Query(filter): Query<ListQuery>,
) -> util::PageResult {
    use sea_orm::ConnectionTrait;
    if id == admin.user.id {
        return Err(crate::service::ManagementError::Invalid(
            "cannot_modify_self",
        ));
    }
    let q = filter.q.unwrap_or_default();
    if q.chars().count() > 100 {
        return Err(crate::service::ManagementError::Invalid("invalid_request"));
    }
    let current =
        lifecycle::snapshot(&state.db, id, state.config.sso.session_idle_ttl_seconds).await?;
    let groups:serde_json::Value=state.db.query_one_raw(crate::db::pg("SELECT coalesce(jsonb_agg(o),'[]') AS options FROM (
                SELECT id,name,code::text FROM access_groups g WHERE status='active'
                AND (strpos(lower(name),lower($2))>0 OR strpos(lower(code::text),lower($2))>0)
                AND NOT EXISTS (SELECT 1 FROM access_group_members m WHERE m.group_id=g.id AND m.user_id=$1
                  AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp()))
                ORDER BY (code=$2::citext) DESC,name,id LIMIT 30) o",
            [id.into(),q.trim().into()])).await?.expect("aggregate").try_get("","options")?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(view_response(
        "UserLifecycleView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"current":current,"groups":groups,"q":q}),
        jar,
    ))
}

pub async fn change_access(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(input): axum::Form<super::groups::Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    if let Some(e) = super::members::limit(&state, admin.user.id).await {
        return e;
    }
    let Ok(change) = serde_json::from_str(&input.change) else {
        return json_error("invalid_request");
    };
    match lifecycle::change(&state, &admin.actor(&state), id, change).await {
        Ok(result) => pero_api_axum::json_ok_with_data(result),
        Err(e) => util::management_response(Err(e)),
    }
}

pub async fn edit_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> util::PageResult {
    let contacts = admin.access.can_global(P::UsersSensitiveRead);
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let Some(user) = crate::db::helper::admin::find_user_by_id(&state.db, id)
        .await?
        .filter(|u| u.deleted_at.is_none())
    else {
        return Ok(axum::http::StatusCode::NOT_FOUND.into_response());
    };

    let tpl = UserFormView {
        layout,
        csrf_token,
        mode: "edit".to_owned(),
        user_id: user.id.to_string(),
        form: UserFormData {
            username: user.username,
            email: if contacts {
                user.email.unwrap_or_default()
            } else {
                String::new()
            },
            phone: if contacts {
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
    Ok(view_response("UserFormView", tpl, jar))
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<UserEditInput>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        user::update(
            &state.db,
            &admin.actor(&state),
            id,
            user::UserUpdate {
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
    util::require_csrf!(state, jar, form);
    let status = match UserStatus::try_from_str(&form.status) {
        Ok(value) => value,
        Err(_) => return json_error("invalid_status"),
    };
    match user::set_status(&state.db, &admin.actor(&state), id, status).await {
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
    util::require_csrf!(state, jar, form);

    util::management_response(
        user::reset_password(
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
    util::require_csrf!(state, jar, form);
    let app_id = match uuid::Uuid::parse_str(&form.app_id) {
        Ok(id) => id,
        Err(_) => return json_error("invalid_app_id"),
    };
    let actor = admin.actor(&state);
    let expires_at = match access::deadline(&form.expires_at) {
        Ok(end) => end,
        Err(e) => return util::management_response(Err(e)),
    };
    let result = access::manage_grant(
        &state.db,
        &actor,
        id,
        app_id,
        if form.restore { "restore" } else { "grant" },
        access::Change {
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
    util::require_csrf!(state, jar, form);
    let app_id = match uuid::Uuid::parse_str(&form.app_id) {
        Ok(id) => id,
        Err(_) => return json_error("invalid_app_id"),
    };
    util::management_response(
        access::manage_grant(
            &state.db,
            &admin.actor(&state),
            id,
            app_id,
            "revoke",
            access::Change {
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
    util::require_csrf!(state, jar, form);
    util::management_response(
        tenant_policy::update(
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
    delivery: enrollment::InvitationDelivery,
    #[serde(default)]
    domain_exception: bool,
    #[serde(default)]
    reason: String,
}

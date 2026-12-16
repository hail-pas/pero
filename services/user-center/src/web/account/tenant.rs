//! Authenticated self-service organization routes.
use crate::{
    service::tenant as svc,
    state::app::AppState,
    web::{
        account::{dto::AccountLayout, security::AccountContext},
        util,
    },
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use uuid::Uuid;
#[derive(Deserialize)]
pub struct Create {
    csrf_token: String,
    name: String,
    slug: String,
}
#[derive(Deserialize)]
pub struct Rename {
    csrf_token: String,
    name: String,
}
#[derive(Deserialize)]
pub struct Change {
    csrf_token: String,
    action: String,
}
#[derive(Deserialize)]
pub struct Invite {
    csrf_token: String,
    user_id: Uuid,
    role: String,
}
#[derive(Deserialize)]
pub struct OnlyCsrf {
    csrf_token: String,
}
fn checked(jar: &CookieJar, csrf: &str, s: &AppState) -> Option<Response> {
    util::verify_csrf_or_json_error(jar, csrf, s)
}
fn actor<'a>(state: &'a AppState, account: &'a AccountContext) -> svc::Actor<'a> {
    svc::Actor::Account(&account.session, &state.config.sso)
}
pub async fn list(State(s): State<AppState>, jar: CookieJar, a: AccountContext) -> Response {
    let rows = match svc::list(&s.db, a.user.id).await {
        Ok(v) => v,
        Err(e) => return util::management_response(Err(e)),
    };
    let layout = match AccountLayout::from_user(&s.db, &a.user).await {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let policy = match crate::service::tenant_policy::read(&s.db, a.user.id).await {
        Ok(policy) => policy,
        Err(error) => return util::management_response(Err(error)),
    };
    let (jar, csrf_token) = s.web_security().ensure_csrf(jar);
    util::view_response(
        "TenantListView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"tenants":rows,"creation_policy":policy}),
        jar,
    )
}
pub async fn create(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Form(f): Form<Create>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    match svc::create(&s.db, actor(&s, &a), &f.name, &f.slug).await {
        Ok(id) => axum::Json(serde_json::json!({"redirect":format!("/account/tenants/{id}")}))
            .into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}
pub async fn detail(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Query(filter): Query<svc::MemberFilter>,
) -> Response {
    let tenant = match svc::get(&s.db, a.user.id, id).await {
        Ok(v) => v,
        Err(e) => return util::management_response(Err(e)),
    };
    let members = if tenant.kind == "organization" {
        match svc::list_members(&s.db, id, &filter).await {
            Ok(v) => v,
            Err(e) => return util::management_response(Err(e)),
        }
    } else {
        svc::Members::default()
    };
    let invitations =
        if matches!(tenant.role.as_str(), "owner" | "admin") && tenant.kind == "organization" {
            match svc::invitations(&s.db, a.user.id, id).await {
                Ok(v) => v,
                Err(e) => return util::management_response(Err(e)),
            }
        } else {
            Vec::new()
        };
    let apps = if tenant.kind == "organization" && tenant.role == "owner" {
        match crate::service::tenant_admin::apps(&s.db, id).await {
            Ok(rows) => rows
                .into_iter()
                .filter(|app| app.status == "active" || app.request_status.is_some())
                .collect::<Vec<_>>(),
            Err(e) => return util::management_response(Err(e)),
        }
    } else {
        Vec::new()
    };
    let layout = match AccountLayout::from_user(&s.db, &a.user).await {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let (member_count, can_invite) = if tenant.kind != "organization" {
        (0, false)
    } else if members.q.is_empty() {
        (
            members.total,
            tenant.status == "active" && members.total < i64::from(tenant.max_members),
        )
    } else {
        match svc::membership_capacity(&s.db, id).await {
            Ok(v) => v,
            Err(e) => return util::management_response(Err(e)),
        }
    };
    let (jar, csrf_token) = s.web_security().ensure_csrf(jar);
    util::view_response(
        "TenantDetailView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"tenant":tenant,"members":members,"member_count":member_count,"invitations":invitations,"current_user_id":a.user.id,"can_invite":can_invite,"apps":apps}),
        jar,
    )
}
pub async fn rename(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Rename>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(svc::rename(&s.db, actor(&s, &a), id, &f.name).await)
}
pub async fn member(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((id, user)): Path<(Uuid, Uuid)>,
    Form(f): Form<Change>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(svc::update_member(&s.db, actor(&s, &a), id, user, &f.action).await)
}
pub async fn leave(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<OnlyCsrf>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    match svc::leave(&s.db, actor(&s, &a), id).await {
        Ok(()) => axum::Json(serde_json::json!({"redirect": "/account/tenants"})).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}
pub async fn accept(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<OnlyCsrf>,
) -> Response {
    if let Some(error) = checked(&jar, &f.csrf_token, &s) {
        return error;
    }
    match svc::accept_invitation(&s, id, &a.session).await {
        Err(crate::service::ManagementError::Invalid("reauth_required")) => {
            super::mfa::redirect_to("/account/reauth", "/account/requests").into_response()
        }
        result => util::management_response(result.map(|_| ())),
    }
}

#[derive(Deserialize)]
pub struct InviteeSearch {
    csrf_token: String,
    q: String,
}

pub async fn search_invitees(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<InviteeSearch>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    match svc::search_invitees(&s, a.user.id, id, &f.q).await {
        Ok(users) => pero_api_axum::json_ok_with_data(serde_json::json!({"users": users})),
        Err(e) => util::management_response(Err(e)),
    }
}

pub async fn invite(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Invite>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(svc::invite(&s, actor(&s, &a), id, f.user_id, &f.role).await)
}
pub async fn revoke_invite(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((id, invitation)): Path<(Uuid, Uuid)>,
    Form(f): Form<OnlyCsrf>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(svc::revoke_invite(&s.db, actor(&s, &a), id, invitation).await)
}
#[derive(Deserialize)]
pub struct StatusChange {
    csrf_token: String,
    status: String,
}
pub async fn set_status(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<StatusChange>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(svc::set_status(&s.db, actor(&s, &a), id, &f.status).await)
}

pub async fn members(
    State(s): State<AppState>,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Query(filter): Query<svc::MemberFilter>,
) -> Response {
    match svc::members(&s.db, a.user.id, id, &filter).await {
        Ok(rows) => axum::Json(rows).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}
pub async fn invitations(
    State(s): State<AppState>,
    a: AccountContext,
    Path(id): Path<Uuid>,
) -> Response {
    match svc::invitations(&s.db, a.user.id, id).await {
        Ok(rows) => axum::Json(serde_json::json!({"rows":rows})).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}

/// Organization dissolution requires its exact slug, not an unconfirmed click.
pub async fn delete(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Delete>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    match svc::delete(&s, &a.session, id, &f.confirmation).await {
        Ok(()) => axum::Json(serde_json::json!({"redirect": "/account/tenants"})).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}

#[derive(Deserialize)]
pub struct Delete {
    csrf_token: String,
    confirmation: String,
}

#[derive(Deserialize)]
pub struct ApplicationAction {
    request_id: Option<Uuid>,
    csrf_token: String,
    action: String,
}
pub async fn application(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((id, app)): Path<(Uuid, Uuid)>,
    Form(f): Form<ApplicationAction>,
) -> Response {
    if let Some(e) = checked(&jar, &f.csrf_token, &s) {
        return e;
    }
    util::management_response(
        crate::service::tenant_application::change(
            &s.db,
            actor(&s, &a),
            id,
            app,
            &f.action,
            f.request_id,
        )
        .await,
    )
}

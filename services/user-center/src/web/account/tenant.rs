//! Authenticated self-service organization routes.
use crate::{
    service::{admission::enrollment, organizations::tenant as svc},
    state::app::AppState,
    web::{account::security::AccountContext, navigation::UserLayout, util},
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
fn actor<'a>(state: &'a AppState, account: &'a AccountContext) -> svc::Actor<'a> {
    svc::Actor::Account(&account.session, &state.config.sso)
}
pub async fn list(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
) -> util::PageResult {
    let rows = svc::list(&s.db, a.user.id).await?;
    let layout = UserLayout::from_user(&s.db, &a.user).await?;
    let policy = crate::service::organizations::tenant_policy::read(&s.db, a.user.id).await?;
    let (jar, csrf_token) = s.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        "TenantListView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"tenants":rows,"creation_policy":policy}),
        jar,
    ))
}
pub async fn create(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Form(f): Form<Create>,
) -> Response {
    util::require_csrf!(s, jar, f);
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
) -> util::PageResult {
    let tenant = svc::get(&s.db, a.user.id, id).await?;
    let members = if tenant.kind == "organization" {
        svc::list_members(&s.db, id, &filter).await?
    } else {
        svc::Members::default()
    };
    let email_page = crate::config::page_number(filter.email_page);
    let (invitations, (emails, email_total_pages)) =
        if tenant.kind == "organization" && matches!(tenant.role.as_str(), "owner" | "admin") {
            tokio::try_join!(
                svc::invitations(&s.db, a.user.id, id),
                enrollment::organization::list(&s.db, a.user.id, id, email_page),
            )?
        } else {
            Default::default()
        };
    let apps = if tenant.kind == "organization" && tenant.role == "owner" {
        crate::service::organizations::tenant_admin::apps(&s.db, id)
            .await?
            .into_iter()
            .filter(|app| app.status == "active" || app.request_status.is_some())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let layout = UserLayout::from_user(&s.db, &a.user).await?;
    let (member_count, can_invite) = if tenant.kind != "organization" {
        (0, false)
    } else if members.q.is_empty() {
        (
            members.total,
            tenant.status == "active" && members.total < i64::from(tenant.max_members),
        )
    } else {
        svc::membership_capacity(&s.db, id).await?
    };
    let (jar, csrf_token) = s.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        "TenantDetailView",
        serde_json::json!({
            "layout":layout,"csrf_token":csrf_token,"tenant":tenant,"members":members,
            "member_count":member_count,"invitations":invitations,"email_invitations":emails,
            "email_page":email_page,"email_total_pages":email_total_pages,
            "email_enabled":s.config.notification.available("email"),"current_user_id":a.user.id,
            "can_invite":can_invite,"apps":apps
        }),
        jar,
    ))
}
pub async fn rename(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Rename>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(svc::rename(&s.db, actor(&s, &a), id, &f.name).await)
}
pub async fn member(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((id, user)): Path<(Uuid, Uuid)>,
    Form(f): Form<Change>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(svc::update_member(&s.db, actor(&s, &a), id, user, &f.action).await)
}
pub async fn leave(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<OnlyCsrf>,
) -> Response {
    util::require_csrf!(s, jar, f);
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
    util::require_csrf!(s, jar, f);
    match svc::accept_invitation(&s, id, &a.session).await {
        Err(crate::service::ManagementError::Invalid("reauth_required")) => {
            super::mfa::redirect_to(
                "/account/reauth",
                &format!("/account/requests?invitation={id}"),
            )
            .into_response()
        }
        Ok(enrollment::EnrollmentResult {
            app_id: Some(app),
            tenant_id: Some(tenant),
            ..
        }) => axum::Json(serde_json::json!({"code":0,"redirect":format!(
            "/account/applications?app={app}&space={tenant}&invitation={id}"
        )}))
        .into_response(),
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
    util::require_csrf!(s, jar, f);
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
    util::require_csrf!(s, jar, f);
    util::management_response(svc::invite(&s, actor(&s, &a), id, f.user_id, &f.role).await)
}
#[derive(Deserialize)]
pub struct EmailInvite {
    csrf_token: String,
    emails: String,
    role: String,
}
pub async fn email_invite(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<EmailInvite>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(
        enrollment::organization::invite(
            &s,
            actor(&s, &a),
            id,
            f.emails
                .split([',', '\n', '，'])
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            &f.role,
        )
        .await,
    )
}
pub async fn email_change(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Form(f): Form<Change>,
) -> Response {
    util::require_csrf!(s, jar, f);
    util::management_response(
        enrollment::organization::manage(&s, actor(&s, &a), tenant, id, &f.action).await,
    )
}

pub async fn revoke_invite(
    State(s): State<AppState>,
    jar: CookieJar,
    a: AccountContext,
    Path((id, invitation)): Path<(Uuid, Uuid)>,
    Form(f): Form<OnlyCsrf>,
) -> Response {
    util::require_csrf!(s, jar, f);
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
    util::require_csrf!(s, jar, f);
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
    util::require_csrf!(s, jar, f);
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
    #[serde(default)]
    request_note: String,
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
    util::require_csrf!(s, jar, f);
    if f.action == "suggest"
        && let Err(e) = svc::limit_suggestions(&s, a.user.id).await
    {
        return util::management_response(Err(e));
    }
    util::management_response(
        crate::service::organizations::tenant_application::change(
            &s.db,
            actor(&s, &a),
            id,
            app,
            &f.action,
            f.request_id,
            &f.request_note,
        )
        .await,
    )
}

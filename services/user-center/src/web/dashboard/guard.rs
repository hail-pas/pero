use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::EntityTrait;

use crate::db::entity::users;
use crate::state::app::AppState;
use crate::state::session::SsoSession;
use crate::web::dashboard::dto::DashboardLayout;
use crate::web::session::BrowserAccount;

#[derive(Clone)]
pub struct AdminContext {
    pub session: SsoSession,
    pub user: users::Model,
    pub access: crate::service::permissions::Access,
}

impl AdminContext {
    pub fn actor(&self, state: &AppState) -> crate::service::permissions::Actor {
        crate::service::permissions::Actor {
            session: self.session.clone(),
            recent_auth: (&state.config.sso).into(),
        }
    }
}
impl FromRequestParts<AppState> for AdminContext {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AdminContext>()
            .cloned()
            .ok_or_else(|| Redirect::to("/account/login?redirect=/dashboard").into_response())
    }
}

pub struct AdminPage {
    pub layout: DashboardLayout,
    pub jar: CookieJar,
    pub csrf_token: String,
}

impl AdminPage {
    pub fn new(state: &AppState, jar: CookieJar, admin: AdminContext) -> Self {
        let layout = DashboardLayout::build(&admin.user, Some(admin.access));
        let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
        Self {
            layout,
            jar,
            csrf_token,
        }
    }
}

pub async fn require_admin_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    jar: CookieJar,
    mut req: axum::http::Request<Body>,
    next: Next,
) -> Response {
    let challenge = |path, req: &axum::http::Request<Body>| {
        let target = if matches!(
            req.method(),
            &axum::http::Method::GET | &axum::http::Method::HEAD
        ) {
            req.uri().to_string()
        } else {
            crate::web::security_gate::return_to(req.headers(), "/dashboard")
        };
        crate::web::account::mfa::redirect_to(path, &target).into_response()
    };
    // Background polls must not keep an unattended dashboard signed in.
    let record_activity = !matches!(
        req.uri().path(),
        super::approvals::SUMMARY_PATH
            | super::RESYNC_PREVIEW_PATH
            | "/dashboard/access-diagnostics"
            | "/dashboard/monitor"
    );
    let account = match req.extensions_mut().remove::<BrowserAccount>() {
        Some(account) => account.primary(&state, record_activity).await,
        None => crate::web::session::extract_account(&state, &jar, record_activity).await,
    };
    let (session, user) = match account {
        Ok(Some(s)) => s,
        Ok(None) => return challenge("/account/login", &req),
        Err(status) => return status.into_response(),
    };

    let access = match crate::service::permissions::load(&state.db, user.id).await {
        Ok(a) => a,
        Err(crate::service::ManagementError::Invalid("forbidden")) => {
            return render_forbidden("forbidden");
        }
        Err(e) => return crate::web::util::management_response(Err(e)),
    };
    // Read enrollment and proof together. Admins always need a verified
    // factor, even when their ordinary application allows primary login.
    use crate::db::entity::sso_sessions::Column;
    use sea_orm::{ColumnTrait, QueryFilter, QuerySelect, sea_query::Expr};
    let assurance = crate::db::helper::session::primary_query(
        time::OffsetDateTime::now_utc(),
        state.config.sso.session_idle_ttl_seconds,
    )
    .filter(Column::Id.eq(session.id))
    .select_only()
    .column(Column::MfaVerifiedAt)
    .expr(Expr::cust(
        "EXISTS (SELECT 1 FROM user_mfa WHERE user_id=sso_sessions.user_id AND enabled)",
    ))
    .into_tuple::<(Option<time::OffsetDateTime>, bool)>()
    .one(&state.db)
    .await;
    match assurance {
        Ok(Some((_, false))) => return challenge("/account/security", &req),
        Ok(Some((Some(_), true))) => {}
        Ok(_) => return challenge("/sso/mfa", &req),
        Err(e) => return crate::web::util::dependency_error(e),
    }
    req.extensions_mut().insert(AdminContext {
        access,
        session,
        user: user.clone(),
    });
    super::audit::run(&state, req, &user, next).await
}

fn render_forbidden(code: &str) -> Response {
    let tpl = super::dto::ForbiddenView {
        code: code.to_owned(),
    };
    (
        axum::http::StatusCode::FORBIDDEN,
        pero_api_axum::form::view("ForbiddenView", tpl),
    )
        .into_response()
}

#[derive(Clone, Copy)]
enum Policy {
    Dashboard,
    Monitor,
    Global(crate::service::permissions::Permission),
    UserEdit,
    MemberDiagnostics,
    App(crate::service::permissions::Permission),
    Client(crate::service::permissions::Permission),
    SubmittedApp,
    Super,
}

/// Every registered method must have an explicit policy; unknown routes fail closed.
fn policy(path: &str, read: bool) -> Option<Policy> {
    use crate::service::permissions::Permission as P;
    Some(match (path, read) {
        ("/dashboard", true)
        | ("/dashboard/apps", true)
        | ("/dashboard/approvals", true)
        | (super::approvals::SUMMARY_PATH, true) => Policy::Dashboard,
        ("/dashboard/monitor", true) => Policy::Monitor,
        ("/dashboard/users", true) | ("/dashboard/users/{id}", true) => {
            Policy::Global(P::UsersRead)
        }
        ("/dashboard/access-diagnostics", true) => Policy::MemberDiagnostics,
        ("/dashboard/users/new", _) => Policy::Global(P::UsersCreate),
        ("/dashboard/users/{id}/edit", _) => Policy::UserEdit,
        ("/dashboard/users/{id}/tenant-policy", false) => Policy::Super,
        ("/dashboard/users/{id}/set-status", false) => Policy::Global(P::UsersStatusUpdate),
        ("/dashboard/users/{id}/reset-password", false) => Policy::Global(P::UsersPasswordReset),
        ("/dashboard/users/{id}/grant-app", false)
        | ("/dashboard/users/{id}/revoke-app", false)
        | ("/dashboard/clients/new", false) => Policy::SubmittedApp,
        ("/dashboard/apps/{id}", true) => Policy::App(P::AppsRead),
        ("/dashboard/portal/categories", _) => Policy::Super,
        ("/dashboard/apps/{id}/portal", _)
        | ("/dashboard/apps/{id}/edit", _)
        | ("/dashboard/apps/{id}/set-enabled", false) => Policy::App(P::AppsManage),
        ("/dashboard/apps/{id}/members", true) => Policy::App(P::AppsMembersRead),
        ("/dashboard/apps/{id}/members", false) => Policy::App(P::AppsMembersManage),
        ("/dashboard/clients/{id}/edit", false)
        | ("/dashboard/clients/{id}/set-enabled", false)
        | ("/dashboard/clients/{id}/backchannel-logout", false) => Policy::Client(P::ClientsManage),
        ("/dashboard/clients/{id}/reset-secret", false)
        | ("/dashboard/clients/{id}/rotate-secret", false)
        | ("/dashboard/clients/{id}/retire-secret", false) => {
            Policy::Client(P::ClientsSecretRotate)
        }
        ("/dashboard/providers", true) | ("/dashboard/providers/{id}", true) => {
            Policy::Global(P::ProvidersRead)
        }
        ("/dashboard/events", true) => Policy::Global(P::EventsRead),
        ("/dashboard/audit", true) | ("/dashboard/audit/{id}", true) => {
            Policy::Global(P::AuditRead)
        }
        ("/dashboard/notifications", true) => Policy::Global(P::NotificationsRead),
        ("/dashboard/notifications/{id}/retry", false) => Policy::Global(P::NotificationsRetry),
        ("/dashboard/groups", _)
        | ("/dashboard/groups/{id}", _)
        | ("/dashboard/groups/{id}/candidates", true)
        | ("/dashboard/tenants", true)
        | ("/dashboard/tenants/{id}", true)
        | ("/dashboard/tenants/{id}/member-limit", false)
        | ("/dashboard/tenants/{id}/apps/{app}", false)
        | ("/dashboard/tenants/{id}/applications/{app}", false)
        | ("/dashboard/tenants/{id}/owner/{user}", false)
        | ("/dashboard/tenants/{id}/status", false)
        | ("/dashboard/admins", _)
        | ("/dashboard/admins/users", true)
        | ("/dashboard/admins/permission-catalog", true)
        | ("/dashboard/admins/{id}/permissions", false)
        | ("/dashboard/apps/new", _)
        | ("/dashboard/registration", _)
        | ("/dashboard/invitations", false)
        | ("/dashboard/enrollments/{id}", false)
        | ("/dashboard/apps/{id}/integration", _)
        | ("/dashboard/users/{id}/security", _)
        | ("/dashboard/clients/{id}/account-sync", false)
        | ("/dashboard/logout-deliveries", true)
        | ("/dashboard/account-sync-deliveries", true)
        | (super::RESYNC_PREVIEW_PATH, true)
        | ("/dashboard/clients/{id}/resync", false)
        | ("/dashboard/account-sync-deliveries/{id}/retry", false)
        | ("/dashboard/logout-deliveries/{id}/retry", false)
        | ("/dashboard/providers/new", _)
        | ("/dashboard/providers/{id}/edit", _)
        | ("/dashboard/providers/{id}/set-enabled", false)
        | ("/dashboard/providers/{id}/keys/new", false)
        | ("/dashboard/providers/{id}/keys/{kid}/activate", false)
        | ("/dashboard/providers/{id}/keys/{kid}/schedule", false)
        | ("/dashboard/providers/{id}/keys/{kid}/revoke", false) => Policy::Super,
        _ => return None,
    })
}

/// Runs inside the audit wrapper so authenticated authorization failures are recorded.
pub async fn require_permission(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: axum::http::Request<Body>,
    next: Next,
) -> Response {
    use crate::service::{
        ManagementError,
        permissions::{self, Permission as P},
    };
    use axum::http::Method;
    let admin = req
        .extensions()
        .get::<AdminContext>()
        .expect("admin middleware");
    let path = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|v| v.as_str())
        .unwrap_or("");
    let read = req.method() == Method::GET || req.method() == Method::HEAD;
    let write = req.method() == Method::POST;
    let id = req
        .uri()
        .path()
        .split('/')
        .nth(3)
        .and_then(|v| uuid::Uuid::parse_str(v).ok());
    let result = async {
        if !read && !write {
            return Err(ManagementError::Invalid("forbidden"));
        }
        let access = &admin.access;
        match policy(path, read).ok_or(ManagementError::Invalid("forbidden"))? {
            Policy::Dashboard | Policy::SubmittedApp => {} // mutation services check submitted application IDs
            Policy::Global(p) => access.require_global(p)?,
            Policy::Monitor => {
                if !access.can_global(P::EventsRead) && !access.can_global(P::NotificationsRead) {
                    return Err(ManagementError::Invalid("forbidden"));
                }
            }
            Policy::MemberDiagnostics => {
                if !access.has_app_permission(P::AppsMembersRead) {
                    return Err(ManagementError::Invalid("forbidden"));
                }
            }
            Policy::UserEdit => {
                if !access.can_global(P::UsersUpdate) && !access.can_global(P::UsersContactUpdate) {
                    return Err(ManagementError::Invalid("forbidden"));
                }
            }
            Policy::App(p) => {
                permissions::app(
                    &state.db,
                    access,
                    id.ok_or(ManagementError::Invalid("not_found"))?,
                    p,
                )
                .await?
            }
            Policy::Client(p) => {
                let client = crate::db::entity::oauth_clients::Entity::find_by_id(
                    id.ok_or(ManagementError::Invalid("not_found"))?,
                )
                .one(&state.db)
                .await?
                .ok_or(ManagementError::Invalid("not_found"))?;
                permissions::app(&state.db, access, client.app_id, p).await?;
            }
            Policy::Super => {
                if !access.super_admin {
                    return Err(ManagementError::Invalid("forbidden"));
                }
            }
        }
        if path.starts_with("/dashboard/users/{id}") {
            permissions::protect_user(
                &state.db,
                access,
                id.ok_or(ManagementError::Invalid("not_found"))?,
            )
            .await?;
        }
        Ok::<_, ManagementError>(())
    }
    .await;
    let mut response = match result {
        Ok(()) => next.run(req).await,
        Err(e) => crate::web::util::management_response(Err(e)),
    };
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_registered_dashboard_method_declares_a_policy() {
        // Read the actual route registrations so adding a route without a policy fails validation.
        for route in include_str!("mod.rs").split(".route(").skip(1) {
            let path = route.split('"').nth(1).expect("literal dashboard path");
            for (handler, read) in [("get(", true), ("post(", false)] {
                if route.contains(handler) {
                    assert!(
                        super::policy(path, read).is_some(),
                        "missing policy: {handler} {path}"
                    );
                }
            }
        }
        assert!(super::policy("/dashboard/undeclared", true).is_none());
        assert!(super::policy("/dashboard/undeclared", false).is_none());
    }
}

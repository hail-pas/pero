use crate::{
    db::entity::users,
    service::administration::permissions,
    state::{app::AppState, session::SsoSession},
    web::{navigation::UserLayout, session::BrowserAccount},
};
use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::ConnectionTrait;

#[derive(Clone)]
pub struct AdminContext {
    pub session: SsoSession,
    pub user: users::Model,
    pub access: permissions::Access,
}

impl AdminContext {
    pub(super) fn page(self, state: &AppState, jar: CookieJar) -> (UserLayout, String, CookieJar) {
        let layout = UserLayout::build(&self.user, Some(self.access));
        let (jar, token) = state.web_security().ensure_csrf(jar);
        (layout, token, jar)
    }

    pub fn actor(&self, state: &AppState) -> permissions::Actor {
        permissions::Actor {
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
            .remove::<AdminContext>()
            .ok_or_else(|| Redirect::to("/account/login?redirect=/dashboard").into_response())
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

    use crate::service::administration::permissions::{self, DashboardAccess};
    let access = match permissions::dashboard(
        &state.db,
        &session,
        state.config.sso.session_idle_ttl_seconds,
    )
    .await
    {
        Ok(DashboardAccess::Granted(access)) => access,
        Ok(DashboardAccess::Enroll) => return challenge("/account/security", &req),
        Ok(DashboardAccess::Verify) => return challenge("/sso/mfa", &req),
        Err(crate::service::ManagementError::Invalid("forbidden")) => {
            return render_forbidden("forbidden");
        }
        Err(e) => return crate::web::util::management_response(Err(e)),
    };
    req.extensions_mut().insert(AdminContext {
        access,
        session,
        user,
    });
    super::audit::run(&state, req, next).await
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
pub(super) enum Policy {
    Dashboard,
    Monitor,
    Global(permissions::Permission),
    UserEdit,
    MemberDiagnostics,
    App(permissions::Permission),
    Client(permissions::Permission),
    SubmittedApp,
    Super,
}

/// Runs inside the audit wrapper so authenticated authorization failures are recorded.
pub(super) async fn require_permission(
    axum::extract::State((state, policy, path)): axum::extract::State<(
        AppState,
        Policy,
        &'static str,
    )>,
    req: axum::http::Request<Body>,
    next: Next,
) -> Response {
    use crate::service::{
        ManagementError,
        administration::permissions::{self, Permission as P},
    };
    let admin = req
        .extensions()
        .get::<AdminContext>()
        .expect("admin middleware");
    let id = req
        .uri()
        .path()
        .split('/')
        .nth(3)
        .and_then(|v| uuid::Uuid::parse_str(v).ok());
    let target = || id.ok_or(ManagementError::Invalid("not_found"));
    let result = async {
        let access = &admin.access;
        let allowed = match policy {
            Policy::Dashboard | Policy::SubmittedApp => true, // services authorize submitted IDs
            Policy::Global(p) => access.can_global(p),
            Policy::Monitor => {
                access.can_global(P::EventsRead) || access.can_global(P::NotificationsRead)
            }
            Policy::MemberDiagnostics => access.has_app_permission(P::AppsMembersRead),
            Policy::UserEdit => {
                access.can_global(P::UsersUpdate) || access.can_global(P::UsersContactUpdate)
            }
            Policy::App(p) => return permissions::app(&state.db, access, target()?, p).await,
            Policy::Client(p) => {
                let app = state
                    .db
                    .query_one_raw(crate::db::pg(
                        "SELECT c.app_id FROM oauth_clients c JOIN apps a ON a.id=c.app_id
                     WHERE c.id=$1 AND ($2 OR NOT a.system)",
                        [target()?.into(), access.super_admin.into()],
                    ))
                    .await?
                    .ok_or(ManagementError::Invalid("not_found"))?;
                return access.require_app(app.try_get("", "app_id")?, p);
            }
            Policy::Super => access.super_admin,
        };
        if !allowed {
            return Err(ManagementError::Invalid("forbidden"));
        }
        if path.starts_with("/dashboard/users/{id}") {
            permissions::protect_user(&state.db, access, target()?).await?;
        }
        Ok::<_, ManagementError>(())
    }
    .await;
    match result {
        Ok(()) => next.run(req).await,
        Err(e) => crate::web::util::management_response(Err(e)),
    }
}

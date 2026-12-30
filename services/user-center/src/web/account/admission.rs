use super::security::AccountContext;
use crate::{
    service::{
        accounts::account_security,
        admission::{application_request, enrollment},
        applications::portal,
        organizations::tenant,
    },
    state::app::AppState,
    web::{
        navigation::UserLayout,
        util::{self, ManagementForm},
    },
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use uuid::Uuid;
pub(crate) async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<portal::Query>,
) -> util::PageResult {
    let catalogue = portal::catalogue(&state.db, &account.user, query).await?;
    let layout = UserLayout::from_user(&state.db, &account.user).await?;
    let mfa_enabled =
        crate::service::authentication::security::mfa_enabled(&state.db, account.user.id).await?;
    #[derive(serde::Serialize)]
    struct AdmissionView {
        layout: UserLayout,
        csrf_token: String,
        mfa_enabled: bool,
        #[serde(flatten)]
        catalogue: portal::Catalogue,
    }
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        "AdmissionView",
        AdmissionView {
            layout,
            csrf_token,
            mfa_enabled,
            catalogue,
        },
        jar,
    ))
}

pub async fn requests(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<enrollment::ListQuery>,
    Query(target): Query<RequestTarget>,
) -> util::PageResult {
    use crate::service::ManagementError::Invalid;
    let user = &account.user;
    let mut history = None;
    let (progress, applications, invitations) =
        match (target.history_page, target.request, target.invitation) {
            (Some(page), None, None) => {
                history = Some(
                    crate::service::admission::approvals::personal(&state.db, user.id, page)
                        .await?,
                );
                (None, vec![], vec![])
            }
            (None, Some(id), None) => (
                None,
                application_request::for_applicant(&state.db, user.id, Some(id)).await?,
                vec![],
            ),
            (None, None, Some(id)) => (
                None,
                vec![],
                tenant::received_invitations(&state.db, user, Some(id)).await?,
            ),
            (None, None, None) => {
                let (progress, apps, invites) = tokio::try_join!(
                    enrollment::list(&state.db, &query, Some(user)),
                    application_request::for_applicant(&state.db, user.id, None),
                    tenant::received_invitations(&state.db, user, None),
                )?;
                (Some(progress), apps, invites)
            }
            _ => return Err(Invalid("invalid_request")),
        };
    let layout = UserLayout::from_user(&state.db, &account.user).await?;
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        "AccountRequestsView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"progress":progress,
            "history":history,"target_id":target.request.or(target.invitation),"applications":applications,"invitations":invitations}),
        jar,
    ))
}

#[derive(Deserialize)]
pub struct RequestTarget {
    history_page: Option<u64>,
    request: Option<Uuid>,
    invitation: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApplicationAction {
    csrf_token: String,
    action: String,
    reminder_id: Option<Uuid>,
    request_id: Option<Uuid>,
    #[serde(default)]
    requested_until: String,
    #[serde(default)]
    request_note: String,
}

pub(super) async fn app(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    ManagementForm(f): ManagementForm<ApplicationAction>,
) -> Response {
    util::require_csrf!(state, jar, f);
    let action = f.action.as_str();
    let has_term =
        f.reminder_id.is_some() || !f.requested_until.is_empty() || !f.request_note.is_empty();
    let result = match (action, f.request_id) {
        ("leave", None) if !has_term => {
            account_security::leave_app(&state, &account.session, id).await
        }
        ("join" | "renew" | "direct", None) => {
            match crate::service::admission::access::deadline(&f.requested_until) {
                Ok(until) => application_request::submit_term(
                    &state,
                    &account.session,
                    id,
                    application_request::RequestTerm {
                        reminder_id: f.reminder_id,
                        until,
                        renew: action == "renew",
                        independent: action == "direct",
                        note: &f.request_note,
                    },
                )
                .await
                .map(|_| ()),
                Err(e) => Err(e),
            }
        }
        ("withdraw", Some(request)) if !has_term => {
            application_request::withdraw(&state, &account.session, id, request).await
        }
        _ => Err(crate::service::ManagementError::Invalid("invalid_request")),
    };
    if matches!(
        result,
        Err(crate::service::ManagementError::Invalid("unauthorized"))
    ) {
        match super::mfa::pending_target(&state, &jar).await {
            Ok(Some(target)) => {
                return super::mfa::redirect_to(target, "/account/applications").into_response();
            }
            Ok(None) => {}
            Err(response) => return *response,
        }
    }
    util::management_response(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Close {
    csrf_token: String,
    confirmation: String,
}

pub(super) async fn close(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    ManagementForm(f): ManagementForm<Close>,
) -> Response {
    util::require_csrf!(state, jar, f);
    match account_security::close_account(&state, &account.session, &f.confirmation).await {
        Ok(()) => (
            state.web_security().clear_login_cookies(jar),
            Redirect::to("/account/login?closed=1"),
        )
            .into_response(),
        Err(e) => util::management_response(Err(e)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Action {
    csrf_token: String,
    action: String,
}

pub(super) async fn progress_action(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    ManagementForm(f): ManagementForm<Action>,
) -> Response {
    util::require_csrf!(state, jar, f);
    match enrollment::owner_action(&state, &account.session, id, &f.action).await {
        Ok(Some(token)) => crate::web::sso::register::enter_enrollment(&state, jar, token).await,
        Ok(None) => pero_api_axum::json_ok(),
        Err(e) => util::management_response(Err(e)),
    }
}

/// This endpoint takes its owner exclusively from the authenticated account.
pub(super) async fn mfa(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    ManagementForm(f): ManagementForm<Action>,
) -> Response {
    util::require_csrf!(state, jar, f);
    let required = match f.action.as_str() {
        "enable_mfa" => true,
        "disable_mfa" => false,
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    util::management_response(
        account_security::set_app_mfa(&state, &account.session, id, required).await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preference {
    action: String,
    csrf_token: String,
    tenant_id: Option<Uuid>,
}

pub async fn preferences(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Preference>,
) -> Response {
    util::require_csrf!(state, jar, f);
    util::management_response(
        portal::preference(&state, &account.session, id, &f.action, f.tenant_id).await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    csrf_token: String,
    tenant_id: Option<Uuid>,
    #[serde(default)]
    remember: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    csrf_token: String,
    tenant_id: Uuid,
    invitation_id: Option<Uuid>,
}

pub async fn start(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Form(f): Form<Start>,
) -> Response {
    util::require_csrf!(state, jar, f);
    launch_response(
        id,
        headers,
        portal::start(&state, &account.session, id, f.tenant_id, f.invitation_id).await,
    )
}

pub async fn open(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Form(f): Form<Open>,
) -> Response {
    util::require_csrf!(state, jar, f);
    launch_response(
        id,
        headers,
        portal::open(&state, &account.session, id, f.tenant_id, f.remember).await,
    )
}

fn launch_response(
    id: Uuid,
    headers: axum::http::HeaderMap,
    result: Result<String, crate::service::ManagementError>,
) -> Response {
    match result {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(error)
            if headers
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("text/html")) =>
        {
            let code = match error {
                crate::service::ManagementError::Invalid("portal_space_changed") => {
                    "portal_space_changed"
                }
                crate::service::ManagementError::Invalid("portal_entry_unavailable") => {
                    "portal_entry_unavailable"
                }
                _ => "portal_open_failed",
            };
            Redirect::to(&format!(
                "/account/applications?app={id}&launch_error={code}"
            ))
            .into_response()
        }
        Err(e) => util::management_response(Err(e)),
    }
}

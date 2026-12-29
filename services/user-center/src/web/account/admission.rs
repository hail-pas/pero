use super::{dto::AccountLayout, security::AccountContext};
use crate::service::portal;
use crate::{
    service::{application_request, enrollment, tenant},
    state::app::AppState,
    web::util,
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
) -> Response {
    let catalogue = match portal::catalogue(&state.db, &account.user, query).await {
        Ok(data) => data,
        Err(e) => return util::management_response(Err(e)),
    };
    let layout = match AccountLayout::from_user(&state.db, &account.user).await {
        Ok(data) => data,
        Err(e) => return util::dependency_error(e),
    };
    let mfa_enabled = match crate::service::security::mfa_enabled(&state.db, account.user.id).await
    {
        Ok(enabled) => enabled,
        Err(e) => return util::dependency_error(e),
    };
    #[derive(serde::Serialize)]
    struct AdmissionView {
        layout: AccountLayout,
        csrf_token: String,
        mfa_enabled: bool,
        username: String,
        #[serde(flatten)]
        catalogue: portal::Catalogue,
    }
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "AdmissionView",
        AdmissionView {
            layout,
            csrf_token,
            mfa_enabled,
            username: account.user.username,
            catalogue,
        },
        jar,
    )
}

pub async fn requests(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<enrollment::ListQuery>,
    Query(target): Query<RequestTarget>,
) -> Response {
    let records = match (target.request, target.invitation) {
        (Some(_), Some(_)) => {
            return util::management_response(Err(crate::service::ManagementError::Invalid(
                "invalid_request",
            )));
        }
        (Some(id), None) => {
            application_request::for_applicant(&state.db, account.user.id, Some(id))
                .await
                .map(|rows| (None, rows, vec![]))
        }
        (None, Some(id)) => tenant::received_invitations(&state.db, &account.user, Some(id))
            .await
            .map(|rows| (None, vec![], rows)),
        (None, None) => tokio::try_join!(
            enrollment::list(&state.db, &query, Some(&account.user)),
            application_request::for_applicant(&state.db, account.user.id, None),
            tenant::received_invitations(&state.db, &account.user, None),
        )
        .map(|(progress, applications, invitations)| (Some(progress), applications, invitations)),
    };
    let (progress, applications, invitations) = match records {
        Ok(data) => data,
        Err(error) => return util::management_response(Err(error)),
    };
    // Keep the legacy ProgressList shape when direct links are opened by cached pages.
    let progress = progress.unwrap_or(enrollment::ProgressList {
        rows: vec![],
        page: 1,
        total_pages: 1,
        pending_count: 0,
    });
    let layout = match AccountLayout::from_user(&state.db, &account.user).await {
        Ok(layout) => layout,
        Err(error) => return util::dependency_error(error),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "AccountRequestsView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"progress":progress,
            "target_id":target.request.or(target.invitation),"applications":applications,"invitations":invitations}),
        jar,
    )
}

#[derive(Deserialize)]
pub struct RequestTarget {
    request: Option<Uuid>,
    invitation: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct Action {
    reminder_id: Option<Uuid>,
    #[serde(default)]
    requested_until: String,
    #[serde(default)]
    request_note: String,

    request_id: Option<Uuid>,
    csrf_token: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    confirmation: String,
}
pub async fn app(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Action>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    // Distinct commands prevent legacy servers from ignoring the reminder guard.
    let action = match f.action.strip_prefix("reminder_") {
        Some(operation @ ("join" | "renew" | "direct")) if f.reminder_id.is_some() => operation,
        Some(_) => {
            return util::management_response(Err(crate::service::ManagementError::Invalid(
                "invalid_request",
            )));
        }
        None => f.action.as_str(),
    };
    let result = match action {
        "leave" => crate::service::account_security::leave_app(&state, &account.session, id).await,
        "join" | "renew" | "direct" => match crate::service::access::deadline(&f.requested_until) {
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
        },
        "withdraw" => {
            crate::service::application_request::withdraw(
                &state,
                &account.session,
                id,
                f.request_id,
            )
            .await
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
pub async fn close(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Form(f): Form<Action>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    match crate::service::account_security::close_account(&state, &account.session, &f.confirmation)
        .await
    {
        Ok(()) => (
            state.web_security().clear_login_cookies(jar),
            Redirect::to("/account/login?closed=1"),
        )
            .into_response(),
        Err(e) => util::management_response(Err(e)),
    }
}

pub async fn progress_action(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Action>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    match crate::service::enrollment::owner_action(&state, &account.session, id, &f.action).await {
        Ok(Some(token)) => crate::web::sso::register::enter_enrollment(&state, jar, token).await,
        Ok(None) => pero_api_axum::json_ok(),
        Err(e) => util::management_response(Err(e)),
    }
}

/// This endpoint takes its owner exclusively from the authenticated account.
pub async fn mfa(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Action>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    let required = match f.action.as_str() {
        "enable_mfa" => true,
        "disable_mfa" => false,
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    util::management_response(
        crate::service::account_security::set_app_mfa(&state, &account.session, id, required).await,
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
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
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

pub async fn open(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Form(f): Form<Open>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    match portal::open(&state, &account.session, id, f.tenant_id, f.remember).await {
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

use super::{dto::AccountLayout, security::AccountContext};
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
use sea_orm::{DbBackend, FromQueryResult, Statement};
use serde::Deserialize;
use uuid::Uuid;
#[derive(serde::Serialize, FromQueryResult)]
struct AppRow {
    access: Option<serde_json::Value>,
    id: Uuid,
    name: String,
    status: Option<String>,
    organization_admission: bool,
    organization_only: bool,
    self_service_open: bool,
    opens_immediately: bool,
    #[serde(skip)]
    domains: Vec<String>,
    #[sea_orm(skip)]
    admission_error: Option<&'static str>,
    request_id: Option<Uuid>,
    request_status: Option<String>,
    request_reason: Option<String>,
    code: String,
    description: Option<String>,
    homepage_url: Option<String>,
    logo_url: Option<String>,
    favorite: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    last_opened_at: Option<time::OffsetDateTime>,
    require_mfa: bool,
}
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
) -> Response {
    let access_mode = application_request::ACCESS_MODE_SQL;
    let rows = AppRow::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("SELECT pero_access_summary(u,false) AS access,a.id,a.name,a.code,a.description,a.homepage_url,a.logo_url,
            a.tenant_mode='organization' AS organization_only,
            admission.mode<>'managed' AND NOT platform.emergency_stop AS self_service_open,
            admission.mode='open' AS opens_immediately,
            COALESCE(p.domains, platform.domains) AS domains,
            request.id AS request_id, request.status AS request_status, request.reason AS request_reason,
            pref.favorited_at IS NOT NULL AS favorite,
            CASE WHEN pref.last_opened_at > now()-interval '30 days' THEN pref.last_opened_at END AS last_opened_at,
            COALESCE(u.require_mfa,false) AS require_mfa,
            COALESCE(u.admission_origin='organization',false) AS organization_admission,
            CASE WHEN u.admission_origin<>'none' THEN u.status::text END AS status
            FROM apps a
            JOIN registration_policies platform ON platform.app_id IS NULL
            LEFT JOIN registration_policies p ON p.app_id=a.id
            CROSS JOIN LATERAL (SELECT {access_mode} AS mode) admission
            LEFT JOIN effective_user_app_access u ON u.app_id=a.id AND u.user_id=$1
            LEFT JOIN user_portal_apps pref ON pref.user_id=$1 AND pref.app_id=a.id AND u.status='active'
            LEFT JOIN current_app_requests request ON request.user_id=$1 AND request.app_id=a.id
            WHERE NOT a.system AND a.status='active' ORDER BY a.name"),
        [account.user.id.into()],
    ))
    .all(&state.db)
    .await;
    match rows {
        Ok(mut rows) => {
            for app in &mut rows {
                if app.self_service_open && !app.organization_only {
                    app.admission_error =
                        application_request::check_email_domain(&app.domains, &account.user).err();
                    app.self_service_open = app.admission_error.is_none();
                }
            }
            let mfa_enabled =
                match crate::service::security::mfa_enabled(&state.db, account.user.id).await {
                    Ok(v) => v,
                    Err(e) => return util::dependency_error(e),
                };
            let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
            let layout = match AccountLayout::from_user(&state.db, &account.user).await {
                Ok(layout) => layout,
                Err(error) => return util::dependency_error(error),
            };
            util::view_response(
                "AdmissionView",
                serde_json::json!({"layout":layout,"csrf_token":csrf_token,"rows":rows,"mfa_enabled":mfa_enabled,"username":account.user.username}),
                jar,
            )
        }
        Err(e) => util::dependency_error(e),
    }
}

pub async fn requests(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<enrollment::ListQuery>,
) -> Response {
    let (progress, applications, invitations) = match tokio::try_join!(
        enrollment::list(&state.db, &query, Some(&account.user)),
        application_request::for_applicant(&state.db, account.user.id),
        tenant::received_invitations(&state.db, &account.user),
    ) {
        Ok(data) => data,
        Err(error) => return util::management_response(Err(error)),
    };
    let layout = match AccountLayout::from_user(&state.db, &account.user).await {
        Ok(layout) => layout,
        Err(error) => return util::dependency_error(error),
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "AccountRequestsView",
        serde_json::json!({"layout":layout,"csrf_token":csrf_token,"progress":progress,
            "applications":applications,"invitations":invitations}),
        jar,
    )
}

#[derive(Deserialize)]
pub struct Action {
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
    let result = match f.action.as_str() {
        "leave" => crate::service::account_security::leave_app(&state, &account.session, id).await,
        "join" | "renew" | "direct" => match crate::service::access::deadline(&f.requested_until) {
            Ok(until) => application_request::submit_term(
                &state,
                &account.session,
                id,
                application_request::RequestTerm {
                    until,
                    renew: f.action == "renew",
                    independent: f.action == "direct",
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

pub async fn preferences(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    Form(f): Form<Action>,
) -> Response {
    use sea_orm::ConnectionTrait;
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    if !matches!(f.action.as_str(), "favorite" | "unfavorite" | "open") {
        return util::management_response(Err(crate::service::ManagementError::Invalid(
            "invalid_request",
        )));
    }
    // Keep unfavorite idempotent without inserting an empty preference.
    let change = if f.action == "unfavorite" {
        "MERGE INTO user_portal_apps p USING eligible e
         ON p.user_id=e.user_id AND p.app_id=e.app_id
         WHEN MATCHED AND p.last_opened_at IS NULL THEN DELETE
         WHEN MATCHED THEN UPDATE SET favorited_at=NULL"
    } else {
        "INSERT INTO user_portal_apps(user_id,app_id,favorited_at,last_opened_at)
         SELECT user_id,app_id,CASE WHEN $3='favorite' THEN now() END,CASE WHEN $3='open' THEN now() END
         FROM eligible
         ON CONFLICT (user_id,app_id) DO UPDATE SET
           favorited_at=COALESCE(excluded.favorited_at,user_portal_apps.favorited_at),
           last_opened_at=COALESCE(excluded.last_opened_at,user_portal_apps.last_opened_at)"
    };
    let sql = format!(
        "WITH eligible AS (
         SELECT u.user_id,a.id AS app_id
         FROM apps a JOIN effective_user_app_access u ON a.id=u.app_id
         WHERE u.user_id=$1 AND a.id=$2 AND NOT a.system AND a.status='active' AND u.status='active'
            AND ($3<>'open' OR a.homepage_url IS NOT NULL)
         FOR SHARE OF a,u
         ), changed AS ({change}) SELECT 1 FROM eligible"
    );
    let result = state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [account.user.id.into(), id.into(), f.action.into()],
        ))
        .await;
    match result {
        Ok(None) => {
            util::management_response(Err(crate::service::ManagementError::Invalid("not_found")))
        }
        Ok(_) => pero_api_axum::json_ok(),
        Err(e) => util::dependency_error(e),
    }
}

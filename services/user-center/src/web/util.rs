use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use pero_api_axum::{json_error, json_ok};

pub fn empty_or_opt(s: &str) -> Option<String> {
    pero_utils::string::normalize_optional_string(Some(s.to_owned()))
}

pub fn parse_comma_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn parse_lines(s: &str) -> Vec<String> {
    s.lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect()
}

pub type PageResult = Result<Response, crate::service::ManagementError>;

pub fn view_response<T: serde::Serialize>(view: &'static str, tpl: T, jar: CookieJar) -> Response {
    (jar, pero_api_axum::form::view(view, tpl)).into_response()
}

const REDIRECT_DEFAULT: &str = "/account/applications";

pub fn safe_redirect(raw: &str) -> String {
    pero_utils::redirect::safe_site_redirect(raw, REDIRECT_DEFAULT)
}

use serde::Deserialize;

/// Do not echo unknown fields, credentials or raw deserialization errors to a form.
pub(crate) struct ManagementForm<T>(pub T);
impl<S, T> axum::extract::FromRequest<S> for ManagementForm<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned + Send,
{
    type Rejection = Response;
    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Response> {
        match axum::Form::<T>::from_request(req, state).await {
            Ok(axum::Form(value)) => Ok(Self(value)),
            Err(error) => {
                let status = match error.status() {
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY => {
                        axum::http::StatusCode::BAD_REQUEST
                    }
                    other => other,
                };
                Err((status, json_error("invalid_request")).into_response())
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnly {
    #[serde(default)]
    pub csrf_token: String,
}

pub fn verify_csrf_or_json_error(
    jar: &CookieJar,
    csrf_token: &str,
    state: &crate::state::app::AppState,
) -> Option<Response> {
    (!state.web_security().verify_csrf(jar, csrf_token)).then(|| json_error("invalid_csrf"))
}

/// Common early return for forms using the JSON error contract.
macro_rules! require_csrf {
    ($state:expr, $jar:expr, $form:expr) => {
        if let Some(error) =
            $crate::web::util::verify_csrf_or_json_error(&$jar, &$form.csrf_token, &$state)
        {
            return error;
        }
    };
}
pub(crate) use require_csrf;

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub username: String,
    pub name: String,
    pub avatar_url: String,
}

impl UserInfo {
    pub fn from_user(user: &crate::db::entity::users::Model) -> Self {
        Self {
            username: user.username.clone(),
            name: user
                .nickname
                .as_deref()
                .unwrap_or(&user.username)
                .to_owned(),
            avatar_url: user.avatar_url.clone().unwrap_or_default(),
        }
    }
}

/// Business failures are bad requests; unavailable dependencies are retryable.
pub fn management_response(result: Result<(), crate::service::ManagementError>) -> Response {
    match result {
        Ok(()) => json_ok(),
        Err(crate::service::ManagementError::Invalid("reauth_required")) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Extension(super::security_gate::ReauthenticationRequired),
            json_error("reauth_required"),
        )
            .into_response(),
        Err(crate::service::ManagementError::Invalid(code)) => {
            let status = match code {
                "unauthorized" => axum::http::StatusCode::UNAUTHORIZED,
                "registration_closed"
                | "email_domain_not_allowed"
                | "verified_email_required"
                | "forbidden" => axum::http::StatusCode::FORBIDDEN,
                "rate_limited" => axum::http::StatusCode::TOO_MANY_REQUESTS,
                "not_found" => axum::http::StatusCode::NOT_FOUND,
                "access_revision_conflict"
                | "group_revision_conflict"
                | "portal_revision_conflict"
                | "portal_category_name_exists"
                | "portal_space_changed"
                | "portal_entry_unavailable"
                | "reminder_changed"
                | "access_preview_changed"
                | "permission_revision_conflict"
                | "policy_conflict"
                | "authorization_flow_changed"
                | "enrollment_flow_changed" => axum::http::StatusCode::CONFLICT,
                "notification_disabled" => {
                    tracing::error!("Notification delivery is disabled");
                    axum::http::StatusCode::SERVICE_UNAVAILABLE
                }
                _ => axum::http::StatusCode::BAD_REQUEST,
            };
            (status, json_error(code)).into_response()
        }
        Err(crate::service::ManagementError::Validation(message)) => json_error(&message),
        Err(error) => dependency_error(error),
    }
}

// Database and upstream errors can include input values and credentials.
#[track_caller]
pub fn dependency_error(error: impl std::fmt::Display) -> Response {
    tracing::error!(
        error_type = std::any::type_name_of_val(&error),
        at = %std::panic::Location::caller(),
        "Web dependency unavailable"
    );
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({"error":"service_unavailable"})),
    )
        .into_response()
}

/// Bound user-controlled device metadata before persisting it.
pub fn user_agent(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(512).collect())
}

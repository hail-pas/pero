use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;

use crate::service::contact::{ContactChannel, ContactError, ContactVerificationService};
use crate::service::security::RecentAuthPolicy;
use crate::state::app::AppState;
use crate::web::session::extract_session;
use pero_api_axum::{json_ok, json_ok_with_data, json_ok_with_error};

use super::mfa::{pending_session_target, pending_target, redirect_to};

#[derive(Debug, serde::Deserialize)]
pub struct SendVerifyForm {
    pub csrf_token: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct CancelContactForm {
    pub csrf_token: String,
    pub nonce: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct VerifyContactNonceForm {
    pub csrf_token: String,
    pub nonce: String,
    pub code: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct VerifyContactQuery {
    pub nonce: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct ChangeContactForm {
    pub csrf_token: String,
    pub value: String,
}

pub async fn send_verify_email(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<SendVerifyForm>,
) -> Response {
    send_current_contact_verification(&state, jar, form, ContactChannel::Email).await
}

pub async fn send_verify_phone(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<SendVerifyForm>,
) -> Response {
    send_current_contact_verification(&state, jar, form, ContactChannel::Phone).await
}

pub async fn change_email(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<ChangeContactForm>,
) -> Response {
    change_contact(&state, jar, form, ContactChannel::Email).await
}

pub async fn change_phone(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<ChangeContactForm>,
) -> Response {
    change_contact(&state, jar, form, ContactChannel::Phone).await
}

pub async fn verify_contact(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<VerifyContactNonceForm>,
) -> Response {
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return json_ok_with_error("invalid_csrf");
    }

    let session = match extract_session(&state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return redirect_to("/account/login", &contact_verification_url(&form.nonce))
                .into_response();
        }
        Err(status) => return status.into_response(),
    };

    let svc = ContactVerificationService::new(&state);
    match svc.verify_contact(&session, &form.nonce, &form.code).await {
        Ok(_) => json_ok(),
        Err(ContactError::ReauthenticationRequired) => {
            redirect_to("/account/reauth", &contact_verification_url(&form.nonce)).into_response()
        }
        Err(ContactError::Unauthorized) => match pending_target(&state, &jar).await {
            Ok(target) => redirect_to(
                target.unwrap_or("/account/login"),
                &contact_verification_url(&form.nonce),
            )
            .into_response(),
            Err(response) => *response,
        },
        Err(e) => contact_error_response(&e),
    }
}

fn contact_verification_url(nonce: &str) -> String {
    let mut target = "/account/profile/verify-contact".to_owned();
    pero_utils::encode::append_query_param(&mut target, "nonce", nonce);
    target
}

pub async fn verify_contact_get(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::extract::Query(query): axum::extract::Query<VerifyContactQuery>,
) -> Response {
    let (session, user) = match crate::web::session::extract_browser_account(&state, &jar).await {
        Ok(Some(account)) => account,
        Ok(None) => {
            return redirect_to("/account/login", &contact_verification_url(&query.nonce))
                .into_response();
        }
        Err(status) => return status.into_response(),
    };

    let svc = ContactVerificationService::new(&state);

    let req = match svc
        .load_pending_request(session.user_id, &query.nonce)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return Redirect::to("/account/profile").into_response(),
        Err(_) => return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    match pending_session_target(&state, &session).await {
        Ok(Some(target)) => {
            return redirect_to(target, &contact_verification_url(&query.nonce)).into_response();
        }
        Ok(None) => {}
        Err(response) => return *response,
    }

    let channel = ContactChannel::from(&req.change_type);
    if channel.current_value(&user) != Some(req.new_value.as_str())
        && !RecentAuthPolicy::from(&state.config.sso)
            .allows_sensitive(&session, time::OffsetDateTime::now_utc())
    {
        return redirect_to("/account/reauth", &contact_verification_url(&query.nonce))
            .into_response();
    }

    let layout = match super::dto::AccountLayout::from_user(&state.db, &user).await {
        Ok(layout) => layout,
        Err(error) => return crate::web::util::dependency_error(error),
    };

    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);

    let tpl = crate::web::account::dto::VerifyContactView {
        layout,
        csrf_token,
        change_type: channel.key().to_owned(),
        masked_value: channel.mask(&req.new_value),
        nonce: req.nonce,
    };
    (jar, pero_api_axum::form::view("VerifyContactView", tpl)).into_response()
}

pub async fn cancel_contact(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<CancelContactForm>,
) -> Response {
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return json_ok_with_error("invalid_csrf");
    }

    let session = match extract_session(&state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return json_ok_with_error("unauthorized"),
        Err(status) => return status.into_response(),
    };

    let svc = ContactVerificationService::new(&state);
    match svc.cancel_contact(&session, &form.nonce).await {
        Ok(()) => json_ok(),
        Err(e) => contact_error_response(&e),
    }
}

async fn send_current_contact_verification(
    state: &AppState,
    jar: CookieJar,
    form: SendVerifyForm,
    channel: ContactChannel,
) -> Response {
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return json_ok_with_error("invalid_csrf");
    }

    let session = match extract_session(state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return json_ok_with_error("unauthorized"),
        Err(status) => return status.into_response(),
    };

    create_and_send_contact_request(state, &session, channel, None).await
}

async fn change_contact(
    state: &AppState,
    jar: CookieJar,
    form: ChangeContactForm,
    channel: ContactChannel,
) -> Response {
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return json_ok_with_error("invalid_csrf");
    }

    let new_value = form.value.trim().to_owned();
    if new_value.is_empty() {
        return json_ok_with_error(required_error(channel));
    }

    if !channel.is_valid_format(&new_value) {
        return json_ok_with_error(format_error(channel));
    }

    let session = match extract_session(state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return json_ok_with_error("unauthorized"),
        Err(status) => return status.into_response(),
    };

    create_and_send_contact_request(state, &session, channel, Some(new_value)).await
}

async fn create_and_send_contact_request(
    state: &AppState,
    session: &crate::state::session::SsoSession,
    channel: ContactChannel,
    new_value: Option<String>,
) -> Response {
    if !state.config.notification.available(channel.key()) {
        return crate::web::util::management_response(Err(
            crate::service::ManagementError::Invalid("notification_disabled"),
        ));
    }
    let svc = ContactVerificationService::new(state);
    if let Err(e) = svc.check_rate_limit(session.user_id, channel.key()).await {
        return contact_error_response(&e);
    }

    let (_, nonce) = match svc
        .create_contact_request(
            session,
            channel,
            new_value,
            Some(&state.config.sso.base_url),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return contact_error_response(&e),
    };

    json_ok_with_data(serde_json::json!({"nonce": nonce}))
}

fn required_error(channel: ContactChannel) -> &'static str {
    match channel {
        ContactChannel::Email => "email_required",
        ContactChannel::Phone => "phone_required",
    }
}

fn format_error(channel: ContactChannel) -> &'static str {
    match channel {
        ContactChannel::Email => "email_invalid",
        ContactChannel::Phone => "phone_invalid",
    }
}

fn contact_error_response(e: &ContactError) -> Response {
    let code = match e {
        ContactError::Unauthorized => {
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"error":"unauthorized"})),
            )
                .into_response();
        }
        ContactError::ReauthenticationRequired => {
            return crate::web::util::management_response(Err(
                crate::service::ManagementError::Invalid("reauth_required"),
            ));
        }
        ContactError::ServiceUnavailable | ContactError::SendFailed => {
            return crate::web::util::dependency_error("Contact verification unavailable");
        }
        ContactError::Internal(error) => return crate::web::util::dependency_error(error),
        ContactError::Invalid(code) => code,
        ContactError::SamePendingValue => "same_pending_value",
        ContactError::ContactTaken => "contact_taken",
        ContactError::RateLimited => "rate_limited",
        ContactError::InvalidNonce => "invalid_nonce",
        ContactError::InvalidCode => "invalid_code",
        ContactError::CodeExpired => "code_expired",
    };
    json_ok_with_error(code)
}

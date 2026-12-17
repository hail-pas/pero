use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use pero_api_axum::extractor::ClientIp;
use uuid::Uuid;

use crate::state::app::AppState;
use crate::web::login_flow::{LoginFormError, authenticate_password_form};
use crate::web::session::extract_browser_session;
use crate::web::sso::dto::{AccountLoginView, LoginForm};
use crate::web::sso::{register, utility};
use crate::web::util::safe_redirect;

/// EP-18: GET /account/login
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let redirect = safe_redirect(query.get("redirect").map_or("", String::as_str));
    if redirect == "/sso/register"
        && !register::flow_matches(&state, &jar, query.get("flow").map(String::as_str))
    {
        return Redirect::to("/sso/register?error=enrollment_flow_changed").into_response();
    }

    let force = query.get("force").is_some_and(|value| value == "1");
    let mfa_recovery = query.get("mfa_recovery").is_some_and(|value| value == "1")
        && super::mfa::is_mfa_destination(&redirect);
    let recovery_user = if !force || mfa_recovery {
        match extract_browser_session(&state, &jar).await {
            Ok(None) if mfa_recovery => {
                return super::mfa::redirect_to("/account/login", &redirect).into_response();
            }
            Ok(Some(session))
                if !force
                    && !session.recovery_pending
                    && (!session.mfa_required || session.mfa_verified_at.is_some()) =>
            {
                return Redirect::to(&redirect).into_response();
            }
            Ok(session) => session.filter(|_| mfa_recovery).map(|s| s.user_id),
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };

    render(
        &state,
        jar,
        query.get("error").map_or("", String::as_str),
        &redirect,
        recovery_user,
    )
    .await
}

/// EP-19: POST /account/login
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    headers: axum::http::HeaderMap,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
    axum::Form(form): axum::Form<LoginForm>,
) -> Response {
    let redirect = safe_redirect(&form.redirect);
    if redirect == "/sso/register" && !register::flow_matches(&state, &jar, form.flow.as_deref()) {
        return crate::web::util::management_response(Err(
            crate::service::ManagementError::Invalid("enrollment_flow_changed"),
        ));
    }

    let mfa_recovery = query.get("mfa_recovery").is_some_and(|value| value == "1")
        && super::mfa::is_mfa_destination(&redirect);
    let expected_user = if mfa_recovery {
        match extract_browser_session(&state, &jar).await {
            Ok(Some(session)) => Some(session.user_id),
            Ok(None) => {
                return super::mfa::redirect_to("/account/login", &redirect).into_response();
            }
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };
    let token = match authenticate_password_form(
        &state,
        &jar,
        ip,
        &form,
        crate::web::util::user_agent(&headers),
        expected_user,
    )
    .await
    {
        Ok(token) => token,
        Err(LoginFormError::ServiceUnavailable) => {
            tracing::error!("Password login dependency unavailable");
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Err(LoginFormError::Internal) => {
            tracing::error!("Password login failed internally");
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            let key = error.message_key().unwrap_or("invalid_credentials");
            return render(&state, jar, key, &redirect, expected_user).await;
        }
    };

    crate::web::login_flow::finish_login(&state, jar, &token, &redirect).await
}

async fn render(
    state: &AppState,
    jar: CookieJar,
    error: &str,
    redirect: &str,
    recovery_user: Option<Uuid>,
) -> Response {
    let flow = (redirect == "/sso/register").then(|| register::flow_binding(state, &jar));
    let providers = if let Some(user_id) = recovery_user {
        crate::service::provider::bound_oidc(user_id)
            .all(&state.db)
            .await
            .map(|providers| providers.into_iter().map(Into::into).collect())
    } else {
        let request = if flow.is_some() {
            match register::registration_request(state, &jar).await {
                Ok(request) => request,
                Err(error) => return crate::web::util::management_response(Err(error)),
            }
        } else {
            None
        };
        utility::authorization_providers(state, request.as_ref()).await
    };
    let providers = match providers {
        Ok(providers) => providers,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    state
        .web_security()
        .view_with_csrf(jar, "AccountLoginView", |csrf_token| AccountLoginView {
            passkey_enabled: state.webauthn.is_some(),
            error: error.to_owned(),
            providers,
            csrf_token,
            redirect: redirect.to_owned(),
            flow,
            mfa_recovery: recovery_user.is_some(),
        })
}

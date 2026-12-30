use crate::{
    service::accounts::account::{AccountService, PasswordResetError},
    state::app::AppState,
    web::sso::dto::{ResetPasswordForm, ResetPasswordView},
};
use axum::{Form, extract::State, http::HeaderMap, response::Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use time::{Duration, OffsetDateTime};

const COOKIE: &str = "pero_password_reset";

fn cookie(secure: bool, token: String, age: Duration) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .path("/sso/reset-password")
        .secure(secure)
        .http_only(true)
        .same_site(SameSite::Strict)
        .max_age(age)
        .build()
}

pub(crate) fn clear_cookie(secure: bool) -> Cookie<'static> {
    cookie(secure, String::new(), Duration::ZERO)
}

// A form opened before another tab followed a different link must not
// reset the second account. The form binding alone grants no authority.
fn binding(token: &str) -> String {
    pero_utils::crypto::sha256_hex(&format!("pero/reset/{token}"))
}

pub async fn get_reset(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let incoming = headers.contains_key(axum::http::header::AUTHORIZATION);
    let token = if incoming {
        crate::api::extract_bearer(&headers)
    } else {
        jar.get(COOKIE).map(Cookie::value)
    };
    let Some(token) = token else {
        return render_reset(jar, &state, String::new(), "missing_token", "");
    };
    let flow = binding(token);
    // Refreshing an older tab must not load another tab's reset form.
    if !incoming
        && headers
            .get("x-pero-reset-flow")
            .is_none_or(|header| header != flow.as_str())
    {
        return render_reset(jar, &state, String::new(), "missing_token", "");
    }
    let error = match AccountService::new(&state)
        .inspect_password_reset_token(token)
        .await
    {
        Ok(Some(expires)) => {
            let jar = if incoming {
                let cookie = cookie(
                    state.config.sso.cookie_secure,
                    token.to_owned(),
                    expires - OffsetDateTime::now_utc(),
                );
                jar.add(cookie)
            } else {
                jar
            };
            return render_reset(jar, &state, flow, "", "");
        }
        Ok(None) => PasswordResetError::TokenAlreadyUsed,
        Err(error) => error,
    };
    // A failed link exchange must not clear another tab's active cookie.
    render_reset_error(jar, &state, (!incoming).then_some(flow), error)
}

pub async fn post_reset(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<ResetPasswordForm>,
) -> Response {
    let Some(token) = jar.get(COOKIE).map(Cookie::value) else {
        return render_reset(jar, &state, String::new(), "missing_token", "");
    };
    if binding(token) != form.flow {
        return render_reset(jar, &state, String::new(), "invalid_token", "");
    }
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return render_reset(jar, &state, form.flow, "invalid_csrf", "");
    }
    match AccountService::new(&state)
        .reset_password(token, &form.new_password, &form.confirm_password)
        .await
    {
        Ok(()) => render_reset(
            jar.add(clear_cookie(state.config.sso.cookie_secure)),
            &state,
            String::new(),
            "",
            "password_reset_success",
        ),
        Err(error) => render_reset_error(jar, &state, Some(form.flow), error),
    }
}

fn render_reset_error(
    jar: CookieJar,
    state: &AppState,
    bound_flow: Option<String>,
    error: PasswordResetError,
) -> Response {
    match error {
        PasswordResetError::Internal => {
            crate::web::util::dependency_error("Password reset dependency unavailable")
        }
        PasswordResetError::InvalidToken | PasswordResetError::TokenAlreadyUsed => {
            let jar = if bound_flow.is_some() {
                jar.add(clear_cookie(state.config.sso.cookie_secure))
            } else {
                jar
            };
            render_reset(jar, state, String::new(), error.message_key(), "")
        }
        error => render_reset(
            jar,
            state,
            bound_flow.unwrap_or_default(),
            error.message_key(),
            "",
        ),
    }
}

fn render_reset(
    jar: CookieJar,
    state: &AppState,
    flow: String,
    error: &str,
    success: &str,
) -> Response {
    let registration = super::register::has_registration(state, &jar);
    state
        .web_security()
        .view_with_csrf(jar, "ResetPasswordView", |csrf_token| ResetPasswordView {
            flow,
            error: error.to_owned(),
            success: success.to_owned(),
            csrf_token,
            registration,
        })
}

use crate::{service::security as sec, state::app::AppState, web::account::mfa};
use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Request, Uri},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;

#[derive(Clone, Copy)]
pub(super) struct ReauthenticationRequired;

pub async fn gate(
    State(state): State<AppState>,
    jar: CookieJar,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path.starts_with("/static/") || path.starts_with("/.well-known/") {
        return next.run(req).await;
    }
    let reauth_target = if req.method() == Method::POST {
        reauth_return_to(path).map(|fallback| return_to(req.headers(), fallback))
    } else {
        None
    };
    let account = match crate::web::session::extract_browser_account(&state, &jar).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if let Some((s, _)) = &account {
        let security = matches!(
            path,
            "/account/security"
                | "/account/reauth"
                | "/sso/mfa"
                | "/account/logout"
                | "/oauth2/session/end"
        ) || path.starts_with("/account/reauth/");
        // Recovery must allow the user to restart primary authentication.
        let primary_login = matches!(
            path,
            "/sso/login"
                | "/sso/passkey/start"
                | "/sso/passkey/finish"
                | "/account/login"
                | "/sso/select-account"
                | "/sso/error"
                | "/sso/forgot-password"
                | "/sso/reset-password"
                | crate::web::sso::register::LOGIN_PATH
        ) || path.starts_with("/sso/social/")
            && matches!(path.rsplit('/').next(), Some("login" | "callback"));
        // Authorize validates the client and handles prompt=none itself. Its
        // recovery sessions remain ineligible for protocol access.
        let authorize = path == "/oauth2/authorize";
        if s.recovery_pending && !security && !primary_login && !authorize {
            return if req.method() == Method::GET {
                mfa::redirect_to("/sso/mfa", &req.uri().to_string())
            } else {
                Redirect::to("/sso/mfa")
            }
            .into_response();
        }
        // Contact verification handles its own challenge so it can carry over the submitted nonce.
        if (path.starts_with("/account/") || path == "/device")
            && !security
            && !primary_login
            && path != "/account/profile/verify-contact"
        {
            match mfa::pending_session_target(&state, s).await {
                Ok(Some(challenge)) => {
                    let target = account_return_to(req.method(), req.uri(), req.headers());
                    return mfa::redirect_to(challenge, &target).into_response();
                }
                Ok(None) => {}
                Err(response) => return *response,
            }
        }
        if let Some(target) = &reauth_target
            && !sec::RecentAuthPolicy::from(&state.config.sso)
                .allows_sensitive(s, time::OffsetDateTime::now_utc())
        {
            return mfa::redirect_to("/account/reauth", target).into_response();
        }
    }
    if req.method() == Method::GET {
        req.extensions_mut()
            .insert(super::session::BrowserAccount(account));
    }
    let mut response = next.run(req).await;
    if let Some(target) = reauth_target
        && response
            .extensions()
            .get::<ReauthenticationRequired>()
            .is_some()
    {
        response = mfa::redirect_to("/account/reauth", &target).into_response();
    }
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

pub(super) fn account_return_to(method: &Method, uri: &Uri, headers: &HeaderMap) -> String {
    if method != Method::POST {
        return uri.to_string();
    }
    // A mutation cannot be resumed through a GET after login or MFA.
    let path = uri.path();
    let fallback = reauth_return_to(path).unwrap_or_else(|| {
        if path.starts_with("/account/enrollments/") || path.starts_with("/account/invitations/") {
            "/account/requests"
        } else {
            path.match_indices('/')
                .nth(2)
                .map_or(path, |(index, _)| &path[..index])
        }
    });
    return_to(headers, fallback)
}

pub(super) fn return_to(headers: &HeaderMap, fallback: &str) -> String {
    let area = fallback.split('/').nth(1).unwrap_or_default();
    headers
        .get("x-pero-return-to")
        .and_then(|value| value.to_str().ok())
        .map(|value| pero_utils::redirect::safe_site_redirect(value, fallback))
        .filter(|value| {
            let path = value.split('?').next().unwrap_or_default();
            path.split('/').nth(1) == Some(area)
                && !matches!(path, "/account/login" | "/account/reauth")
        })
        .unwrap_or_else(|| fallback.to_owned())
}

pub(super) fn reauth_return_to(path: &str) -> Option<&str> {
    match path {
        "/account/change-password" | "/account/tenants" => Some(path),
        "/account/profile/change-email" | "/account/profile/change-phone" => {
            Some("/account/profile")
        }
        "/account/passkeys" | "/account/close" => Some("/account/security"),
        _ if path.starts_with("/account/applications/") && path.ends_with("/mfa") => {
            Some("/account/applications")
        }
        _ if path.starts_with("/account/tenants/") => {
            path.match_indices('/').nth(3).map(|(i, _)| &path[..i])
        }
        _ if path.starts_with("/account/identities/") => Some("/account/identities"),
        _ if path.starts_with("/dashboard/") => Some("/dashboard"),
        _ => None,
    }
}

use crate::{
    db::{
        entity::{authorization_requests, oauth_clients, users},
        enums::UserStatus,
    },
    service::{admission::access::FirstLogin, oauth2::oauth::OAuthError},
    state::{app::AppState, session::SsoSession},
    web::{
        security::AuthReqCookieValue,
        session::extract_session,
        sso::dto::{ConsentForm, ConsentView},
    },
};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use sea_orm::EntityTrait;

struct ConsentContext {
    request: authorization_requests::Model,
    client: oauth_clients::Model,
    app_name: String,
    first: Option<FirstLogin>,
}

/// Verify the signed request against the session and current client policy.
async fn resolve_consent_context(
    state: &AppState,
    jar: &CookieJar,
    session: &SsoSession,
    request_token: &str,
) -> Result<ConsentContext, Box<Response>> {
    let invalid_request =
        || Box::new(Redirect::to("/sso/error?code=invalid_request").into_response());
    let cookie_value = state
        .cookie_factory()
        .decode_auth_request(request_token)
        .map_err(|_| invalid_request())?;

    if cookie_value.user_id != session.user_id || cookie_value.session_id != session.id {
        return Err(invalid_request());
    }

    let auth_request = authorization_requests::Entity::find_by_id(cookie_value.auth_request_id)
        .one(&state.db)
        .await
        .map_err(crate::web::util::dependency_error)?
        .ok_or_else(invalid_request)?;

    if auth_request.completed_at.is_some()
        || auth_request.expires_at <= time::OffsetDateTime::now_utc()
    {
        return Err(invalid_request());
    }

    validate_consent_context(
        state,
        jar,
        session,
        request_token,
        auth_request,
        cookie_value.first,
    )
    .await
}

async fn validate_consent_context(
    state: &AppState,
    jar: &CookieJar,
    session: &SsoSession,
    request_token: &str,
    auth_request: authorization_requests::Model,
    first: Option<FirstLogin>,
) -> Result<ConsentContext, Box<Response>> {
    let (client, app) = state
        .oauth_service()
        .validate_pending_authorization(&auth_request)
        .await
        .map_err(|error| match error {
            OAuthError::Internal(error) => Box::new(crate::web::util::dependency_error(error)),
            _ => Box::new(Redirect::to("/sso/error?code=invalid_request").into_response()),
        })?;
    if crate::service::oauth2::oauth::request_requires_login(&auth_request, session) {
        return Err(Box::new(
            (
                clear_matching_request_cookie(state, jar.clone(), request_token),
                crate::web::oauth2::authorize::login_required(&auth_request).into_response(),
            )
                .into_response(),
        ));
    }

    Ok(ConsentContext {
        request: auth_request,
        client,
        app_name: app.name,
        first,
    })
}

fn clear_matching_request_cookie(state: &AppState, jar: CookieJar, token: &str) -> CookieJar {
    let cookies = state.cookie_factory();
    let name = cookies.auth_req_cookie_name();
    // Another tab may have started a newer authorization.
    if jar.get(&name).is_some_and(|cookie| cookie.value() == token) {
        jar.add(cookies.clear_cookie(&name))
    } else {
        jar
    }
}

#[derive(Default, serde::Deserialize)]
pub struct ConsentQuery {
    diagnostic: Option<uuid::Uuid>,
}

/// EP-10: GET /sso/consent
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ConsentQuery>,
) -> Response {
    let session = match extract_session(&state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return Redirect::to("/sso/login").into_response(),
        Err(status) => return status.into_response(),
    };

    let cookies = state.cookie_factory();
    let (request_token, context) = if let Some(id) = query.diagnostic {
        // Never fall back to another tab's ordinary consent on an expired ticket.
        let request = match crate::service::applications::integration::authorization_request(
            &state, &session, id,
        )
        .await
        {
            Ok(request) => request,
            Err(crate::service::ManagementError::Invalid("integration_test_expired")) => {
                return Redirect::to("/dashboard/apps").into_response();
            }
            Err(error) => return crate::web::util::management_response(Err(error)),
        };
        let token = match cookies.encode_auth_request(&AuthReqCookieValue {
            first: None,
            auth_request_id: request.id,
            user_id: session.user_id,
            session_id: session.id,
        }) {
            Ok(token) => token,
            Err(error) => return crate::web::util::dependency_error(error),
        };
        let context = validate_consent_context(&state, &jar, &session, &token, request, None).await;
        (token, context)
    } else {
        let Some(cookie) = jar.get(&cookies.auth_req_cookie_name()) else {
            return Redirect::to("/sso/error?code=missing_request").into_response();
        };
        let token = cookie.value().to_owned();
        let context = resolve_consent_context(&state, &jar, &session, &token).await;
        (token, context)
    };
    let ConsentContext {
        request,
        client,
        app_name,
        first,
    } = match context {
        Ok(context) => context,
        Err(r) => return *r,
    };

    let user = match users::Entity::find_by_id(session.user_id)
        .one(&state.db)
        .await
    {
        Ok(Some(u)) if u.status == UserStatus::Active && u.deleted_at.is_none() => u,
        Ok(_) => return Redirect::to("/sso/login").into_response(),
        Err(error) => return crate::web::util::dependency_error(error),
    };

    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);

    let session_takeover = match crate::service::oauth2::app_session::needs_confirmation(
        &state.db,
        session.user_id,
        request.app_id,
        session.id,
        state.config.sso.session_idle_ttl_seconds,
    )
    .await
    {
        Ok(value) => value,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    let tpl = ConsentView {
        diagnostic: request.diagnostic_session_id.is_some(),
        app_name,
        first_login: first.is_some(),
        session_takeover,
        csrf_token,
        request_token,
        client_name: client.name.unwrap_or(client.identifier),
        scopes: request.scopes,
        user_name: user.nickname.unwrap_or(user.username),
    };

    (jar, pero_api_axum::form::view("ConsentView", tpl)).into_response()
}

/// EP-11: POST /sso/consent
///
/// action=deny → 标记完成 → redirect_uri?error=access_denied
/// action=allow → 事务：INSERT auth_code + UPSERT consent + UPDATE auth_request → redirect_uri?code=xxx
/// 其他 action → 拒绝
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::Form(form): axum::Form<ConsentForm>,
) -> Response {
    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return Redirect::to("/sso/error?code=invalid_csrf").into_response();
    }

    let session = match extract_session(&state, &jar).await {
        Ok(Some(s)) => s,
        Ok(None) => return Redirect::to("/sso/login").into_response(),
        Err(status) => return status.into_response(),
    };

    let ConsentContext { request, first, .. } =
        match resolve_consent_context(&state, &jar, &session, &form.request_token).await {
            Ok(context) => context,
            Err(r) => return *r,
        };

    let jar = clear_matching_request_cookie(&state, jar, &form.request_token);

    let oauth = state.oauth_service();
    use crate::service::monitor::{Outcome, Stage};
    if form.action == "deny" {
        match oauth.deny_authorization_request(&request, &session).await {
            Ok(()) => state
                .monitor
                .record(Stage::Authorization, Outcome::Cancelled),
            Err(OAuthError::Internal(error)) => {
                state
                    .monitor
                    .record(Stage::Authorization, Outcome::Dependency);
                return crate::web::util::dependency_error(error);
            }
            Err(_) => return Redirect::to("/sso/error?code=invalid_request").into_response(),
        }
        let url = pero_utils::oauth::url::build_error_redirect_url(
            &request.redirect_uri,
            "access_denied",
            None,
            request.client_state.as_deref(),
        );
        return (jar, Redirect::to(&url)).into_response();
    }

    // A normal consent is not permission to evict another device.
    if !matches!(form.action.as_str(), "allow" | "allow_takeover") {
        return Redirect::to("/sso/error?code=invalid_action").into_response();
    }

    let issued = oauth
        .issue_confirmed_code(
            request.id,
            &session,
            true,
            form.action == "allow_takeover",
            first,
        )
        .await;
    state.monitor.authorization(&issued);
    let raw_code = match issued {
        Ok(code) => code,
        Err(OAuthError::LoginRequired) => {
            return (
                jar,
                crate::web::oauth2::authorize::login_required(&request).into_response(),
            )
                .into_response();
        }
        Err(OAuthError::InteractionRequired) => {
            // A quota change while the page was open requires another explicit confirmation.
            return crate::web::oauth2::authorize::resolve_pending_authorization(
                &state, &jar, &request,
            )
            .await
            .into_response();
        }
        Err(OAuthError::Internal(e)) if request.diagnostic_session_id.is_some() => {
            return crate::web::util::dependency_error(e);
        }
        Err(OAuthError::AccessDenied) if request.diagnostic_session_id == Some(session.id) => {
            let url = format!(
                "/dashboard/apps/{}/integration?client={}&test_error=expired",
                request.app_id, request.client_id
            );
            return (jar, Redirect::to(&url)).into_response();
        }
        Err(OAuthError::Internal(e)) => {
            tracing::error!("Auth code issue error: {e}");
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(_) => {
            return Redirect::to("/sso/error?code=invalid_request").into_response();
        }
    };

    let redirect = pero_utils::oauth::url::build_code_redirect_url(
        &request.redirect_uri,
        &raw_code,
        request.client_state.as_deref(),
    );
    (jar, Redirect::to(&redirect)).into_response()
}

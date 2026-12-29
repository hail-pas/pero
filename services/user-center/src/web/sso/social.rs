use crate::service::monitor::{Outcome, Stage};
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use pero_api_axum::extractor::ClientIp;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::db::enums::UserStatus;
use crate::service::login::LoginService;
use crate::service::social::{
    IdentityResolution, LoginFlow, LoginPurpose, SocialLinkError, SocialLoginError,
};
use crate::state::app::AppState;
use crate::web::account::mfa;
use crate::web::login_flow::{LoginFormError, verify_password_for_user};
use crate::web::security::SOCIAL_LINK_COOKIE;
use crate::web::sso::dto::{SocialLinkForm, SocialLinkView};

use super::login::{
    PendingLogin, authorization_login_url, changed_authorization, pending_authorization,
};

const LINK_PATH: &str = "/sso/social/link";

#[derive(serde::Serialize, serde::Deserialize)]
struct SocialLinkContinuation {
    social_link_nonce: String,
}

fn link_signing_key(state: &AppState) -> &[u8] {
    state
        .config
        .sso
        .cookie_signing_secret
        .expose_secret()
        .as_bytes()
}

fn read_link_cookie(state: &AppState, jar: &CookieJar) -> Option<(String, bool)> {
    let value = jar.get(SOCIAL_LINK_COOKIE)?.value();
    Some(
        match pero_utils::crypto::decode_signed_json::<SocialLinkContinuation>(
            value,
            link_signing_key(state),
        ) {
            Ok(continuation) => (continuation.social_link_nonce, true),
            Err(_) => (value.to_owned(), false),
        },
    )
}

#[derive(serde::Deserialize)]
pub struct LoginQuery {
    #[serde(default)]
    pub redirect: String,
    #[serde(default)]
    pub existing: bool,
    pub flow: Option<String>,
    pub mfa_recovery: Option<String>,
    pub auth_request_id: Option<Uuid>,
}

fn registration_target(redirect: &str) -> (&str, bool) {
    redirect
        .strip_suffix("?existing=1")
        .or_else(|| redirect.strip_suffix("&existing=1"))
        .filter(|target| *target == "/sso/register" || target.starts_with("/sso/register?"))
        .map_or((redirect, false), |target| (target, true))
}

fn retry_login(jar: CookieJar, mut target: String, code: &str) -> Response {
    pero_utils::encode::append_query_param(&mut target, "error", code);
    (jar, Redirect::to(&target)).into_response()
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    source: ClientIp,
    Path(provider_code): Path<String>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let mut redirect =
        pero_utils::redirect::safe_site_redirect(&query.redirect, "/account/profile");
    let registration = redirect.split('?').next() == Some("/sso/register");
    if registration {
        if !super::register::flow_matches(&state, &jar, query.flow.as_deref()) {
            return social_error(jar, true, "enrollment_flow_changed");
        }
        redirect = "/sso/register".to_owned();
        pero_utils::encode::append_query_param(
            &mut redirect,
            "flow",
            query.flow.as_deref().unwrap_or_default(),
        );
        if query.existing {
            pero_utils::encode::append_query_param(&mut redirect, "existing", "1");
        }
    }
    let mfa_recovery =
        query.mfa_recovery.as_deref() == Some("1") && mfa::is_mfa_destination(&redirect);
    if let Err(status) = crate::web::login_flow::check_login_start_rate_limit(&state, source).await
    {
        if registration || mfa_recovery {
            let code = if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
                "rate_limited"
            } else {
                "service_unavailable"
            };
            return if mfa_recovery {
                retry_login(jar, mfa::recovery_login_url(&redirect), code)
            } else {
                social_error(jar, registration, code)
            };
        }
        return status.into_response();
    }
    let svc = state.social_service();

    let (auth_request, select_account) = if registration {
        match super::register::registration_request(&state, &jar).await {
            Ok(Some(request)) => (Some(request), false),
            Ok(None)
                if !super::register::has_registration(&state, &jar)
                    && super::register::request_context_client(&state, &jar).is_some() =>
            {
                return Redirect::to("/sso/register").into_response();
            }
            Ok(None) => (None, false),
            Err(error) => return super::register::social_failure(jar, error),
        }
    } else if query.redirect.is_empty() {
        match pending_authorization(&state, jar.clone()).await {
            Ok((_, Some(pending))) if query.auth_request_id == Some(pending.request.id) => {
                (Some(pending.request), pending.select_account)
            }
            Ok((_, None)) if query.auth_request_id.is_none() => (None, false),
            Ok((jar, _)) => return changed_authorization(jar),
            Err(error) => {
                tracing::error!(%error, "Pending authorization lookup failed");
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    } else {
        (None, false)
    };
    let login_error = |jar, code| {
        if mfa_recovery {
            retry_login(jar, mfa::recovery_login_url(&redirect), code)
        } else if let Some(request) = auth_request.as_ref().filter(|_| !registration) {
            retry_login(jar, authorization_login_url(request.id), code)
        } else {
            social_error(jar, registration, code)
        }
    };
    let recovery_session = if mfa_recovery {
        match crate::web::session::extract_browser_session(&state, &jar).await {
            Ok(Some(session)) => Some(session),
            Ok(None) => return mfa::redirect_to("/account/login", &redirect).into_response(),
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };
    let provider = if let Some(session) = &recovery_session {
        use crate::db::entity::identity_providers;
        match crate::service::provider::bound_oidc(session.user_id)
            .filter(identity_providers::Column::Code.eq(&provider_code))
            .one(&state.db)
            .await
        {
            Ok(Some(provider)) => provider,
            Ok(None) => return login_error(jar, "unknown_provider"),
            Err(error) => return crate::web::util::dependency_error(error),
        }
    } else {
        match svc.find_provider_by_code(&provider_code).await {
            Ok(provider) => provider,
            Err(SocialLoginError::Internal(error)) => {
                return crate::web::util::dependency_error(error);
            }
            Err(_) => return login_error(jar, "unknown_provider"),
        }
    };
    let flow = match auth_request.as_ref() {
        Some(request) => LoginFlow::Authorize {
            request,
            select_account,
        },
        None => match recovery_session {
            Some(session) => LoginFlow::MfaRecovery {
                session_id: session.id,
            },
            None => LoginFlow::Login,
        },
    };
    let prepared = match svc.prepare_login_state(&provider, &redirect, flow).await {
        Ok(p) => p,
        Err(SocialLoginError::ProviderMisconfigured) => {
            return login_error(jar, "provider_misconfigured");
        }
        Err(SocialLoginError::Internal(error)) => return crate::web::util::dependency_error(error),
        Err(_) => return login_error(jar, "internal_error"),
    };

    let cookies = state.cookie_factory();
    let social_state_cookie = cookies.build_short_lived_cookie(
        &cookies.social_state_cookie_name(),
        &prepared.state_hash,
        prepared.ttl_seconds,
    );

    (
        jar.add(social_state_cookie),
        Redirect::to(&prepared.authorize_url),
    )
        .into_response()
}

fn provider_outcome(error: &str) -> Outcome {
    match error {
        "access_denied" => Outcome::Cancelled,
        "server_error" | "temporarily_unavailable" => Outcome::Dependency,
        "invalid_scope" | "unauthorized_client" => Outcome::Restricted,
        "login_required" | "interaction_required" | "consent_required" | "invalid_request" => {
            Outcome::Rejected
        }
        _ => Outcome::Unknown,
    }
}

// The upstream adapters return strings. Match only their fixed identity
// validation failures; transport errors must not look like bad credentials.
fn userinfo_outcome(error: &str) -> Outcome {
    match error {
        "upstream subject mismatch" | "wechat userinfo subject mismatch" => Outcome::Rejected,
        _ => Outcome::Dependency,
    }
}

pub async fn callback(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    Path(provider_code): Path<String>,
    headers: axum::http::HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let state_token = match &params.state {
        Some(s) => s.clone(),
        None => return Redirect::to("/sso/error?code=invalid_state").into_response(),
    };

    let state_hash = pero_utils::crypto::sha256_hex(&state_token);

    let cookies = state.cookie_factory();
    let ss_cookie_name = cookies.social_state_cookie_name();
    let cookie_hash = jar.get(&ss_cookie_name).map(|c| c.value().to_owned());
    match cookie_hash {
        Some(h) if pero_utils::crypto::constant_time_eq(h.as_bytes(), state_hash.as_bytes()) => {}
        _ => return Redirect::to("/sso/error?code=invalid_state").into_response(),
    }
    let jar = jar.remove(cookies.clear_cookie(&ss_cookie_name));

    let svc = state.social_service();

    let cb_state = match svc
        .validate_callback_state(&state_hash, &provider_code)
        .await
    {
        Ok(s) => s,
        Err(SocialLoginError::Internal(error)) => {
            return (jar, crate::web::util::dependency_error(error)).into_response();
        }
        Err(_) => {
            let registration = super::register::has_registration(&state, &jar)
                || super::register::request_context_client(&state, &jar).is_some();
            return social_error(jar, registration, "invalid_state");
        }
    };
    let (registration_redirect, existing_only) =
        registration_target(&cb_state.social_value.redirect);
    let return_to_registration = registration_redirect.split('?').next() == Some("/sso/register");
    let recovery_session = cb_state.social_value.mfa_recovery_session;
    let reauth_session = cb_state.social_value.reauth_session;
    let oauth_login = cb_state.auth_request_id.filter(|_| !return_to_registration);
    let record_failure = |outcome| {
        if cb_state.social_value.account_link.is_none() && !return_to_registration {
            state.monitor.record(Stage::Primary, outcome);
        }
    };
    let callback_error = |jar, code, outcome| {
        record_failure(outcome);
        let retry = if recovery_session.is_some() {
            Some(mfa::recovery_login_url(registration_redirect))
        } else if let Some(request_id) = oauth_login {
            Some(authorization_login_url(request_id))
        } else {
            reauth_session.map(|_| mfa::continuation("/account/reauth", registration_redirect))
        };
        if let Some(retry) = retry {
            retry_login(jar, retry, code)
        } else {
            social_error(jar, return_to_registration, code)
        }
    };
    if let Some(error) = &params.error {
        return callback_error(jar, "provider_error", provider_outcome(error));
    }
    let Some(code) = params.code.as_deref() else {
        return callback_error(jar, "missing_code", Outcome::Rejected);
    };
    let recovery_user = if let Some(id) = recovery_session {
        match crate::web::session::extract_browser_session(&state, &jar).await {
            Ok(Some(session)) if session.id == id => Some(session.user_id),
            Ok(_) => return callback_error(jar, "existing_identity_required", Outcome::Rejected),
            Err(status) => {
                record_failure(Outcome::Dependency);
                return (jar, status).into_response();
            }
        }
    } else {
        None
    };

    let token_result = match svc
        .exchange_code(
            &cb_state.provider,
            code,
            &cb_state.social_value.code_verifier,
        )
        .await
    {
        Ok(t) => t,
        Err(_) => {
            tracing::error!("Upstream token exchange failed");
            return callback_error(jar, "token_exchange_failed", Outcome::Dependency);
        }
    };

    let user_info = match svc
        .fetch_userinfo(
            &cb_state.provider,
            &token_result,
            cb_state.social_value.nonce.as_deref(),
            cb_state.social_value.reauthenticate_after,
        )
        .await
    {
        Ok(u) => u,
        Err(SocialLoginError::Dependency(error)) => {
            tracing::error!(%error, "Upstream signing keys unavailable");
            if return_to_registration
                || recovery_session.is_some()
                || oauth_login.is_some()
                || reauth_session.is_some()
            {
                return callback_error(jar, "service_unavailable", Outcome::Dependency);
            }
            record_failure(Outcome::Dependency);
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Err(SocialLoginError::UserinfoFailed(e)) => {
            tracing::error!("Upstream userinfo request failed");
            return callback_error(jar, "userinfo_failed", userinfo_outcome(&e));
        }
        // At this point TokenExchangeFailed means ID token validation failed.
        Err(SocialLoginError::TokenExchangeFailed(_)) => {
            return callback_error(jar, "userinfo_failed", Outcome::Rejected);
        }
        Err(_) => return callback_error(jar, "userinfo_failed", Outcome::Unknown),
    };

    if let Some(session_id) = reauth_session {
        let session = match crate::web::session::extract_browser_session(&state, &jar).await {
            Ok(Some(s)) if s.id == session_id => s,
            Ok(_) => return callback_error(jar, "unauthorized", Outcome::Rejected),
            Err(e) => {
                record_failure(Outcome::Dependency);
                return (jar, e).into_response();
            }
        };
        let token = match crate::service::mfa::record_oidc_reauthentication(
            &state,
            &session,
            cb_state.provider.provider.id,
            &user_info.sub,
            user_info.authenticated_at,
        )
        .await
        {
            Ok((token, _)) => token,
            Err(error @ crate::service::ManagementError::Invalid(code)) => {
                return callback_error(jar, code, Outcome::management(&error));
            }
            Err(error) => {
                tracing::error!(%error, "OIDC reauthentication unavailable");
                return callback_error(jar, "service_unavailable", Outcome::Dependency);
            }
        };
        state.monitor.record(Stage::Primary, Outcome::Success);
        return (
            jar.add(cookies.build_session_cookie(&token)),
            mfa::redirect_to("/account/reauth", &cb_state.social_value.redirect),
        )
            .into_response();
    }

    if let Some((user_id, session_id)) = cb_state.social_value.account_link {
        let session = match crate::web::session::extract_session(&state, &jar).await {
            Ok(Some(session)) if session.user_id == user_id && session.id == session_id => session,
            Ok(_) => {
                return Redirect::to("/account/login?redirect=%2Faccount%2Fidentities")
                    .into_response();
            }
            Err(status) => return status.into_response(),
        };
        let result = svc
            .bind_social_identity(&session, cb_state.provider.provider.id, &user_info)
            .await;
        let target = match result {
            Ok(_) => "/account/identities",
            Err(SocialLinkError::ReauthenticationRequired) => {
                return (
                    jar,
                    Redirect::to("/account/reauth?redirect=%2Faccount%2Fidentities"),
                )
                    .into_response();
            }
            Err(SocialLinkError::InvalidSession) => {
                "/account/login?redirect=%2Faccount%2Fidentities"
            }
            Err(SocialLinkError::ProviderAlreadyLinked) => {
                "/account/identities?error=provider_already_linked"
            }
            Err(SocialLinkError::IdentityTaken) => {
                "/account/identities?error=social_identity_taken"
            }
            Err(SocialLinkError::Internal(error)) => {
                return crate::web::util::dependency_error(error);
            }
        };
        return (jar, Redirect::to(target)).into_response();
    }

    let pending = match validate_login_context(
        &state,
        &jar,
        &cb_state.social_value.redirect,
        cb_state.auth_request_id,
    )
    .await
    {
        Ok(request) => request,
        Err(response) => return *response,
    };
    let expected_user = recovery_user.or_else(|| pending.as_ref()?.expected_user);
    let request = pending.as_ref().map(|pending| &pending.request);
    let authenticated_at = user_info.authenticated_at;
    let resolution = match svc
        .resolve_identity(
            &cb_state.provider,
            &user_info,
            cb_state.auth_request_id,
            &cb_state.social_value.redirect,
            if let Some(user) = expected_user {
                LoginPurpose::BoundAccount(user)
            } else if existing_only {
                LoginPurpose::ExistingAccount
            } else if return_to_registration {
                LoginPurpose::Registration
            } else {
                LoginPurpose::Login
            },
        )
        .await
    {
        Ok(r) => r,
        Err(SocialLoginError::Internal(error)) => {
            record_failure(Outcome::Dependency);
            return (jar, crate::web::util::dependency_error(error)).into_response();
        }
        Err(SocialLoginError::IdentityUnavailable) => {
            return callback_error(jar, "identity_error", Outcome::Restricted);
        }
        Err(_) => return callback_error(jar, "identity_error", Outcome::Unknown),
    };

    match resolution {
        IdentityResolution::Resolved {
            user_id,
            identity_id,
        } => {
            finish_social_login(
                &state,
                jar,
                user_id,
                identity_id,
                cb_state.provider.provider.id,
                &SocialLoginContext {
                    redirect: cb_state.social_value.redirect,
                    request,
                    ip,
                    authenticated_at,
                    user_agent: crate::web::util::user_agent(&headers),
                },
            )
            .await
        }
        IdentityResolution::AlreadyBound => social_error(jar, true, "social_identity_taken"),
        IdentityResolution::NeedsAccountLink { nonce } => {
            // Continue the verified callback only in the initiating browser.
            let cookie = cookies.build_short_lived_cookie(
                SOCIAL_LINK_COOKIE,
                &nonce,
                state.config.oauth2.authorization_request_ttl_seconds,
            );
            (jar.add(cookie), Redirect::to(LINK_PATH)).into_response()
        }
        IdentityResolution::NeedsRegistration => {
            if expected_user.is_some() {
                return callback_error(jar, "existing_identity_required", Outcome::Rejected);
            }
            if existing_only {
                return social_error(jar, true, "existing_identity_required");
            }
            // Only callbacks started for a specific enrollment or invitation
            // may reuse its cookies. A normal login starts a new enrollment.
            let jar = if !return_to_registration {
                let jar = super::register::clear_flow(jar);
                if let Some(request) = request {
                    match super::register::application_context_cookie(&state, request).await {
                        Ok(cookie) => jar.add(cookie),
                        Err(crate::service::ManagementError::Invalid(code)) => {
                            return social_error(jar, true, code);
                        }
                        Err(e) => return crate::web::util::management_response(Err(e)),
                    }
                } else {
                    jar
                }
            } else {
                jar
            };
            super::register::social(
                &state,
                jar,
                cb_state.provider.provider.id,
                user_info,
                request,
            )
            .await
        }
    }
}

pub async fn link_get(State(state): State<AppState>, jar: CookieJar) -> Response {
    render_social_link(&state, jar, "").await
}

pub async fn link_post(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    headers: axum::http::HeaderMap,
    Form(form): Form<SocialLinkForm>,
) -> Response {
    let Some((nonce, password_verified)) = read_link_cookie(&state, &jar) else {
        return Redirect::to(&login_error_url("social_link_expired")).into_response();
    };
    if !pero_utils::crypto::constant_time_eq(nonce.as_bytes(), form.nonce.as_bytes()) {
        return Redirect::to(&login_error_url("social_link_expired")).into_response();
    }
    let svc = state.social_service();

    let link = match svc.load_social_link(&form.nonce).await {
        Ok(Some(v)) => v,
        Ok(None) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
        Err(SocialLoginError::Internal(e)) => {
            tracing::error!("Load social link: {e}");
            return Redirect::to("/sso/error?code=internal_error").into_response();
        }
        Err(_) => return Redirect::to("/sso/error?code=internal_error").into_response(),
    };

    if !state.web_security().verify_csrf(&jar, &form.csrf_token) {
        return render_social_link(&state, jar, "invalid_csrf").await;
    }

    let user_id = match Uuid::parse_str(&link.user_id) {
        Ok(id) => id,
        Err(_) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
    };
    let provider_id = match Uuid::parse_str(&link.provider_id) {
        Ok(id) => id,
        Err(_) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
    };
    let auth_request_id = match link.auth_request_id.as_deref() {
        Some(raw) => match Uuid::parse_str(raw) {
            Ok(id) => Some(id),
            Err(_) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
        },
        None => None,
    };

    let pending = match validate_login_context(&state, &jar, &link.redirect, auth_request_id).await
    {
        Ok(pending)
            if pending
                .as_ref()
                .is_none_or(|pending| pending.expected_user.is_none()) =>
        {
            pending
        }
        Ok(_) => {
            return Redirect::to(&login_error_url("existing_identity_required")).into_response();
        }
        Err(response) => return *response,
    };
    let request = pending.as_ref().map(|pending| &pending.request);

    let user_agent = crate::web::util::user_agent(&headers);
    let result = if form.password.is_empty() {
        if !password_verified {
            return render_social_link(&state, jar, "invalid_credentials").await;
        }
        let session = match link_session(&state, &jar, user_id).await {
            Ok(Some(session)) => session,
            Ok(None) => {
                return render_social_link(&state, jar, "invalid_credentials").await;
            }
            Err(status) => return status.into_response(),
        };
        let Some(cookie) = jar.get(state.cookie_factory().session_cookie_name()) else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        svc.confirm_social_link(&session, provider_id, &link)
            .await
            .map(|_| cookie.value().to_owned())
    } else {
        let user = match crate::db::entity::users::Entity::find_by_id(user_id)
            .one(&state.db)
            .await
        {
            Ok(Some(u)) if u.deleted_at.is_none() && u.status == UserStatus::Active => u,
            Ok(_) => return render_social_link(&state, jar, "user_not_found").await,
            Err(e) => {
                tracing::error!("Find social link user: {e}");
                return render_social_link(&state, jar, "internal_error").await;
            }
        };
        let password_identity =
            match verify_password_for_user(&state, ip, &user, &form.password).await {
                Ok(identity) => identity,
                Err(LoginFormError::ServiceUnavailable) => {
                    tracing::error!("Social account link password dependency unavailable");
                    return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                Err(LoginFormError::Internal) => {
                    tracing::error!("Social account link password verification failed internally");
                    return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                Err(error) => {
                    let key = error.message_key().unwrap_or("invalid_credentials");
                    return render_social_link(&state, jar, key).await;
                }
            };
        let result = svc
            .link_social_identity(&password_identity, provider_id, &link)
            .await;
        match result {
            Ok(_) | Err(SocialLinkError::ReauthenticationRequired) => {
                // Keep the local identity and authentication time proved by the password.
                let (token, _) = match state
                    .session_service()
                    .create_verified_password(&password_identity, ip, user_agent)
                    .await
                {
                    Ok(session) => session,
                    Err(error) => return crate::web::util::dependency_error(error),
                };
                if result.is_err() {
                    let continuation = SocialLinkContinuation {
                        social_link_nonce: nonce,
                    };
                    let value = match pero_utils::crypto::encode_signed_json(
                        &continuation,
                        link_signing_key(&state),
                    ) {
                        Ok(value) => value,
                        Err(error) => return crate::web::util::dependency_error(error),
                    };
                    let jar = jar.add(state.cookie_factory().build_short_lived_cookie(
                        SOCIAL_LINK_COOKIE,
                        &value,
                        state.config.oauth2.authorization_request_ttl_seconds,
                    ));
                    let target = mfa::continuation("/account/reauth", LINK_PATH);
                    return crate::web::login_flow::finish_login(&state, jar, &token, &target)
                        .await;
                }
                Ok(token)
            }
            Err(error) => Err(error),
        }
    };

    let token = match result {
        Ok(token) => token,
        Err(SocialLinkError::ReauthenticationRequired) => {
            return mfa::redirect_to("/account/reauth", LINK_PATH).into_response();
        }
        Err(SocialLinkError::InvalidSession) => {
            return render_social_link(&state, jar, "unauthorized").await;
        }
        Err(SocialLinkError::ProviderAlreadyLinked) => {
            return render_social_link(&state, jar, "provider_already_linked").await;
        }
        Err(SocialLinkError::IdentityTaken) => {
            return render_social_link(&state, jar, "social_identity_taken").await;
        }
        Err(SocialLinkError::Internal(e)) => {
            tracing::error!("Link social identity: {e}");
            return render_social_link(&state, jar, "internal_error").await;
        }
    };

    svc.delete_social_link_cache(&form.nonce).await;
    let jar = jar.remove(state.cookie_factory().clear_cookie(SOCIAL_LINK_COOKIE));
    resume_social_login(&state, jar, &token, &link.redirect, request).await
}

#[derive(Debug, serde::Deserialize)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

async fn validate_login_context(
    state: &AppState,
    jar: &CookieJar,
    redirect: &str,
    auth_request_id: Option<Uuid>,
) -> Result<Option<PendingLogin>, Box<Response>> {
    let (redirect, _) = registration_target(redirect);
    let registration = redirect.split('?').next() == Some("/sso/register");
    let flow_matches = !registration
        || super::register::flow_matches(state, jar, redirect.strip_prefix("/sso/register?flow="));
    if flow_matches {
        if let Some(id) = auth_request_id {
            let (_, pending) = pending_authorization(state, jar.clone())
                .await
                .map_err(|e| Box::new(crate::web::util::management_response(Err(e))))?;
            if let Some(pending) = pending.filter(|pending| {
                pending.request.id == id && (!registration || pending.expected_user.is_none())
            }) {
                return Ok(Some(pending));
            }
        } else {
            return Ok(None);
        }
    }
    Err(Box::new(if registration {
        social_error(jar.clone(), true, "enrollment_unavailable")
    } else {
        changed_authorization(jar.clone())
    }))
}

pub(super) fn social_error(jar: CookieJar, registration: bool, code: &str) -> Response {
    let mut target = if registration {
        "/sso/register"
    } else {
        "/sso/error"
    }
    .to_owned();
    let key = if registration { "error" } else { "code" };
    pero_utils::encode::append_query_param(&mut target, key, code);
    (jar, Redirect::to(&target)).into_response()
}

struct SocialLoginContext<'a> {
    redirect: String,
    request: Option<&'a crate::db::entity::authorization_requests::Model>,
    ip: Option<ipnetwork::IpNetwork>,
    authenticated_at: Option<time::OffsetDateTime>,
    user_agent: Option<String>,
}

async fn finish_social_login(
    state: &AppState,
    jar: CookieJar,
    user_id: Uuid,
    identity_id: Uuid,
    provider_id: Uuid,
    ctx: &SocialLoginContext<'_>,
) -> Response {
    let session_svc = state.session_service();
    let registration = ctx.redirect.split('?').next() == Some("/sso/register");
    let (token, _) = match session_svc
        .create_social(
            user_id,
            identity_id,
            provider_id,
            ctx.ip,
            ctx.authenticated_at,
            ctx.user_agent.clone(),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            if !registration {
                state.monitor.record(Stage::Primary, Outcome::Dependency);
            }
            tracing::error!("Session: {e}");
            return social_error(jar, registration, "internal_error");
        }
    };

    if !registration {
        state.monitor.record(Stage::Primary, Outcome::Success);
    }
    resume_social_login(state, jar, &token, &ctx.redirect, ctx.request).await
}

async fn resume_social_login(
    state: &AppState,
    jar: CookieJar,
    token: &str,
    redirect: &str,
    request: Option<&crate::db::entity::authorization_requests::Model>,
) -> Response {
    let redirect_target = if redirect.split('?').next() == Some("/sso/register") {
        "/sso/register".to_owned()
    } else if let Some(request) = request {
        match crate::web::login_flow::authorization_resume_target(
            state,
            request,
            None,
            Some(crate::web::login_flow::ContinuationSession::token(token)),
        ) {
            Ok(target) => target,
            Err(error) => return crate::web::util::dependency_error(error),
        }
    } else {
        crate::web::util::safe_redirect(redirect)
    };
    crate::web::login_flow::finish_login(state, jar, token, &redirect_target).await
}

async fn link_session(
    state: &AppState,
    jar: &CookieJar,
    user_id: Uuid,
) -> Result<Option<crate::db::entity::sso_sessions::Model>, axum::http::StatusCode> {
    let session = crate::web::session::extract_browser_session(state, jar).await?;
    Ok(session.filter(|session| session.user_id == user_id))
}

async fn render_social_link(state: &AppState, jar: CookieJar, error: &str) -> Response {
    let Some((nonce, password_verified)) = read_link_cookie(state, &jar) else {
        return Redirect::to(&login_error_url("social_link_expired")).into_response();
    };
    let svc = state.social_service();

    let link = match svc.load_social_link(&nonce).await {
        Ok(Some(v)) => v,
        Ok(None) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
        Err(SocialLoginError::Internal(e)) => {
            tracing::error!("Load social link: {e}");
            return Redirect::to("/sso/error?code=internal_error").into_response();
        }
        Err(_) => return Redirect::to("/sso/error?code=internal_error").into_response(),
    };

    let user_id = match Uuid::parse_str(&link.user_id) {
        Ok(id) => id,
        Err(_) => return Redirect::to(&login_error_url("social_link_expired")).into_response(),
    };
    let can_confirm = if password_verified {
        match link_session(state, &jar, user_id).await {
            Ok(session) => session.is_some_and(|session| {
                crate::service::security::RecentAuthPolicy::from(&state.config.sso)
                    .allows_sensitive(&session, time::OffsetDateTime::now_utc())
            }),
            Err(status) => return status.into_response(),
        }
    } else {
        false
    };
    let has_password = match LoginService::new(&state.db, &state.cache)
        .find_password_identity(user_id)
        .await
    {
        Ok(identity) => identity
            .is_some_and(|identity| identity.password_hash.is_some_and(|hash| !hash.is_empty())),
        Err(_) => {
            tracing::error!("Social account link password identity lookup unavailable");
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    let tpl = SocialLinkView {
        has_password,
        can_confirm,
        csrf_token,
        nonce,
        provider_name: link.provider_name,
        account_email: link.email.unwrap_or_default(),
        error: error.to_owned(),
    };
    (jar, pero_api_axum::form::view("SocialLinkView", tpl)).into_response()
}

fn login_error_url(error: &str) -> String {
    let mut url = "/sso/login".to_owned();
    pero_utils::encode::append_query_param(&mut url, "error", error);
    url
}

#[test]
fn callback_outcomes_distinguish_validation_from_provider_outages() {
    assert_eq!(provider_outcome("access_denied"), Outcome::Cancelled);
    assert_eq!(provider_outcome("server_error"), Outcome::Dependency);
    assert_eq!(provider_outcome("custom_provider_error"), Outcome::Unknown);
    assert_eq!(userinfo_outcome("connection refused"), Outcome::Dependency);
    assert_eq!(
        userinfo_outcome("missing userinfo subject"),
        Outcome::Dependency
    );
    assert_eq!(
        userinfo_outcome("upstream subject mismatch"),
        Outcome::Rejected
    );
    assert_eq!(
        userinfo_outcome("wechat userinfo subject mismatch"),
        Outcome::Rejected
    );
}

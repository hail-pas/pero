use crate::service::{
    mfa::{self, Action, Change, Primary},
    monitor::{Outcome, Stage},
    passkey,
};
use crate::web::sso::passkey::ChallengeId;
use crate::{
    db::entity::{sso_sessions, users},
    service::{ManagementError, security as sec},
    state::app::AppState,
    web::util,
};
use axum::{
    Form,
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use pero_api_axum::extractor::ClientIp;
use pero_utils::crypto::{decode_signed_json, encode_signed_json};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize)]
pub struct Input {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub redirect: String,
    mfa_challenge: Option<String>,
}

#[derive(Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    redirect: String,
    #[serde(default)]
    error: String,
}

#[derive(Serialize, Deserialize)]
struct MfaChallenge {
    mfa_session_id: uuid::Uuid,
    path: String,
    redirect: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: time::OffsetDateTime,
}

#[derive(Serialize)]
struct MfaVerification {
    token: String,
    mfa_only: bool,
    recovery_requires_login: bool,
}

struct Target<'a> {
    path: &'a str,
    redirect: String,
}

impl<'a> Target<'a> {
    fn new(path: &'a str, redirect: &str) -> Self {
        let redirect = if path == "/account/security" {
            pero_utils::redirect::safe_site_redirect(redirect, path)
        } else {
            util::safe_redirect(redirect)
        };
        Self { path, redirect }
    }

    fn continuation(&self) -> String {
        continuation(self.path, &self.redirect)
    }

    fn is_reauth(&self) -> bool {
        self.path == "/account/reauth"
    }
}

#[derive(Serialize)]
struct CurrentDevice {
    user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    last_seen_at: time::OffsetDateTime,
}

#[derive(Serialize)]
struct SecurityView {
    passkey_enabled: bool,
    passkey_reauth: Option<bool>,
    passkeys: Vec<crate::service::passkey::Summary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_device: Option<CurrentDevice>,
    csrf_token: String,
    layout: super::dto::AccountLayout,
    enabled: bool,
    required: bool,
    pending: bool,
    recovery: bool,
    has_password: bool,
    secret: String,
    qr: String,
    codes: Vec<String>,
    redirect: String,
    error: String,
    providers: Vec<crate::web::sso::dto::SocialProvider>,
    readiness: crate::service::recovery::Readiness,
    #[serde(skip_serializing_if = "Option::is_none")]
    mfa_verification: Option<MfaVerification>,
    reauth_mfa_required: bool,
    oidc_reauth_ready: bool,
}

fn challenge_key(state: &AppState) -> &[u8] {
    state
        .config
        .sso
        .cookie_signing_secret
        .expose_secret()
        .as_bytes()
}

async fn session(
    state: &AppState,
    jar: &CookieJar,
    target: &Target<'_>,
) -> Result<sso_sessions::Model, Box<Response>> {
    crate::web::session::extract_browser_session(state, jar)
        .await
        .map_err(IntoResponse::into_response)?
        .ok_or_else(|| {
            Box::new(redirect_to("/account/login", &target.continuation()).into_response())
        })
}

pub(crate) async fn pending_target(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<&'static str>, Box<Response>> {
    let session = crate::web::session::extract_browser_session(state, jar)
        .await
        .map_err(IntoResponse::into_response)?;
    let Some(session) = session else {
        return Ok(None);
    };
    pending_session_target(state, &session).await
}

pub(in crate::web) async fn pending_session_target(
    state: &AppState,
    session: &sso_sessions::Model,
) -> Result<Option<&'static str>, Box<Response>> {
    if !session.mfa_required || session.mfa_verified_at.is_some() {
        return Ok(None);
    }
    let enrolled = sec::mfa_enabled(&state.db, session.user_id)
        .await
        .map_err(|error| Box::new(util::dependency_error(error)))?;
    Ok(Some(if enrolled {
        "/sso/mfa"
    } else {
        "/account/security"
    }))
}

pub(crate) fn redirect_to(path: &str, return_to: &str) -> Redirect {
    Redirect::to(&continuation(path, return_to))
}

pub(crate) fn continuation(path: &str, return_to: &str) -> String {
    let mut target = path.to_owned();
    pero_utils::encode::append_query_param(&mut target, "redirect", return_to);
    target
}

pub(crate) fn is_mfa_destination(redirect: &str) -> bool {
    redirect.split('?').next() == Some("/sso/mfa")
}

pub(crate) fn recovery_login_url(destination: &str) -> String {
    continuation("/account/login?force=1&mfa_recovery=1", destination)
}

async fn page(
    state: &AppState,
    jar: CookieJar,
    s: &sso_sessions::Model,
    target: Target<'_>,
    submitted_token: Option<&str>,
    codes: Vec<String>,
    error: &str,
) -> Response {
    let user = match users::Entity::find_by_id(s.user_id).one(&state.db).await {
        Ok(Some(u)) => u,
        Ok(None) => return Redirect::to("/account/login").into_response(),
        Err(e) => return util::dependency_error(e),
    };
    let layout = match super::dto::AccountLayout::from_user(&state.db, &user).await {
        Ok(layout) => layout,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    let policy = sec::RecentAuthPolicy::from(&state.config.sso);
    let result = async {
        let now = time::OffsetDateTime::now_utc();
        let setup_session = policy.allows_enrollment(s, now).then_some(s.id);
        let f = sec::enrollment_status(&state.db, s.user_id, setup_session, now).await?;
        let required = sec::role(&state.db, s.user_id).await?.is_some();
        let recovery_codes_remaining = f
            .as_ref()
            .map_or(0, |f| f.recovery_codes_remaining as usize);
        let enabled = f.as_ref().is_some_and(|f| f.enabled);
        let secret = f.and_then(|f| f.pending_secret).unwrap_or_default();
        let qr = if secret.is_empty() {
            String::new()
        } else {
            sec::totp(&secret, &user.username.replace(':', "_"))
                .map_err(|_| sea_orm::DbErr::Custom("TOTP config".into()))?
                .to_qr_base64()
                .map_err(|_| sea_orm::DbErr::Custom("QR generation".into()))?
        };
        Ok::<_, sea_orm::DbErr>((required, recovery_codes_remaining, enabled, secret, qr))
    }
    .await;
    let (required, recovery_codes_remaining, enabled, secret, qr) = match result {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let pending = s.mfa_required && s.mfa_verified_at.is_none();
    let now = time::OffsetDateTime::now_utc();
    let reauth_mfa_required = enabled && !policy.recent_mfa(s, now);
    let mfa_only = if target.is_reauth() {
        s.mfa_required && reauth_mfa_required && policy.recent_primary(s, now)
    } else {
        pending && enabled
    };
    let needs_challenge = mfa_only || (target.is_reauth() && reauth_mfa_required && !pending);
    let mfa_verification =
        if needs_challenge && !s.recovery_pending && error != "mfa_challenge_expired" {
            let token = match submitted_token {
                Some(token) => token.to_owned(),
                None => match encode_signed_json(
                    &MfaChallenge {
                        mfa_session_id: s.id,
                        path: target.path.to_owned(),
                        redirect: target.redirect.clone(),
                        expires_at: now.saturating_add(time::Duration::seconds(
                            state.config.sso.mfa_challenge_ttl_seconds,
                        )),
                    },
                    challenge_key(state),
                ) {
                    Ok(challenge) => challenge,
                    Err(error) => return util::dependency_error(error),
                },
            };
            Some(MfaVerification {
                token,
                mfa_only,
                recovery_requires_login: mfa::recovery_requires_login(s, now),
            })
        } else {
            None
        };
    use crate::db::{
        entity::{identities, identity_providers},
        enums::{IdentityKind, IdentityProviderKind},
    };
    let bound = identities::Entity::find()
        .filter(identities::Column::UserId.eq(s.user_id))
        .filter(identities::Column::UnboundAt.is_null())
        .find_also_related(identity_providers::Entity)
        .all(&state.db)
        .await;
    let bound = match bound {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let has_password = bound.iter().any(|(identity, _)| {
        identity.kind == IdentityKind::Password
            && identity
                .password_hash
                .as_ref()
                .is_some_and(|hash| !hash.is_empty())
    });
    let providers: Vec<_> = bound
        .into_iter()
        .filter(|(identity, _)| identity.kind == IdentityKind::Oauth)
        .filter_map(|(_, provider)| provider)
        .filter(|provider| provider.enabled && provider.kind == IdentityProviderKind::Oidc)
        .map(Into::into)
        .collect();
    let readiness = crate::service::recovery::readiness(
        &state.config,
        &user,
        has_password,
        !providers.is_empty(),
        recovery_codes_remaining,
    );
    let passkeys = if target.path == "/account/security" && !pending && !s.recovery_pending {
        match crate::service::passkey::list(state, user.id).await {
            Ok(keys) => keys,
            Err(e) => return util::dependency_error(e),
        }
    } else {
        vec![]
    };
    let passkey_reauth = if target.is_reauth() && passkey::can_reauthenticate(state, s) {
        match passkey::has_key(state, s.user_id).await {
            Ok(available) => Some(available),
            Err(_) => {
                tracing::error!("Passkey availability lookup failed");
                None
            }
        }
    } else {
        Some(false)
    };
    let oidc_reauth_ready = target.is_reauth() && policy.pending_oidc_proof(s, now).is_some();
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    util::view_response(
        "SecurityView",
        SecurityView {
            passkeys,
            passkey_enabled: state.webauthn.is_some(),
            passkey_reauth,
            current_device: (target.path == "/account/security" && !pending && !s.recovery_pending)
                .then(|| CurrentDevice {
                    user_agent: s.user_agent.clone(),
                    last_seen_at: s.last_seen_at,
                }),
            providers,
            readiness,
            layout,
            csrf_token,
            required,
            has_password,
            enabled,
            secret,
            qr,
            codes,
            pending,
            recovery: s.recovery_pending,
            redirect: target.redirect,
            error: error.into(),
            mfa_verification,
            reauth_mfa_required,
            oidc_reauth_ready,
        },
        jar,
    )
}
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(input): Query<PageQuery>,
    uri: axum::http::Uri,
) -> Response {
    let target = Target::new(uri.path(), &input.redirect);
    let return_to = target.continuation();
    let s = match session(&state, &jar, &target).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if target.is_reauth() {
        let policy = sec::RecentAuthPolicy::from(&state.config.sso);
        let now = time::OffsetDateTime::now_utc();
        if s.recovery_pending {
            return redirect_to("/sso/mfa", &target.redirect).into_response();
        }
        if policy.allows_sensitive(&s, now) {
            return Redirect::to(&target.redirect).into_response();
        }
        if s.mfa_required && s.mfa_verified_at.is_none() {
            match sec::mfa_enabled(&state.db, s.user_id).await {
                // Resume primary reauthentication after finishing the pending login challenge.
                Ok(true) if !policy.recent_primary(&s, now) => {
                    return redirect_to("/sso/mfa", &return_to).into_response();
                }
                Ok(false) if policy.allows_enrollment(&s, now) => {
                    if matches!(
                        target.redirect.split('?').next(),
                        Some("/sso/mfa" | "/account/security")
                    ) {
                        return Redirect::to(&target.redirect).into_response();
                    }
                    return redirect_to("/account/security", &target.redirect).into_response();
                }
                Ok(_) => {}
                Err(e) => return util::dependency_error(e),
            }
        }
    }
    if target.path == "/sso/mfa"
        && !s.recovery_pending
        && (!s.mfa_required || s.mfa_verified_at.is_some())
    {
        return Redirect::to(&target.redirect).into_response();
    }
    let error = match input.error.as_str() {
        error @ ("provider_error"
        | "missing_code"
        | "token_exchange_failed"
        | "userinfo_failed"
        | "service_unavailable"
        | "unauthorized"
        | "provider_misconfigured"
        | "invalid_credentials"
        | "reauth_required")
            if target.is_reauth() =>
        {
            error
        }
        _ => "",
    };
    page(&state, jar, &s, target, None, vec![], error).await
}

fn challenge_expiry(
    state: &AppState,
    token: Option<&str>,
    session_id: uuid::Uuid,
    target: &Target<'_>,
) -> Option<time::OffsetDateTime> {
    token
        .and_then(|token| decode_signed_json::<MfaChallenge>(token, challenge_key(state)).ok())
        .filter(|challenge| {
            challenge.mfa_session_id == session_id
                && challenge.path == target.path
                && challenge.redirect == target.redirect
        })
        .map(|challenge| challenge.expires_at)
}

fn action(
    state: &AppState,
    input: &mut Input,
    session_id: uuid::Uuid,
    target: &Target<'_>,
    ip: Option<ipnetwork::IpNetwork>,
) -> Result<Action, ManagementError> {
    let challenge_expiry =
        || challenge_expiry(state, input.mfa_challenge.as_deref(), session_id, target);
    Ok(match input.action.as_str() {
        "verify" => Action::Verify {
            expires_at: challenge_expiry()
                .ok_or(ManagementError::Invalid("mfa_challenge_expired"))?,
            refresh: target.is_reauth(),
        },
        "recover" => Action::Recover,
        "reauth" if target.is_reauth() => Action::Reauth {
            primary: if input.password.is_empty() {
                Primary::Oidc
            } else {
                Primary::Password {
                    ip,
                    password: std::mem::take(&mut input.password),
                }
            },
            challenge_expires_at: challenge_expiry(),
        },
        "setup" => Action::Setup,
        "enable" => Action::Enable,
        "disable" => Action::Disable,
        "codes" => Action::Codes,
        _ => return Err(ManagementError::Invalid("invalid_request")),
    })
}

pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    uri: axum::http::Uri,
    Form(mut input): Form<Input>,
) -> Response {
    if let Some(r) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return r;
    }
    let target = Target::new(uri.path(), &input.redirect);
    let return_to = target.continuation();
    let s = match session(&state, &jar, &target).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let result = match action(&state, &mut input, s.id, &target, ip) {
        Ok(action) => mfa::change(&state, &s, action, &input.code).await,
        Err(error) => {
            if input.action == "verify" {
                state
                    .monitor
                    .record(Stage::Mfa, Outcome::management(&error));
            }
            Err(error)
        }
    };
    let jar = match result.as_ref().ok().and_then(|r| r.token.as_deref()) {
        Some(token) => jar.add(state.cookie_factory().build_session_cookie(token)),
        None => jar,
    };
    match result {
        Ok(_) if input.action == "recover" && target.is_reauth() => {
            (jar, redirect_to("/sso/mfa", &target.redirect)).into_response()
        }
        Ok(Change {
            codes: Some(codes),
            session_id,
            ..
        }) => {
            let updated = sso_sessions::Entity::find_by_id(session_id)
                .one(&state.db)
                .await;
            match updated {
                Ok(Some(s)) => {
                    let response = page(&state, jar.clone(), &s, target, None, codes, "").await;
                    if response.status().is_success() {
                        response
                    } else {
                        (jar, response).into_response()
                    }
                }
                _ => (jar, util::dependency_error("session reload")).into_response(),
            }
        }
        Ok(Change { codes: None, .. }) => (jar, Redirect::to(&target.redirect)).into_response(),
        Err(ManagementError::Invalid("reauth_required")) if input.action == "verify" => {
            Redirect::to(&return_to).into_response()
        }
        Err(ManagementError::Invalid("reauth_required")) if input.action == "recover" => {
            Redirect::to(&recovery_login_url(&continuation(
                "/sso/mfa",
                &target.redirect,
            )))
            .into_response()
        }
        Err(ManagementError::Invalid(code)) => {
            let token = input
                .mfa_challenge
                .as_deref()
                .filter(|_| matches!(input.action.as_str(), "verify" | "reauth"));
            page(&state, jar, &s, target, token, vec![], code).await
        }
        Err(e) => util::dependency_error(e),
    }
}

#[derive(Deserialize)]
pub struct PasskeyStart {
    csrf_token: String,
    #[serde(default)]
    redirect: String,
    mfa_challenge: Option<String>,
}

#[derive(Deserialize)]
pub struct PasskeyFinish {
    csrf_token: String,
    ceremony_id: String,
    credential: String,
    #[serde(default)]
    code: String,
}

async fn passkey_session(
    state: &AppState,
    jar: &CookieJar,
) -> Result<sso_sessions::Model, Box<Response>> {
    crate::web::session::extract_browser_session(state, jar)
        .await
        .map_err(|status| Box::new(status.into_response()))?
        .ok_or_else(|| {
            Box::new(util::management_response(Err(ManagementError::Invalid(
                "unauthorized",
            ))))
        })
}

pub async fn passkey_start(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(input): Form<PasskeyStart>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return response;
    }
    let session = match passkey_session(&state, &jar).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let target = Target::new("/account/reauth", &input.redirect);
    let expiry = challenge_expiry(&state, input.mfa_challenge.as_deref(), session.id, &target);
    let result = async {
        let (options, proof) =
            passkey::start_reauthentication(&state, &session, target.redirect, expiry).await?;
        let id = ChallengeId(pero_utils::crypto::generate_token());
        state
            .cache
            .set(
                crate::cache::passkey_reauth.key(&id.hash(&input.csrf_token))?,
                &proof,
            )
            .await?;
        Ok(id.response(options))
    }
    .await;
    result.unwrap_or_else(|e| {
        state.monitor.record(
            if matches!(e, ManagementError::Invalid("mfa_challenge_expired")) {
                Stage::Mfa
            } else {
                Stage::Primary
            },
            Outcome::management(&e),
        );
        util::management_response(Err(e))
    })
}

pub async fn passkey_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(input): Form<PasskeyFinish>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return response;
    }
    let session = match passkey_session(&state, &jar).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let result = async {
        let hash = ChallengeId(input.ceremony_id).hash(&input.csrf_token);
        state
            .cache
            .take(crate::cache::passkey_reauth.key(&hash)?)
            .await?
            .ok_or(ManagementError::Invalid("passkey_expired"))
    }
    .await;
    let mut proof = match result {
        Ok(p) => p,
        Err(e) => {
            state
                .monitor
                .record(Stage::Primary, Outcome::management(&e));
            return util::management_response(Err(e));
        }
    };
    let redirect = std::mem::take(&mut proof.redirect);
    let action = Action::Reauth {
        challenge_expires_at: proof.mfa_deadline,
        primary: Primary::Passkey {
            proof: Box::new(proof),
            credential: input.credential,
        },
    };
    match mfa::change(&state, &session, action, &input.code).await {
        Ok(Change {
            token: Some(token), ..
        }) => (
            jar.add(state.cookie_factory().build_session_cookie(&token)),
            Redirect::to(&redirect),
        )
            .into_response(),
        Ok(_) => util::dependency_error("missing session rotation"),
        Err(error) => util::management_response(Err(error)),
    }
}

pub async fn oidc(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::extract::Path(provider): axum::extract::Path<String>,
    Form(input): Form<Input>,
) -> Response {
    if let Some(r) = util::verify_csrf_or_json_error(&jar, &input.csrf_token, &state) {
        return r;
    }
    let target = Target::new("/account/reauth", &input.redirect);
    let s = match session(&state, &jar, &target).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(e) = crate::service::mfa::ensure_oidc_reauthentication_allowed(&state.db, &s).await {
        return util::management_response(Err(e));
    }
    let result = async {
        use crate::db::entity::identity_providers;
        use crate::service::social::LoginFlow;
        let provider = crate::service::provider::bound_oidc(s.user_id)
            .filter(identity_providers::Column::Code.eq(provider))
            .one(&state.db)
            .await?
            .ok_or(ManagementError::Invalid("unknown_provider"))?;
        state
            .social_service()
            .prepare_login_state(
                &provider,
                &target.redirect,
                LoginFlow::Reauthenticate { session_id: s.id },
            )
            .await
            .map_err(|error| match error {
                crate::service::social::SocialLoginError::ProviderMisconfigured => {
                    ManagementError::Invalid("provider_misconfigured")
                }
                _ => ManagementError::Credential(pero_error::AppError::internal(
                    "oidc_state_unavailable",
                    "OIDC state unavailable",
                )),
            })
    }
    .await;
    match result {
        Ok(p) => {
            let c = state.cookie_factory();
            (
                jar.add(c.build_short_lived_cookie(
                    &c.social_state_cookie_name(),
                    &p.state_hash,
                    p.ttl_seconds,
                )),
                Redirect::to(&p.authorize_url),
            )
                .into_response()
        }
        Err(e) => util::management_response(Err(e)),
    }
}

use crate::{
    db::entity::{sso_sessions, users},
    service::{
        ManagementError,
        accounts::recovery,
        authentication::{
            mfa::{self, Action, Change, Primary},
            passkey, security as sec,
        },
        monitor::{Outcome, Stage},
    },
    state::app::AppState,
    web::{navigation::UserLayout, session::BrowserAccount, sso::passkey::ChallengeId, util},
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

    fn oauth_challenge(&self) -> bool {
        self.path == "/sso/mfa"
            && self
                .redirect
                .starts_with("/oauth2/authorize/resume?continuation=")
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
    passkeys: Vec<passkey::Summary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_device: Option<CurrentDevice>,
    csrf_token: String,
    layout: UserLayout,
    enabled: bool,
    required: bool,
    single_super_admin: bool,
    can_replace_authenticator: bool,
    pending: bool,
    recovery: bool,
    has_password: bool,
    secret: String,
    qr: String,
    codes: Vec<String>,
    redirect: String,
    error: String,
    providers: Vec<crate::web::sso::dto::SocialProvider>,
    readiness: recovery::Readiness,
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
    (s, user): (&sso_sessions::Model, &users::Model),
    target: Target<'_>,
    submitted_token: Option<&str>,
    codes: Vec<String>,
    error: &str,
) -> Response {
    let pending = s.mfa_required && s.mfa_verified_at.is_none();
    // Enrollment needs the mandatory-factor flag, never an administrator's grants.
    let (required, layout) = if pending || s.recovery_pending {
        match sec::role(&state.db, s.user_id).await {
            Ok(role) => (role.is_some(), UserLayout::build(user, None)),
            Err(error) => return util::dependency_error(error),
        }
    } else {
        match UserLayout::from_user(&state.db, user).await {
            Ok(layout) => (layout.can_access_dashboard, layout),
            Err(error) => return util::dependency_error(error),
        }
    };
    let policy = sec::RecentAuthPolicy::from(&state.config.sso);
    let result = async {
        let now = time::OffsetDateTime::now_utc();
        let setup_session = policy.allows_enrollment(s, now).then_some(s.id);
        let f = sec::enrollment_status(&state.db, s.user_id, setup_session, now).await?;
        let single_super_admin = layout
            .admin_access
            .as_ref()
            .is_some_and(|access| access.super_admin)
            && target.path == "/account/security"
            && !crate::service::administration::admin::other_super_admin(&state.db, s.user_id)
                .await?;
        let recovery_codes_remaining = f
            .as_ref()
            .map_or(0, |f| f.recovery_codes_remaining as usize);
        let enabled = f.as_ref().is_some_and(|f| f.enabled);
        let secret = f
            .filter(|f| {
                !f.enabled
                    || s.recovery_pending
                    || target.path == "/account/security" && policy.allows_sensitive(s, now)
            })
            .and_then(|f| f.pending_secret)
            .unwrap_or_default();
        let qr = if secret.is_empty() {
            String::new()
        } else {
            sec::totp(&secret, &user.username.replace(':', "_"))
                .map_err(|_| sea_orm::DbErr::Custom("TOTP config".into()))?
                .to_qr_base64()
                .map_err(|_| sea_orm::DbErr::Custom("QR generation".into()))?
        };
        Ok::<_, sea_orm::DbErr>((
            single_super_admin,
            recovery_codes_remaining,
            enabled,
            secret,
            qr,
        ))
    }
    .await;
    let (single_super_admin, recovery_codes_remaining, enabled, secret, qr) = match result {
        Ok(v) => v,
        Err(e) => return util::dependency_error(e),
    };
    let now = time::OffsetDateTime::now_utc();
    let reauth_mfa_required = enabled && !policy.recent_mfa(s, now);
    let mfa_only = if target.is_reauth() {
        s.mfa_required && reauth_mfa_required && policy.recent_primary(s, now)
    } else {
        (pending || target.oauth_challenge()) && enabled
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
    let (has_password, providers) =
        match crate::web::sso::utility::primary_methods(state, s.user_id).await {
            Ok(methods) => methods,
            Err(error) => return util::dependency_error(error),
        };
    let readiness = recovery::readiness(
        &state.config,
        user,
        has_password,
        !providers.is_empty(),
        recovery_codes_remaining,
    );
    let passkeys = if target.path == "/account/security" && !pending && !s.recovery_pending {
        match passkey::list(state, user.id).await {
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
            single_super_admin,
            enabled,
            can_replace_authenticator: enabled && !pending && !s.recovery_pending,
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
pub(super) async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    BrowserAccount(account): BrowserAccount,
    Query(input): Query<PageQuery>,
    uri: axum::http::Uri,
) -> Response {
    let target = Target::new(uri.path(), &input.redirect);
    let return_to = target.continuation();
    let Some((s, user)) = account else {
        return redirect_to("/account/login", &return_to).into_response();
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
        && (!s.mfa_required || (s.mfa_verified_at.is_some() && !target.oauth_challenge()))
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
    page(&state, jar, (&s, &user), target, None, vec![], error).await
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
            step_up: target.oauth_challenge(),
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
        "replace" if target.path == "/account/security" => Action::Replace,
        "cancel_setup" if target.path == "/account/security" => Action::CancelSetup,
        "enable" => Action::Enable,
        "disable" => Action::Disable,
        "codes" => Action::Codes,
        _ => return Err(ManagementError::Invalid("invalid_request")),
    })
}

pub(super) async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    BrowserAccount(account): BrowserAccount,
    ClientIp(ip): ClientIp,
    uri: axum::http::Uri,
    Form(mut input): Form<Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let target = Target::new(uri.path(), &input.redirect);
    let return_to = target.continuation();
    let Some((s, user)) = account else {
        return redirect_to("/account/login", &return_to).into_response();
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
                    let response =
                        page(&state, jar.clone(), (&s, &user), target, None, codes, "").await;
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
            page(&state, jar, (&s, &user), target, token, vec![], code).await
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

pub(super) async fn passkey_start(
    State(state): State<AppState>,
    jar: CookieJar,
    BrowserAccount(account): BrowserAccount,
    Form(input): Form<PasskeyStart>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let Some((session, _)) = account else {
        return util::management_response(Err(ManagementError::Invalid("unauthorized")));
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

pub(super) async fn passkey_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    BrowserAccount(account): BrowserAccount,
    Form(input): Form<PasskeyFinish>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let Some((session, _)) = account else {
        return util::management_response(Err(ManagementError::Invalid("unauthorized")));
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

pub(super) async fn oidc(
    State(state): State<AppState>,
    jar: CookieJar,
    BrowserAccount(account): BrowserAccount,
    axum::extract::Path(provider): axum::extract::Path<String>,
    Form(input): Form<Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let target = Target::new("/account/reauth", &input.redirect);
    let Some((s, _)) = account else {
        return redirect_to("/account/login", &target.continuation()).into_response();
    };
    if let Err(e) = mfa::ensure_oidc_reauthentication_allowed(&state.db, &s).await {
        return util::management_response(Err(e));
    }
    let result = async {
        use crate::db::entity::identity_providers;
        use crate::service::authentication::social::LoginFlow;
        let provider = crate::service::authentication::provider::bound_oidc(s.user_id)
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
                crate::service::authentication::social::SocialLoginError::ProviderMisconfigured => {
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

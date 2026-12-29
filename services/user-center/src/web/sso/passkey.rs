use crate::{
    cache,
    service::{ManagementError as Error, passkey},
    state::app::AppState,
    web::{account::security::AccountContext, login_flow, util},
};
use axum::{
    Form,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use pero_api_axum::extractor::ClientIp;
use pero_utils::crypto::{generate_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::DiscoverableAuthentication;

#[derive(Serialize, Deserialize)]
pub struct Login {
    challenge: DiscoverableAuthentication,
    redirect: String,
    flow: Option<String>,
    expected: Option<Uuid>,
    request: Option<Uuid>,
    nonce: Option<String>,
}

#[derive(Deserialize)]
pub struct Start {
    csrf_token: String,
    auth_request_id: Option<Uuid>,
    #[serde(default)]
    redirect: String,
    flow: Option<String>,
    #[serde(default)]
    mfa_recovery: bool,
}

pub(crate) struct ChallengeId(pub(crate) String);

impl ChallengeId {
    pub(crate) fn hash(&self, csrf: &str) -> String {
        sha256_hex(&format!("{}:{csrf}", self.0))
    }
    pub(crate) fn response(&self, options: serde_json::Value) -> Response {
        pero_api_axum::json_ok_with_data(json!({"ceremony_id":self.0,"publicKey":options}))
    }
}

fn nonce(state: &AppState, jar: &CookieJar) -> Option<String> {
    jar.get(&state.cookie_factory().nonce_cookie_name())
        .map(|c| sha256_hex(c.value()))
}

async fn recovery_user(state: &AppState, jar: &CookieJar) -> Result<Uuid, Error> {
    crate::web::session::extract_browser_session(state, jar)
        .await
        .map_err(|_| Error::Dependency(sea_orm::DbErr::Custom("session unavailable".into())))?
        .map(|session| session.user_id)
        .ok_or(Error::Invalid("unauthorized"))
}

pub async fn start(
    State(state): State<AppState>,
    jar: CookieJar,
    ip: ClientIp,
    Form(f): Form<Start>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    if let Err(status) = login_flow::check_login_start_rate_limit(&state, ip).await {
        return status.into_response();
    }
    let result = async {
        let rp = state
            .webauthn
            .as_ref()
            .ok_or(Error::Invalid("passkey_disabled"))?;
        let redirect = util::safe_redirect(&f.redirect);
        let expected = if let Some(id) = f.auth_request_id {
            let (_, pending) = super::login::pending_authorization(&state, jar.clone()).await?;
            pending
                .filter(|p| p.request.id == id)
                .ok_or(Error::Invalid("authorization_flow_changed"))?
                .expected_user
        } else if f.mfa_recovery {
            if !crate::web::account::mfa::is_mfa_destination(&redirect) {
                return Err(Error::Invalid("invalid_request"));
            }
            Some(recovery_user(&state, &jar).await?)
        } else {
            None
        };
        let flow = if redirect == "/sso/register" {
            if !super::register::flow_matches(&state, &jar, f.flow.as_deref()) {
                return Err(Error::Invalid("enrollment_flow_changed"));
            }
            f.flow
        } else {
            None
        };
        let (options, challenge) = rp
            .start_discoverable_authentication()
            .map_err(|_| Error::Invalid("passkey_failed"))?;
        let id = ChallengeId(generate_token());
        let login = Login {
            challenge,
            redirect,
            flow,
            expected,
            request: f.auth_request_id,
            nonce: nonce(&state, &jar),
        };
        state
            .cache
            .set(cache::passkey_login.key(&id.hash(&f.csrf_token))?, &login)
            .await?;
        Ok(id.response(json!(options.public_key)))
    }
    .await;
    result.unwrap_or_else(|e| util::management_response(Err(e)))
}

#[derive(Deserialize)]
pub struct Finish {
    csrf_token: String,
    ceremony_id: String,
    credential: String,
}

pub async fn finish(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Form(f): Form<Finish>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    let result = async {
        let hash = ChallengeId(f.ceremony_id).hash(&f.csrf_token);
        let login = state
            .cache
            .take(cache::passkey_login.key(&hash)?)
            .await?
            .ok_or(Error::Invalid("passkey_expired"))?;
        let pending = if let Some(id) = login.request {
            let (_, pending) = super::login::pending_authorization(&state, jar.clone()).await?;
            Some(
                pending
                    .filter(|p| {
                        p.request.id == id
                            && p.expected_user == login.expected
                            && login.nonce == nonce(&state, &jar)
                    })
                    .ok_or(Error::Invalid("authorization_flow_changed"))?,
            )
        } else {
            // Outside OAuth only MFA recovery is bound to an existing account.
            if let Some(expected) = login.expected
                && recovery_user(&state, &jar).await? != expected
            {
                return Err(Error::Invalid("unauthorized"));
            }
            None
        };
        if login.redirect == "/sso/register"
            && !super::register::flow_matches(&state, &jar, login.flow.as_deref())
        {
            return Err(Error::Invalid("enrollment_flow_changed"));
        }
        let token = passkey::login(
            &state,
            login.challenge,
            &f.credential,
            login.expected,
            ip,
            util::user_agent(&headers),
        )
        .await?;
        Ok(if pending.is_some() {
            super::login::complete(&state, jar, pending, token).await
        } else {
            login_flow::finish_login(&state, jar, &token, &login.redirect).await
        })
    }
    .await;
    use crate::service::monitor::{Outcome, Stage};
    state.monitor.record(
        Stage::Primary,
        match &result {
            Ok(_) => Outcome::Success,
            Err(error) => Outcome::management(error),
        },
    );
    result.unwrap_or_else(|e| util::management_response(Err(e)))
}

#[derive(Deserialize)]
pub struct Manage {
    csrf_token: String,
    action: String,
    id: Option<Uuid>,
    #[serde(default)]
    name: String,
    ceremony_id: Option<String>,
    credential: Option<String>,
}

pub async fn manage(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Form(f): Form<Manage>,
) -> Response {
    if let Some(e) = util::verify_csrf_or_json_error(&jar, &f.csrf_token, &state) {
        return e;
    }
    let result = async {
        let invalid = Error::Invalid("invalid_request");
        match f.action.as_str() {
            "start" => {
                let (options, registration) =
                    passkey::start_registration(&state, &account.session, &f.name).await?;
                let id = ChallengeId(generate_token());
                state
                    .cache
                    .set(
                        cache::passkey_registration.key(&id.hash(&f.csrf_token))?,
                        &registration,
                    )
                    .await?;
                return Ok(id.response(options));
            }
            "finish" => {
                let hash = ChallengeId(f.ceremony_id.ok_or(invalid)?).hash(&f.csrf_token);
                let registration = state
                    .cache
                    .take(cache::passkey_registration.key(&hash)?)
                    .await?
                    .ok_or(Error::Invalid("passkey_expired"))?;
                passkey::finish_registration(
                    &state,
                    &account.session,
                    registration,
                    f.credential.as_deref().unwrap_or_default(),
                )
                .await?;
            }
            "rename" | "remove" => {
                let rename = (f.action == "rename").then_some(f.name.as_str());
                passkey::manage(&state, &account.session, f.id.ok_or(invalid)?, rename).await?;
                if rename.is_none() {
                    return Ok((
                        state.web_security().clear_login_cookies(jar),
                        Redirect::to("/account/login"),
                    )
                        .into_response());
                }
            }
            _ => return Err(invalid),
        }
        Ok(pero_api_axum::json_ok())
    }
    .await;
    result.unwrap_or_else(|e| util::management_response(Err(e)))
}

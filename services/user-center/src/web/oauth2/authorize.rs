use crate::{
    cache::{PendingReqStep, PendingReqValue},
    db::{entity::authorization_requests, enums::OauthClientType, helper::auth_request},
    service::oauth2::{app_session, oauth, scope},
    state::app::AppState,
    web::{error::OAuthError, security::AuthReqCookieValue, session::extract_session},
};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use uuid::Uuid;

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

/// GET /oauth2/authorize 查询参数
///
/// - `client_id` / `redirect_uri`: 必填，用 validator 校验非空
/// - `response_type` / `scope`: 不走 validator，在 redirect_uri 白名单校验后做 OAuth 校验
///   以便只向已验证的 redirect_uri 返回 `unsupported_response_type` / `invalid_scope`
/// - `code_challenge_method`: 可选，有值时校验 ascii 长度，业务校验（必须 S256）在
///   redirect_uri 白名单校验后进行
/// - `prompt` 在回调地址校验后检查支持的值及组合
#[derive(Default, validator::Validate, serde::Deserialize)]
#[serde(default)]
pub struct AuthorizeQuery {
    #[validate(length(min = 1))]
    pub client_id: String,
    #[validate(length(min = 1))]
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    #[validate(length(min = 1, max = 10))]
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<i64>,
    pub login_hint: Option<String>,
    pub tenant_id: Option<Uuid>,
}

impl AuthorizeQuery {
    /// 仅做不会触发 OAuth redirect 的结构校验。
    ///
    /// OAuth2 安全要求：只有在 `client_id` 存在且 `redirect_uri` 已通过客户端白名单校验后，
    /// 才能把错误重定向回客户端。因此这里不能返回 `RedirectError`。
    pub fn validate_oauth(&self) -> Result<(), OAuthError> {
        if let Err(errors) = validator::Validate::validate(self) {
            return Err(report_into_oauth_error(errors, self));
        }

        Ok(())
    }

    /// redirect_uri 已经通过客户端白名单校验后的 OAuth 参数校验。
    ///
    /// 这些错误可安全地按 OAuth2 规范重定向给客户端：
    /// - response_type 缺失/不支持
    /// - scope 缺失
    /// - PKCE challenge method 不支持
    pub fn validate_redirectable_oauth(&self) -> Result<Vec<String>, OAuthError> {
        if self.max_age.is_some_and(|age| age < 0) {
            return Err(self.redirect_err("invalid_request", Some("max_age must be nonnegative")));
        }
        if let Some(prompt) = &self.prompt {
            let values: Vec<_> = prompt.split_whitespace().collect();
            if values.is_empty()
                || values.iter().any(|p| {
                    !matches!(
                        *p,
                        "none" | "login" | "consent" | "select_account" | "create" | "mfa"
                    )
                })
                || ((values.contains(&"none") || values.contains(&"create")) && values.len() != 1)
            {
                return Err(self.redirect_err("invalid_request", Some("Invalid prompt")));
            }
        }
        if self.response_type.trim().is_empty() {
            return Err(self.redirect_err("invalid_request", Some("response_type is required")));
        }
        if self.response_type != "code" {
            return Err(self.redirect_err("unsupported_response_type", None));
        }

        if let Some(method) = &self.code_challenge_method {
            if self.code_challenge.is_none() {
                return Err(self.redirect_err(
                    "invalid_request",
                    Some("code_challenge is required when code_challenge_method is provided"),
                ));
            }
            if method != "S256" {
                return Err(self.redirect_err(
                    "invalid_request",
                    Some("Only S256 code_challenge_method is supported"),
                ));
            }
        } else if self.code_challenge.is_some() {
            // Require an explicit S256 method whenever the client supplies a challenge.
            return Err(self.redirect_err(
                "invalid_request",
                Some("code_challenge_method is required when code_challenge is provided"),
            ));
        }

        if let Some(challenge) = &self.code_challenge
            && !pero_utils::oauth::pkce::valid_s256_challenge(challenge)
        {
            return Err(self.redirect_err("invalid_request", Some("Invalid S256 code_challenge")));
        }

        scope::parse(&self.scope).ok_or_else(|| self.redirect_err("invalid_scope", None))
    }

    pub fn redirect_err(&self, error: &str, desc: Option<&str>) -> OAuthError {
        OAuthError::redirect(&self.redirect_uri, error, desc, self.state.as_deref())
    }
}

/// EP-01: GET /oauth2/authorize
///
/// OAuth2 授权入口，完整流程：
/// 1. 参数校验（validate_oauth）
/// 2. 验证 client/app 合法性（DB.R）
/// 3. public client 必须携带 PKCE
/// 4. prompt=none 快速失败路径：无 session → login_required，用户非 active → login_required，无 consent → consent_required
/// 5. 创建 authorization_request（DB.W）
/// 6. prompt=login → 存 pending request（Redis）+ 设 nonce cookie → 302 /sso/login
/// 7. 进入 resolve_authorization 共享决策逻辑
pub async fn authorize(
    State(state): State<AppState>,
    jar: CookieJar,
    source: pero_api_axum::extractor::ClientIp,
    Query(params): Query<AuthorizeQuery>,
) -> Result<(CookieJar, Response), OAuthError> {
    authorize_request(state, jar, source, params).await
}

pub async fn authorize_post(
    State(state): State<AppState>,
    jar: CookieJar,
    source: pero_api_axum::extractor::ClientIp,
    axum::Form(params): axum::Form<AuthorizeQuery>,
) -> Result<(CookieJar, Response), OAuthError> {
    authorize_request(state, jar, source, params).await
}

async fn authorize_request(
    state: AppState,
    jar: CookieJar,
    source: pero_api_axum::extractor::ClientIp,
    params: AuthorizeQuery,
) -> Result<(CookieJar, Response), OAuthError> {
    params.validate_oauth()?;
    crate::web::login_flow::check_login_start_rate_limit(&state, source)
        .await
        .map_err(|status| match status {
            axum::http::StatusCode::TOO_MANY_REQUESTS => OAuthError::RateLimited,
            _ => OAuthError::Unavailable,
        })?;

    let oauth = state.oauth_service();
    let client = oauth
        .validate_client(&params.client_id, &params.redirect_uri, &[])
        .await?;

    let scopes = params.validate_redirectable_oauth()?;

    if !client
        .grant_types
        .iter()
        .any(|grant| grant == "authorization_code")
    {
        return Err(params.redirect_err("unauthorized_client", None));
    }

    if !scope::allowed(&scopes, &client.scopes) {
        let denied = scopes
            .iter()
            .filter(|scope| !scope::contains(&client.scopes, scope))
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        return Err(params.redirect_err(
            "invalid_scope",
            Some(&format!(
                "Requested scopes are not allowed for this client: {denied}"
            )),
        ));
    }

    if (client.require_pkce || client.r#type == OauthClientType::Public)
        && params.code_challenge.is_none()
    {
        return Err(
            params.redirect_err("invalid_request", Some("PKCE is required for this client"))
        );
    }

    let app = oauth.validate_app(&client).await?;
    if app.system && params.tenant_id.is_some() {
        return Err(params.redirect_err(
            "invalid_request",
            Some("System applications do not accept a tenant_id"),
        ));
    }
    if oauth::has_prompt(params.prompt.as_deref(), "create")
        && !client
            .login_uri
            .as_deref()
            .is_some_and(crate::service::applications::client::valid_login_uri)
    {
        return Err(params.redirect_err(
            "invalid_request",
            Some("Registration requires a client login URI"),
        ));
    }

    let create_request = |tenant_id, scopes| {
        oauth.create_authorization_request(auth_request::CreateParams {
            client_id: client.id,
            app_id: app.id,
            tenant_id,
            redirect_uri: params.redirect_uri.clone(),
            scopes,
            client_state: params.state.clone(),
            nonce: params.nonce.clone(),
            code_challenge: params.code_challenge.clone(),
            prompt: params.prompt.clone(),
            max_age: params.max_age,
            login_hint: params.login_hint.clone(),
        })
    };

    // prompt=none: 不允许展示任何 UI，所有缺失条件直接以 error code 返回
    // 通过所有检查后立即生成 code 并 302，不走 resolve_authorization 避免重复查询
    if oauth::has_prompt(params.prompt.as_deref(), "none") {
        let Some(session) = extract_session(&state, &jar)
            .await
            .map_err(|_| OAuthError::Unavailable)?
        else {
            return Err(params.redirect_err("login_required", None));
        };

        let now = time::OffsetDateTime::now_utc();
        if oauth::requires_reauthentication(
            params.prompt.as_deref(),
            params.max_age,
            session.reauthenticated_at,
            session.created_at,
            now,
            now,
        ) {
            return Err(params.redirect_err("login_required", None));
        }

        let access_denied = || {
            params.redirect_err(
                "access_denied",
                Some("User does not have access to this application"),
            )
        };
        let tenant_id = if !app.system
            && let Some(tenant) = params.tenant_id
        {
            crate::service::organizations::tenant_context::active(
                &state.db,
                session.user_id,
                app.id,
                tenant,
            )
            .await
            .map_err(|_| OAuthError::Unavailable)?
            .ok_or_else(access_denied)?;
            Some(tenant)
        } else {
            if !crate::service::admission::access::has_oauth_app_access(
                &state.db,
                session.user_id,
                app.id,
            )
            .await
            .map_err(|_| OAuthError::Unavailable)?
            {
                return Err(access_denied());
            }
            if app.system {
                None
            } else {
                Some(
                    crate::service::organizations::tenant_context::resolve(
                        &state.db,
                        session.user_id,
                        app.id,
                        None,
                    )
                    .await
                    .map_err(|_| OAuthError::Unavailable)?
                    .ok_or_else(|| params.redirect_err("interaction_required", None))?
                    .tenant_id,
                )
            }
        };
        if !app_session_ready(&state, session.id, app.id, None).await? {
            return Err(params.redirect_err("interaction_required", None));
        }

        if !oauth
            .check_consent(session.user_id, client.id, &scopes)
            .await?
        {
            return Err(params.redirect_err("consent_required", None));
        }

        if app_session::needs_confirmation(
            &state.db,
            session.user_id,
            app.id,
            session.id,
            state.config.sso.session_idle_ttl_seconds,
        )
        .await
        .map_err(|_| OAuthError::Unavailable)?
        {
            return Err(params.redirect_err("interaction_required", None));
        }

        // 所有检查通过：创建 auth_request → 生成 code → 302
        let auth_request = create_request(tenant_id, scopes).await?;

        let code = match oauth
            .issue_auth_code_with_consent(auth_request.id, &session, false, false)
            .await
        {
            Ok(code) => code,
            Err(oauth::OAuthError::LoginRequired) => {
                return Err(params.redirect_err("login_required", None));
            }
            Err(oauth::OAuthError::InteractionRequired) => {
                return Err(params.redirect_err("interaction_required", None));
            }
            Err(error) => return Err(error.into()),
        };
        let redirect = pero_utils::oauth::url::build_code_redirect_url(
            &params.redirect_uri,
            &code,
            params.state.as_deref(),
        );
        return Ok((jar, Redirect::to(&redirect).into_response()));
    }

    let auth_request = create_request(params.tenant_id, scopes).await?;

    if oauth::has_prompt(params.prompt.as_deref(), "create") {
        let (jar, _) = pending_redirect(&state, &jar, auth_request.id).await?;
        let context = crate::web::sso::register::request_context_cookie(&state, &auth_request)
            .map_err(|_| OAuthError::Unavailable)?;
        return Ok((
            crate::web::sso::register::clear_flow(jar).add(context),
            Redirect::to("/sso/register").into_response(),
        ));
    }

    if oauth::has_prompt(params.prompt.as_deref(), "select_account") {
        return super::select_account::redirect(&state, jar, auth_request.id).await;
    }

    // prompt=login: 忽略当前 session，强制重新登录
    if oauth::has_prompt(params.prompt.as_deref(), "login") {
        return pending_redirect(&state, &jar, auth_request.id).await;
    }

    resolve_authorization(&state, &jar, &auth_request).await
}

/// 登录或 MFA 完成后，校验签名续办凭据和浏览器 nonce，再恢复原授权请求。
#[derive(serde::Deserialize)]
pub struct ResumeQuery {
    continuation: Option<String>,
}

pub async fn resume(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ResumeQuery>,
) -> Result<(CookieJar, Response), OAuthError> {
    let target = query
        .continuation
        .as_deref()
        .and_then(|raw| crate::web::login_flow::authorization_continuation(&state, raw))
        .ok_or_else(|| OAuthError::BadRequest("Invalid authorization continuation".into()))?;
    if !target
        .matches_session(&state, &jar)
        .await
        .map_err(|_| OAuthError::Unavailable)?
    {
        let uri = crate::web::login_flow::authorization_fallback(&state, &target, None).await;
        return Ok((jar, Redirect::to(&uri).into_response()));
    }
    let request = take_pending_authorization(&state, &jar, &target).await;
    let jar = if request.is_ok() {
        let cookies = state.cookie_factory();
        jar.add(cookies.clear_cookie(&cookies.nonce_cookie_name()))
    } else {
        jar
    };
    let result = match request {
        Ok(request) => {
            let session = if target.requires_session() {
                SessionRequirement::Bound
            } else {
                SessionRequirement::Optional
            };
            resolve_authorization_inner(&state, &jar, &request, session).await
        }
        Err(error) => Err(error),
    };
    match result {
        Err(OAuthError::BadRequest(_)) => {
            let uri = crate::web::login_flow::authorization_fallback(&state, &target, None).await;
            Ok((jar, Redirect::to(&uri).into_response()))
        }
        result => result,
    }
}

pub(crate) async fn resolve_pending_authorization(
    state: &AppState,
    jar: &CookieJar,
    request: &authorization_requests::Model,
) -> Result<(CookieJar, Response), OAuthError> {
    state
        .oauth_service()
        .validate_pending_authorization(request)
        .await?;
    resolve_authorization_inner(state, jar, request, SessionRequirement::Bound).await
}

pub(super) fn pending_form_error(error: oauth::OAuthError) -> Box<Response> {
    Box::new(match error {
        oauth::OAuthError::Internal(error) => crate::web::util::dependency_error(error),
        _ => pero_api_axum::json_error("invalid_request"),
    })
}

async fn take_pending_authorization(
    state: &AppState,
    jar: &CookieJar,
    continuation: &crate::web::login_flow::AuthorizationContinuation,
) -> Result<authorization_requests::Model, OAuthError> {
    let nonce_name = state.cookie_factory().nonce_cookie_name();
    let nonce = jar
        .get(&nonce_name)
        .ok_or_else(|| OAuthError::BadRequest("Missing authentication nonce".into()))?;

    let oauth = state.oauth_service();
    // Leave a different tab's nonce intact.
    let pending = oauth
        .pending_request(nonce.value())
        .await
        .map_err(OAuthError::Internal)?
        .filter(|pending| continuation.matches_pending(pending))
        .ok_or_else(|| OAuthError::BadRequest("Pending authorization changed or expired".into()))?;
    if let PendingReqStep::Login {
        expected_user: Some(user_id),
        ..
    } = pending.step
        && !crate::web::session::extract_browser_session(state, jar)
            .await
            .map_err(|_| OAuthError::Unavailable)?
            .is_some_and(|session| session.user_id == user_id)
    {
        return Err(OAuthError::BadRequest(
            "Authorization account changed".into(),
        ));
    }
    let request = authorization_requests::Entity::find_by_id(pending.auth_request_id)
        .one(&state.db)
        .await
        .map_err(|e| OAuthError::Internal(crate::db::error::to_app_error(e)))?
        .ok_or_else(|| OAuthError::BadRequest("Authorization request not found".into()))?;
    if request.completed_at.is_some() {
        return Err(OAuthError::BadRequest(
            "Authorization request already completed".into(),
        ));
    }
    if request.expires_at <= time::OffsetDateTime::now_utc() {
        return Err(OAuthError::BadRequest(
            "Authorization request expired".into(),
        ));
    }
    // Keep retryable database failures from consuming the browser's continuation.
    oauth.validate_pending_authorization(&request).await?;
    oauth
        .consume_pending_request(nonce.value())
        .await
        .map_err(OAuthError::Internal)?
        .filter(|value| value == &pending)
        .ok_or_else(|| OAuthError::BadRequest("Invalid or expired pending request".into()))?;
    Ok(request)
}

/// 授权决策逻辑（authorize 和 resume 共享）
///
/// 根据当前 session 状态决定下一步：
/// - 无 session → 存 pending request + 跳转 /sso/login
/// - 有 session + 无 app access → 权限恢复页面（保留原授权请求）
/// - 有 session + prompt=consent → 强制跳转 /sso/consent（不检查已有 consent）
/// - 有 session + 已 consent → 生成 authorization code → 302 redirect_uri?code=xxx
/// - 有 session + 未 consent → 设 pero_auth_req cookie → 302 /sso/consent
pub(crate) async fn resolve_authorization(
    state: &AppState,
    jar: &CookieJar,
    auth_request: &authorization_requests::Model,
) -> Result<(CookieJar, Response), OAuthError> {
    resolve_authorization_inner(state, jar, auth_request, SessionRequirement::Optional).await
}

#[derive(PartialEq, Eq)]
enum SessionRequirement {
    Optional,
    Bound,
}

/// Build an OIDC error response after validating the pending client's callback.
pub(crate) fn login_required(request: &authorization_requests::Model) -> OAuthError {
    OAuthError::redirect(
        &request.redirect_uri,
        "login_required",
        None,
        request.client_state.as_deref(),
    )
}

async fn resolve_authorization_inner(
    state: &AppState,
    jar: &CookieJar,
    auth_request: &authorization_requests::Model,
    session_requirement: SessionRequirement,
) -> Result<(CookieJar, Response), OAuthError> {
    let session = extract_session(state, jar)
        .await
        .map_err(|_| OAuthError::Unavailable)?;

    if auth_request
        .diagnostic_session_id
        .is_some_and(|id| session.as_ref().is_none_or(|session| session.id != id))
    {
        return Err(OAuthError::BadRequest(
            "Authorization session expired".into(),
        ));
    }
    let Some(session) = session else {
        if session_requirement == SessionRequirement::Bound {
            return Err(OAuthError::BadRequest(
                "Authorization session expired".into(),
            ));
        }
        return pending_redirect(state, jar, auth_request.id).await;
    };

    if oauth::request_requires_login(auth_request, &session) {
        if session_requirement == SessionRequirement::Bound {
            // Return to the client if primary authentication expires during an account-bound step.
            return Ok((jar.clone(), login_required(auth_request).into_response()));
        }
        return pending_redirect(state, jar, auth_request.id).await;
    }

    let oauth = state.oauth_service();

    let app = crate::db::entity::apps::Entity::find_by_id(auth_request.app_id)
        .one(&state.db)
        .await
        .map_err(|_| OAuthError::Unavailable)?
        .filter(|app| app.status == crate::db::enums::CommonStatus::Active)
        .ok_or_else(|| OAuthError::BadRequest("Application access denied".into()))?;
    use crate::service::{admission::access, organizations::tenant_context};
    let interactive = auth_request.diagnostic_session_id.is_none();
    let tenant = auth_request.tenant_id.filter(|_| !app.system);
    let entitled = if let Some(tenant) = tenant {
        tenant_context::active(&state.db, session.user_id, app.id, tenant)
            .await
            .map_err(|_| OAuthError::Unavailable)?
            .is_some()
    } else {
        access::has_oauth_app_access(&state.db, session.user_id, app.id)
            .await
            .map_err(|_| OAuthError::Unavailable)?
    };
    let mut first_access = false;
    let mut public_policy = None;
    let mut organization_mfa = None;
    if !entitled && !app.system && interactive {
        let allows_organization_admission = if let Some(tenant) = tenant {
            let Some(space) = tenant_context::eligible(&state.db, session.user_id, app.id, tenant)
                .await
                .map_err(|_| OAuthError::Unavailable)?
            else {
                return super::access::redirect(state, jar.clone(), auth_request, session.id);
            };
            space.tenant_kind == "organization"
        } else {
            true
        };
        first_access = access::can_open_super_admin_access(&state.db, session.user_id, app.id)
            .await
            .map_err(|_| OAuthError::Unavailable)?;
        if !first_access && (tenant.is_none() || !allows_organization_admission) {
            public_policy = access::first_login_policy(&state.db, session.user_id, app.id)
                .await
                .map_err(|_| OAuthError::Unavailable)?;
        }
        if public_policy.is_none()
            && !first_access
            && allows_organization_admission
            && app.organization_auto_access
        {
            organization_mfa =
                tenant_context::organization_first_mfa(&state.db, session.user_id, app.id, tenant)
                    .await
                    .map_err(|_| OAuthError::Unavailable)?;
        }
    }
    if !entitled && !first_access && public_policy.is_none() && organization_mfa.is_none() {
        return super::access::redirect(state, jar.clone(), auth_request, session.id);
    }

    let choices = if !app.system && tenant.is_none() {
        let choices = tenant_context::interactive_choices(
            &state.db,
            session.user_id,
            app.id,
            first_access,
            public_policy.is_some(),
        )
        .await
        .map_err(|_| OAuthError::Unavailable)?;
        if choices.is_empty() {
            return super::tenant::redirect(state, jar.clone(), auth_request.id, session.id);
        }
        Some(choices)
    } else {
        None
    };

    // Existing grants use app_query. Before first access only a verified
    // session can pass it, so check it only when a factor is required.
    if (entitled
        || first_access
        || organization_mfa == Some(true)
        || app.enforce_mfa
        || oauth::has_prompt(auth_request.prompt.as_deref(), "mfa"))
        && !app_session_ready(state, session.id, app.id, Some(auth_request)).await?
    {
        let enrolled =
            crate::service::authentication::security::mfa_enabled(&state.db, session.user_id)
                .await
                .map_err(|_| OAuthError::Unavailable)?;
        let target = if enrolled {
            "/sso/mfa"
        } else {
            "/account/security"
        };
        return resume_after_mfa(state, jar, auth_request, session.user_id, target).await;
    }

    let bound_request;
    let auth_request = match choices.as_deref() {
        Some([choice]) => {
            bound_request =
                crate::db::helper::auth_request::bind_tenant(&state.db, auth_request.id, choice.id)
                    .await
                    .map_err(|_| OAuthError::Unavailable)?
                    .ok_or_else(|| OAuthError::BadRequest("Tenant access denied".into()))?;
            &bound_request
        }
        Some(_) => return super::tenant::redirect(state, jar.clone(), auth_request.id, session.id),
        None => auth_request,
    };
    // Activation publishes membership. Wait for MFA and an actual workspace.
    if organization_mfa.is_some()
        && !oauth
            .ensure_app_access(
                &session,
                app.id,
                auth_request.tenant_id.ok_or(OAuthError::Unavailable)?,
            )
            .await?
    {
        return super::access::redirect(state, jar.clone(), auth_request, session.id);
    }
    // prompt=consent 强制展示 consent 页面，忽略已有 consent 记录
    let force_consent = first_access
        || public_policy.is_some()
        || oauth::has_prompt(auth_request.prompt.as_deref(), "consent")
        || app_session::needs_confirmation(
            &state.db,
            session.user_id,
            auth_request.app_id,
            session.id,
            state.config.sso.session_idle_ttl_seconds,
        )
        .await
        .map_err(|_| OAuthError::Unavailable)?;
    let has_consent = if force_consent {
        false
    } else {
        oauth
            .check_consent(
                session.user_id,
                auth_request.client_id,
                &auth_request.scopes,
            )
            .await?
    };

    if has_consent {
        let issued = oauth
            .issue_auth_code_with_consent(auth_request.id, &session, false, false)
            .await;
        state.monitor.authorization(&issued);
        match issued {
            Ok(code) => {
                let redirect = pero_utils::oauth::url::build_code_redirect_url(
                    &auth_request.redirect_uri,
                    &code,
                    auth_request.client_state.as_deref(),
                );
                return Ok((jar.clone(), Redirect::to(&redirect).into_response()));
            }
            Err(oauth::OAuthError::LoginRequired) => {
                return Ok((jar.clone(), login_required(auth_request).into_response()));
            }
            Err(oauth::OAuthError::InteractionRequired) => {}
            Err(error) => return Err(error.into()),
        }
    }
    {
        // A shared cookie would let a second tab replace this request before
        // the first consent page loads. The selector alone grants no access.
        if auth_request.diagnostic_session_id.is_some() {
            let url = format!("/sso/consent?diagnostic={}", auth_request.id);
            return Ok((jar.clone(), Redirect::to(&url).into_response()));
        }
        let cookies = state.cookie_factory();
        let req_cookie_name = cookies.auth_req_cookie_name();
        let first = if let Some(policy) = public_policy {
            let (client, _) = oauth.validate_pending_authorization(auth_request).await?;
            Some(access::FirstLogin {
                request: auth_request.id,
                client: client.id,
                client_version: client.token_version,
                session: session.id,
                tenant: auth_request.tenant_id.ok_or(OAuthError::Unavailable)?,
                policy,
            })
        } else {
            None
        };
        let cookie_value = AuthReqCookieValue {
            first,
            auth_request_id: auth_request.id,
            user_id: session.user_id,
            session_id: session.id,
        };
        let cookie = cookies.build_short_lived_cookie(
            &req_cookie_name,
            &cookies
                .encode_auth_request(&cookie_value)
                .unwrap_or_default(),
            state.config.oauth2.authorization_request_ttl_seconds,
        );
        Ok((
            jar.clone().add(cookie),
            Redirect::to("/sso/consent").into_response(),
        ))
    }
}

pub(super) async fn resume_after_mfa(
    state: &AppState,
    jar: &CookieJar,
    request: &authorization_requests::Model,
    user_id: Uuid,
    target: &str,
) -> Result<(CookieJar, Response), OAuthError> {
    // MFA rotates the session. Keep the OAuth request and account bound through the rotation.
    use crate::web::login_flow::{ContinuationSession, authorization_resume_target};
    let resume = authorization_resume_target(
        state,
        request,
        None,
        Some(ContinuationSession::User(user_id)),
    )
    .map_err(|error| {
        tracing::error!(%error, "Failed to sign MFA authorization continuation");
        OAuthError::Unavailable
    })?;
    let jar = set_pending_request(
        state,
        jar,
        PendingReqValue {
            auth_request_id: request.id,
            step: PendingReqStep::Mfa { user_id },
        },
    )
    .await?;
    let redirect = crate::web::account::mfa::redirect_to(target, &resume);
    Ok((jar, redirect.into_response()))
}

async fn app_session_ready(
    state: &AppState,
    session_id: Uuid,
    app_id: Uuid,
    request: Option<&authorization_requests::Model>,
) -> Result<bool, OAuthError> {
    use crate::db::entity::sso_sessions;
    Ok(crate::db::helper::session::app_query(
        time::OffsetDateTime::now_utc(),
        state.config.sso.session_idle_ttl_seconds,
        app_id,
    )
    .filter(sso_sessions::Column::Id.eq(session_id))
    .one(&state.db)
    .await
    .map_err(|_| OAuthError::Unavailable)?
    .is_some_and(|s| {
        request.is_none_or(|r| {
            oauth::step_up_satisfied(r, &s, &state.config.sso, time::OffsetDateTime::now_utc())
        })
    }))
}

/// 将 authorization_request 存入 Redis pending，设 nonce cookie，跳转 /sso/login
pub(crate) async fn pending_redirect(
    state: &AppState,
    jar: &CookieJar,
    auth_request_id: Uuid,
) -> Result<(CookieJar, Response), OAuthError> {
    pending_login_redirect(state, jar, auth_request_id, None, false).await
}

pub(super) async fn pending_login_redirect(
    state: &AppState,
    jar: &CookieJar,
    auth_request_id: Uuid,
    expected_user: Option<Uuid>,
    select_account: bool,
) -> Result<(CookieJar, Response), OAuthError> {
    let jar = set_pending_request(
        state,
        jar,
        PendingReqValue {
            auth_request_id,
            step: PendingReqStep::Login {
                expected_user,
                select_account,
            },
        },
    )
    .await?;
    let target = crate::web::sso::login::authorization_login_url(auth_request_id);
    Ok((jar, Redirect::to(&target).into_response()))
}

async fn set_pending_request(
    state: &AppState,
    jar: &CookieJar,
    pending: PendingReqValue,
) -> Result<CookieJar, OAuthError> {
    let nonce = state.oauth_service().store_pending_request(pending).await?;
    let cookies = state.cookie_factory();
    let nonce_name = cookies.nonce_cookie_name();
    let cookie = cookies.build_short_lived_cookie(
        &nonce_name,
        &nonce,
        state.config.oauth2.authorization_request_ttl_seconds,
    );
    Ok(jar.clone().add(cookie))
}

/// 将 validator 校验错误转换为 OAuthError
///
/// - redirect_uri 为空 → 400 BadRequest（无法构造重定向）
/// - redirect_uri 非空 → redirect_uri?error=invalid_request
fn report_into_oauth_error(
    errors: validator::ValidationErrors,
    params: &AuthorizeQuery,
) -> OAuthError {
    if params.redirect_uri.trim().is_empty() {
        return OAuthError::BadRequest("Missing required query parameters".to_owned());
    }
    let msg = errors.to_string();
    OAuthError::BadRequest(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_prompt_is_exclusive() {
        let mut query = AuthorizeQuery {
            response_type: "code".into(),
            scope: "openid".into(),
            redirect_uri: "https://client.example.test/callback".into(),
            prompt: Some("create".into()),
            ..Default::default()
        };
        assert!(query.validate_redirectable_oauth().is_ok());
        query.prompt = Some("create login".into());
        assert!(query.validate_redirectable_oauth().is_err());
    }

    #[test]
    fn malformed_s256_challenges_are_rejected_before_authorization() {
        let valid = pero_utils::oauth::pkce::PkcePair::generate().code_challenge;
        let mut query = AuthorizeQuery {
            response_type: "code".into(),
            scope: "openid".into(),
            redirect_uri: "https://client.example.test/callback".into(),
            state: Some("request-state".into()),
            code_challenge_method: Some("S256".into()),
            code_challenge: Some(valid.clone()),
            ..Default::default()
        };
        assert!(query.validate_redirectable_oauth().is_ok());
        for challenge in [
            None,
            Some("".into()),
            Some("short".into()),
            Some(format!("{valid}=")),
            Some("a".repeat(43)),
        ] {
            query.code_challenge = challenge;
            let error = query.validate_redirectable_oauth().unwrap_err();
            assert!(matches!(
                error,
                OAuthError::RedirectError { error, state: Some(state), .. }
                    if error == "invalid_request" && state == "request-state"
            ));
        }
        query.code_challenge = Some(valid);
        for method in [None, Some("plain".into())] {
            query.code_challenge_method = method;
            assert!(query.validate_redirectable_oauth().is_err());
        }
        query.code_challenge_method = None;
        query.code_challenge = None;
        assert!(query.validate_redirectable_oauth().is_ok());
    }
}

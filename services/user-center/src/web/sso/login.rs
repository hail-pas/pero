use crate::{
    cache::PendingReqStep,
    db::entity::authorization_requests,
    service::{ManagementError, oauth2::oauth::request_requires_login},
    state::app::AppState,
    web::{
        login_flow::{
            ContinuationSession, LoginFormError, authenticate_password_form,
            authorization_resume_target,
        },
        session::extract_session,
        sso::{
            dto::{LoginForm, LoginView},
            utility::authorization_providers,
        },
    },
};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use pero_api_axum::extractor::ClientIp;

/// GET /sso/login 查询参数
#[derive(Debug, serde::Deserialize)]
pub struct LoginQuery {
    pub error: Option<String>,
    auth_request_id: Option<uuid::Uuid>,
}

pub(crate) fn authorization_login_url(request_id: uuid::Uuid) -> String {
    format!("/sso/login?auth_request_id={request_id}")
}

pub(super) fn changed_authorization(jar: CookieJar) -> Response {
    (
        jar,
        Redirect::to("/sso/error?code=authorization_flow_changed"),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
pub struct SsoLoginForm {
    #[serde(flatten)]
    credentials: LoginForm,
    auth_request_id: Option<uuid::Uuid>,
}

pub(super) struct PendingLogin {
    pub request: authorization_requests::Model,
    pub expected_user: Option<uuid::Uuid>,
    pub select_account: bool,
}

pub(super) async fn pending_authorization(
    state: &AppState,
    mut jar: CookieJar,
) -> Result<(CookieJar, Option<PendingLogin>), ManagementError> {
    let cookies = state.cookie_factory();
    let nonce_name = cookies.nonce_cookie_name();
    let Some(nonce) = jar.get(&nonce_name) else {
        return Ok((jar, None));
    };
    let oauth = state.oauth_service();
    if let Some(pending) = oauth.pending_request(nonce.value()).await? {
        let PendingReqStep::Login {
            expected_user,
            select_account,
        } = pending.step
        else {
            return Ok((jar, None));
        };
        if let Some(request) = oauth
            .active_authorization_request(pending.auth_request_id)
            .await?
        {
            return Ok((
                jar,
                Some(PendingLogin {
                    request,
                    expected_user,
                    select_account,
                }),
            ));
        }
    }
    jar = jar.add(cookies.clear_cookie(&nonce_name));
    Ok((jar, None))
}

/// EP-02: GET /sso/login
///
/// 已有 session → 读 pero_auth_nonce → 恢复授权 or /account/applications
/// 未登录 → 查询社交 provider → 渲染 login.html
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LoginQuery>,
) -> Response {
    let (jar, pending) = match pending_authorization(&state, jar).await {
        Ok(value) => value,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    if query.auth_request_id.is_some()
        && query.auth_request_id != pending.as_ref().map(|pending| pending.request.id)
    {
        return changed_authorization(jar);
    }
    let session = match extract_session(&state, &jar).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    if let Some(session) = session {
        let Some(pending) = &pending else {
            return (jar, Redirect::to("/account/applications")).into_response();
        };
        if !pending.select_account
            && pending
                .expected_user
                .is_none_or(|user| user == session.user_id)
            && !request_requires_login(&pending.request, &session)
        {
            let binding = jar
                .get(&state.config.sso.session_cookie_name)
                .map(|cookie| ContinuationSession::token(cookie.value()));
            return match authorization_resume_target(&state, &pending.request, None, binding) {
                Ok(target) => (jar, Redirect::to(&target)).into_response(),
                Err(error) => crate::web::util::dependency_error(error),
            };
        }
    }

    render_login(
        jar,
        &state,
        pending.as_ref(),
        query.error.unwrap_or_default(),
    )
    .await
}

/// EP-03: POST /sso/login
///
/// 完整流程：限流 → 查用户 → 检查锁定 → 查 password identity → 验证密码
/// → 创建 session → 记录事件 → 恢复 pending 授权 or /account/applications
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    ClientIp(ip): ClientIp,
    headers: axum::http::HeaderMap,
    axum::Form(form): axum::Form<SsoLoginForm>,
) -> Response {
    let (jar, pending) = match pending_authorization(&state, jar).await {
        Ok(value) => value,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    if form.auth_request_id != pending.as_ref().map(|pending| pending.request.id) {
        return (
            axum::http::StatusCode::CONFLICT,
            jar,
            pero_api_axum::json_error("authorization_flow_changed"),
        )
            .into_response();
    }
    let token = match authenticate_password_form(
        &state,
        &jar,
        ip,
        &form.credentials,
        crate::web::util::user_agent(&headers),
        pending.as_ref().and_then(|pending| pending.expected_user),
    )
    .await
    {
        Ok(token) => token,
        Err(LoginFormError::ServiceUnavailable) => {
            tracing::error!("SSO password login dependency unavailable");
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Err(LoginFormError::Internal) => {
            tracing::error!("SSO password login failed internally");
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(error) => {
            let error = error.message_key().unwrap_or("invalid_credentials");
            return render_login(jar, &state, pending.as_ref(), error.to_owned()).await;
        }
    };

    complete(&state, jar, pending, token).await
}

pub(super) async fn complete(
    state: &AppState,
    jar: CookieJar,
    pending: Option<PendingLogin>,
    token: String,
) -> Response {
    let redirect = if let Some(pending) = pending {
        match authorization_resume_target(
            state,
            &pending.request,
            None,
            Some(ContinuationSession::token(&token)),
        ) {
            Ok(target) => target,
            Err(error) => return crate::web::util::dependency_error(error),
        }
    } else {
        "/account/applications".to_owned()
    };
    crate::web::login_flow::finish_login(state, jar, &token, &redirect).await
}

async fn render_login(
    jar: CookieJar,
    state: &AppState,
    pending: Option<&PendingLogin>,
    error: String,
) -> Response {
    let request = pending.map(|pending| &pending.request);
    let providers = match authorization_providers(state, request).await {
        Ok(providers) => providers,
        Err(error) => return crate::web::util::dependency_error(error),
    };
    let registration_url = match pending
        .is_none_or(|pending| pending.expected_user.is_none())
        .then(|| super::register::login_registration_url(state, request))
        .transpose()
    {
        Ok(url) => url,
        Err(error) => return crate::web::util::management_response(Err(error)),
    };
    state
        .web_security()
        .view_with_csrf(jar, "LoginView", |csrf_token| LoginView {
            passkey_enabled: state.webauthn.is_some(),
            error,
            providers,
            csrf_token,
            registration_url,
            auth_request_id: request.map(|request| request.id),
        })
}

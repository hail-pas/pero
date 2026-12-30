use crate::service::authentication::provider;
use serde::Deserialize;

/// 社交登录 Provider 信息（传递给模板）
#[derive(Debug, Clone, serde::Serialize)]
pub struct SocialProvider {
    pub key: String,
    pub name: String,
    pub icon: String,
}

impl From<provider::LoginOption> for SocialProvider {
    fn from(provider: provider::LoginOption) -> Self {
        Self {
            icon: provider::normalize_icon(&provider.icon).to_owned(),
            key: provider.code,
            name: provider.name,
        }
    }
}

/// 登录页模板
#[derive(Debug, serde::Serialize)]
pub struct LoginView {
    pub passkey_enabled: bool,
    pub error: String,
    pub providers: Vec<SocialProvider>,
    pub csrf_token: String,
    pub registration_url: Option<String>,
    pub auth_request_id: Option<uuid::Uuid>,
}

/// EP-03: POST /sso/login 表单
#[derive(Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    pub csrf_token: String,
    pub identifier_type: String,
    pub identifier: String,
    pub password: String,
    #[serde(default)]
    pub redirect: String,
    pub flow: Option<String>,
}

/// 忘记密码页模板
#[derive(Debug, serde::Serialize)]
pub struct ForgotPasswordView {
    pub error: String,
    pub success: bool,
    pub csrf_token: String,
    pub registration: bool,
}

/// EP-07: POST /sso/forgot-password 表单
#[derive(Deserialize)]
pub struct ForgotPasswordForm {
    #[serde(default)]
    pub csrf_token: String,
    pub identifier_type: crate::service::accounts::contact::ContactChannel,
    pub identifier: String,
}

/// 重置密码页模板
#[derive(serde::Serialize)]
pub struct ResetPasswordView {
    pub flow: String,
    pub error: String,
    pub success: String,
    pub csrf_token: String,
    pub registration: bool,
}

/// EP-09: POST /sso/reset-password 表单
#[derive(Deserialize)]
pub struct ResetPasswordForm {
    #[serde(default)]
    pub csrf_token: String,
    pub flow: String,
    pub new_password: String,
    pub confirm_password: String,
}

/// 授权确认页模板
#[derive(serde::Serialize)]
pub struct ConsentView {
    pub diagnostic: bool,
    pub app_name: String,
    pub first_login: bool,
    pub session_takeover: bool,
    pub csrf_token: String,
    pub request_token: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub user_name: String,
}

/// EP-11: POST /sso/consent 表单
#[derive(Deserialize)]
pub struct ConsentForm {
    pub action: String,
    pub csrf_token: String,
    pub request_token: String,
}

/// 错误页模板
#[derive(Debug, serde::Serialize)]
pub struct ErrorView {
    pub code: String,
}

/// 社交登录命中已有账号后的确认关联页
#[derive(serde::Serialize)]
pub struct SocialLinkView {
    pub has_password: bool,
    pub can_confirm: bool,
    pub csrf_token: String,
    pub nonce: String,
    pub provider_name: String,
    pub account_email: String,
    pub error: String,
}

/// POST /sso/social/link 表单
#[derive(Deserialize)]
pub struct SocialLinkForm {
    pub csrf_token: String,
    pub nonce: String,
    #[serde(default)]
    pub password: String,
}

/// 退出确认页模板
#[derive(Debug, serde::Serialize)]
pub struct EndSessionView;

/// Account 登录页模板（与 sso/login 类似但用 account 布局）
#[derive(Debug, serde::Serialize)]
pub struct AccountLoginView {
    pub passkey_enabled: bool,
    pub error: String,
    pub providers: Vec<SocialProvider>,
    pub csrf_token: String,
    pub redirect: String,
    pub flow: Option<String>,
    pub mfa_recovery: bool,
}

#[derive(serde::Serialize)]
pub struct ConfirmLogoutView {
    pub csrf_token: String,
    pub session_id: String,
    pub id_token_hint: String,
    pub post_logout_redirect_uri: String,
    pub state: String,
}

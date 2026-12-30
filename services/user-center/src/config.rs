use pero_cache_redis::RedisConfig;
use pero_config::ParseConfigurable;
use pero_config::blocks::{FrontendConfig, LogConfig, ServerConfig};
use pero_db_seaorm::DatabaseConfig;
use pero_http_client_core::HttpClientConfig;
use pero_types::SecretString;
use pero_validate_core::{Validatable, ValidationResult};
use serde::Deserialize;

pub const ENCRYPT_KEY_CONFIG_KEY: &str = "app.encrypt_key";
pub const DASHBOARD_PAGE_SIZE: u64 = 20;

pub(crate) fn page_number(page: Option<u64>) -> u64 {
    page.unwrap_or(1).clamp(1, 1_000_000)
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseExtras {
    pub encrypt_key: SecretString,
}

pub type UserCenterDatabaseConfig = DatabaseConfig<DatabaseExtras>;

fn validate_key(key: &SecretString, field: &str) -> ValidationResult {
    let value = key.expose_secret().trim();
    pero_validate_core::min_length(value, 32, field)?;
    pero_validate_core::ensure(
        !matches!(
            value,
            "REPLACE_DATABASE_ENCRYPTION_KEY"
                | "change-me-cookie-signing-key-32bytes!!"
                | "change-me-reset-key-32bytes!!"
                | "REPLACE_WITH_RANDOM_SECRET_AT_LEAST_32_CHARS"
                | "REPLACE_WITH_A_DIFFERENT_RANDOM_SECRET_AT_LEAST_32_CHARS"
        ),
        field,
        "weak_default",
        "replace the example key with an independent random key",
    )
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SsoConfig {
    pub session_cookie_name: String,
    pub session_ttl_seconds: u64,
    pub session_idle_ttl_seconds: u64,
    pub session_touch_interval_seconds: u64,
    pub mfa_challenge_ttl_seconds: i64,
    pub primary_auth_max_age_seconds: i64,
    pub mfa_max_age_seconds: i64,
    pub cookie_secure: bool,
    pub cookie_same_site: String,
    pub cookie_domain: String,
    pub cookie_path: String,
    pub cookie_signing_secret: SecretString,
    pub base_url: String,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            session_cookie_name: "pero_sso".to_owned(),
            session_ttl_seconds: 86400,
            session_idle_ttl_seconds: 1800,
            session_touch_interval_seconds: 0,
            mfa_challenge_ttl_seconds: 300,
            primary_auth_max_age_seconds: 1800,
            mfa_max_age_seconds: 1800,
            cookie_secure: false,
            cookie_same_site: "Lax".to_owned(),
            cookie_domain: String::new(),
            cookie_path: "/".to_owned(),
            cookie_signing_secret: SecretString::new(""),
            base_url: "http://localhost:8080".to_owned(),
        }
    }
}

impl Validatable for SsoConfig {
    fn validate(&self) -> ValidationResult {
        pero_validate_core::not_blank(&self.session_cookie_name, "sso.session_cookie_name")?;
        pero_validate_core::min(self.session_ttl_seconds, 1, "sso.session_ttl_seconds")?;
        pero_validate_core::min(
            self.session_idle_ttl_seconds,
            1,
            "sso.session_idle_ttl_seconds",
        )?;
        pero_validate_core::ensure(
            self.session_touch_interval_seconds <= 30
                && self.session_touch_interval_seconds <= self.session_idle_ttl_seconds / 100,
            "sso.session_touch_interval_seconds",
            "range",
            "touch interval must not exceed 30 seconds or 1% of idle TTL",
        )?;
        pero_validate_core::min(
            self.mfa_challenge_ttl_seconds,
            1,
            "sso.mfa_challenge_ttl_seconds",
        )?;
        pero_validate_core::min(
            self.primary_auth_max_age_seconds,
            1,
            "sso.primary_auth_max_age_seconds",
        )?;
        pero_validate_core::min(self.mfa_max_age_seconds, 1, "sso.mfa_max_age_seconds")?;
        pero_validate_core::not_blank(&self.cookie_same_site, "sso.cookie_same_site")?;
        pero_validate_core::one_of(
            &self.cookie_same_site.as_str(),
            &["Lax", "Strict", "None"],
            "sso.cookie_same_site",
        )?;
        pero_validate_core::ensure(
            self.cookie_same_site != "None" || self.cookie_secure,
            "sso.cookie_secure",
            "same_site_none_requires_secure",
            "sso.cookie_secure must be true when sso.cookie_same_site is None",
        )?;
        pero_validate_core::not_blank(&self.cookie_path, "sso.cookie_path")?;
        validate_key(&self.cookie_signing_secret, "sso.cookie_signing_secret")?;
        pero_validate_core::ensure(
            pero_utils::redirect::is_valid_service_base_url(&self.base_url),
            "sso.base_url",
            "invalid_url",
            "sso.base_url must be an absolute HTTPS URL without a query or fragment (loopback HTTP is allowed)",
        )?;
        pero_validate_core::ensure(
            self.cookie_secure
                || url::Url::parse(&self.base_url).is_ok_and(|url| url.scheme() == "http"),
            "sso.cookie_secure",
            "https_requires_secure_cookie",
            "sso.cookie_secure must be true for an HTTPS base URL",
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
}

impl Validatable for OidcConfig {
    fn validate(&self) -> ValidationResult {
        pero_validate_core::ensure(
            pero_utils::redirect::is_valid_service_base_url(&self.issuer),
            "oidc.issuer",
            "invalid_url",
            "oidc.issuer must be an absolute HTTPS URL without a query or fragment (loopback HTTP is allowed)",
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OAuth2Config {
    pub upstream_jwks_cache_ttl_seconds: u64,
    pub authorization_request_ttl_seconds: u64,
    pub auth_code_ttl_seconds: u64,
}

impl Default for OAuth2Config {
    fn default() -> Self {
        Self {
            upstream_jwks_cache_ttl_seconds: 0,
            authorization_request_ttl_seconds: 600,
            auth_code_ttl_seconds: 120,
        }
    }
}

impl Validatable for OAuth2Config {
    fn validate(&self) -> ValidationResult {
        pero_validate_core::max(
            self.upstream_jwks_cache_ttl_seconds,
            300,
            "oauth2.upstream_jwks_cache_ttl_seconds",
        )?;
        pero_validate_core::min(
            self.authorization_request_ttl_seconds,
            1,
            "oauth2.authorization_request_ttl_seconds",
        )?;
        pero_validate_core::min(
            self.auth_code_ttl_seconds,
            1,
            "oauth2.auth_code_ttl_seconds",
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordConfig {
    pub min_length: u32,
    pub max_length: u32,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_digit: bool,
    pub require_special: bool,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            min_length: 8,
            max_length: 128,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_special: false,
        }
    }
}

impl Validatable for PasswordConfig {
    fn validate(&self) -> ValidationResult {
        pero_validate_core::min(self.min_length, 1, "password.min_length")?;
        pero_validate_core::max(self.min_length, self.max_length, "password.min_length")?;
        Ok(())
    }
}

impl PasswordConfig {
    pub fn validate_password(&self, password: &str) -> Result<(), String> {
        let char_count = password.chars().count();
        if char_count < self.min_length as usize {
            return Err(format!(
                "password must be at least {} characters",
                self.min_length
            ));
        }
        if char_count > self.max_length as usize {
            return Err(format!(
                "password must be at most {} characters",
                self.max_length
            ));
        }
        if self.require_uppercase && !password.chars().any(|c| c.is_uppercase()) {
            return Err("password must contain an uppercase letter".to_owned());
        }
        if self.require_lowercase && !password.chars().any(|c| c.is_lowercase()) {
            return Err("password must contain a lowercase letter".to_owned());
        }
        if self.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            return Err("password must contain a digit".to_owned());
        }
        if self.require_special && !password.chars().any(|c| !c.is_alphanumeric()) {
            return Err("password must contain a special character".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordResetConfig {
    pub signing_key: SecretString,
    pub ttl_seconds: u64,
}

impl Default for PasswordResetConfig {
    fn default() -> Self {
        Self {
            signing_key: SecretString::new(""),
            ttl_seconds: 3600,
        }
    }
}

impl Validatable for PasswordResetConfig {
    fn validate(&self) -> ValidationResult {
        validate_key(&self.signing_key, "password_reset.signing_key")?;
        pero_validate_core::min(self.ttl_seconds, 1, "password_reset.ttl_seconds")?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationConfig {
    pub smtp: Option<SmtpConfig>,
    pub sms: Option<SmsConfig>,
    pub endpoint: String,
    pub bearer_token: SecretString,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmtpConfig {
    host: String,
    port: u16,
    username: String,
    password: SecretString,
    from: String,
    /// "tls" (implicit TLS) or "starttls". Plaintext is intentionally unsupported.
    security: String,
    #[serde(skip)]
    sender: std::sync::OnceLock<Result<SmtpSender, &'static str>>,
}

#[derive(Debug, Clone)]
pub(crate) struct SmtpSender {
    pub from: lettre::message::Mailbox,
    builder: lettre::transport::smtp::AsyncSmtpTransportBuilder,
    pool: std::sync::OnceLock<lettre::AsyncSmtpTransport<lettre::Tokio1Executor>>,
}

impl SmtpSender {
    // Only the delivery worker needs a Tokio runtime and a connection pool.
    pub fn transport(&self) -> &lettre::AsyncSmtpTransport<lettre::Tokio1Executor> {
        self.pool.get_or_init(|| self.builder.clone().build())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmsConfig {
    pub account_sid: String,
    pub auth_token: SecretString,
    pub from: String,
}
impl NotificationConfig {
    pub fn available(&self, channel: &str) -> bool {
        match channel {
            "email" if self.smtp.is_some() => {
                self.smtp.as_ref().is_some_and(|c| c.sender().is_ok())
            }
            "phone" if self.sms.is_some() => self.sms.as_ref().is_some_and(|c| {
                c.account_sid.starts_with("AC")
                    && c.account_sid.len() == 34
                    && c.account_sid[2..].bytes().all(|b| b.is_ascii_hexdigit())
                    && !c.auth_token.is_empty()
                    && !c.from.is_empty()
            }),
            "email" | "phone" => {
                pero_http_client_core::is_bearer_token(self.bearer_token.expose_secret())
                    && pero_utils::redirect::validate_provider_endpoint_uri(&self.endpoint).is_ok()
            }
            _ => false,
        }
    }
}
impl SmtpConfig {
    pub(crate) fn sender(&self) -> Result<&SmtpSender, &'static str> {
        self.sender
            .get_or_init(|| self.prepare())
            .as_ref()
            .map_err(|e| *e)
    }

    fn prepare(&self) -> Result<SmtpSender, &'static str> {
        use lettre::{
            AsyncSmtpTransport, Tokio1Executor, transport::smtp::authentication::Credentials,
        };
        if self.host.is_empty() || self.port == 0 {
            return Err("smtp_not_configured");
        }
        let from = self.from.parse().map_err(|_| "smtp_invalid_from")?;
        let builder = match self.security.as_str() {
            "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&self.host),
            "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.host),
            _ => return Err("smtp_invalid_security"),
        }
        .map_err(|_| "smtp_invalid_configuration")?;
        let mut builder = builder
            .port(self.port)
            .timeout(Some(std::time::Duration::from_secs(30)));
        if !self.username.is_empty() {
            if self.password.is_empty() {
                return Err("smtp_missing_password");
            }
            builder = builder.credentials(Credentials::new(
                self.username.clone(),
                self.password.expose_secret().to_owned(),
            ));
        }
        Ok(SmtpSender {
            from,
            builder,
            pool: Default::default(),
        })
    }
}

impl Validatable for NotificationConfig {
    fn validate(&self) -> ValidationResult {
        Ok(())
    }
}

/// Database event retention in days. Zero retains the corresponding history indefinitely.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub login_event_days: u16,
    pub audit_event_days: u16,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            login_event_days: 90,
            audit_event_days: 365,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    pub database: UserCenterDatabaseConfig,
    pub redis: RedisConfig,
    #[serde(default)]
    pub sso: SsoConfig,
    #[serde(default)]
    pub oidc: OidcConfig,
    #[serde(default)]
    pub oauth2: OAuth2Config,
    #[serde(default)]
    pub password: PasswordConfig,
    #[serde(default)]
    pub password_reset: PasswordResetConfig,
    #[serde(default)]
    pub frontend: FrontendConfig,
    #[serde(default)]
    pub http_config: HttpClientConfig,
    #[serde(default)]
    pub notification: NotificationConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
}

impl ParseConfigurable for AppConfig {
    fn env_list_parse_keys() -> &'static [&'static str] {
        &[]
    }
}

impl Validatable for AppConfig {
    fn validate(&self) -> ValidationResult {
        self.server.validate()?;
        self.log.validate()?;
        self.database.validate()?;
        let encryption = &self.database.extras.encrypt_key;
        validate_key(encryption, "database.encrypt_key")?;
        self.redis.validate()?;
        self.sso.validate()?;
        self.oidc.validate()?;
        self.oauth2.validate()?;
        self.password.validate()?;
        self.password_reset.validate()?;
        let cookie = &self.sso.cookie_signing_secret;
        let reset = &self.password_reset.signing_key;
        pero_validate_core::ensure(
            encryption != cookie && encryption != reset && cookie != reset,
            "database.encrypt_key",
            "key_reuse",
            "database.encrypt_key, sso.cookie_signing_secret and password_reset.signing_key must be distinct",
        )?;
        self.http_config.validate()?;
        self.notification.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_rejects_unknown_sections_and_database_fields() {
        let config = serde_json::json!({
            "database": {"url":"postgres://user@localhost/test", "encrypt_key":"fixture"},
            "redis": {"url":"redis://localhost/"},
        });
        serde_json::from_value::<super::AppConfig>(config.clone()).unwrap();
        for section in [None, Some("database"), Some("sso"), Some("oauth2")] {
            let mut input = config.clone();
            let parent = match section {
                Some(section) => &mut input[section],
                None => &mut input,
            };
            parent["unknown_setting"] = true.into();
            assert!(
                serde_json::from_value::<super::AppConfig>(input).is_err(),
                "unknown field accepted for {section:?}"
            );
        }
    }

    #[test]
    fn gateway_availability_matches_public_https_policy() {
        let mut config = NotificationConfig {
            bearer_token: SecretString::new("test-gateway-secret"),
            ..Default::default()
        };
        for endpoint in ["", "http://example.test/notify", "https://127.0.0.1/notify"] {
            config.endpoint = endpoint.into();
            assert!(!config.available("email"));
            assert!(!config.available("phone"));
        }
        config.endpoint = "https://notifications.example.test/notify".into();
        assert!(config.available("email"));
        assert!(config.available("phone"));
        config.bearer_token = SecretString::new("invalid token");
        assert!(!config.available("email"));
        assert!(!config.available("phone"));
    }

    #[test]
    fn optional_notification_configuration_is_checked_at_send_time() {
        let config = NotificationConfig::default();
        assert!(config.validate().is_ok());
        assert!(!config.available("email"));
        assert!(!config.available("phone"));
        let mut config = config;
        config.smtp = Some(SmtpConfig::default());
        assert!(config.validate().is_ok());
        assert!(!config.available("email"));
        config.smtp = Some(SmtpConfig {
            host: "smtp.example.test".into(),
            port: 587,
            from: "Pero <notify@example.test>".into(),
            security: "starttls".into(),
            ..Default::default()
        });
        assert!(config.available("email"));
        assert!(!config.available("phone"));
    }

    #[tokio::test]
    async fn smtp_checks_share_the_sender_and_only_delivery_starts_the_pool() {
        let config: NotificationConfig = toml::from_str(
            r#"
            [smtp]
            host = "smtp.example.test"
            port = 465
            security = "tls"
            username = "sender"
            password = "smtp-test-password"
            from = "Pero <notify@example.test>"
        "#,
        )
        .unwrap();
        assert!(config.available("email"));
        let smtp = config.smtp.as_ref().unwrap();
        let sender = smtp.sender().unwrap();
        assert!(sender.pool.get().is_none());
        assert!(std::ptr::eq(
            sender.transport(),
            smtp.sender().unwrap().transport()
        ));
        assert!(!format!("{config:?}").contains("smtp-test-password"));
    }
}

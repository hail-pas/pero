use super::*;
use pero_cache_redis::RedisCacheStore;
use pero_http_client_core::HttpClientExt;
use pero_http_client_core::HttpClientHandle;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use std::time::Duration;
use uuid::Uuid;

use crate::cache::key::social_state;
use crate::db::entity::{identities, identity_providers as ip, users};
use crate::db::enums::{IdentityProviderKind, UserStatus};
use crate::db::helper::provider::{ProviderWithSecret, find_provider_with_secret};

impl<'a> SocialLoginService<'a> {
    pub fn new(
        db: &'a DatabaseConnection,
        cache: &'a RedisCacheStore,
        http_client: &'a HttpClientHandle,
        sso_config: &'a crate::config::SsoConfig,
        oauth2_config: &'a crate::config::OAuth2Config,
        jwks: &'a super::JwksCache,
    ) -> Self {
        Self {
            db,
            cache,
            http_client,
            sso_config,
            oauth2_config,
            jwks,
        }
    }

    fn adapter_for(kind: &IdentityProviderKind) -> Box<dyn adapter::SocialProviderAdapter> {
        match kind {
            IdentityProviderKind::Oauth2 | IdentityProviderKind::Oidc => {
                Box::new(oauth2_adapter::OAuth2Adapter)
            }
            IdentityProviderKind::Wechat => Box::new(wechat_adapter::WechatAdapter),
            _ => unreachable!("unsupported provider kind for social login"),
        }
    }

    pub async fn find_provider_by_code(
        &self,
        provider_code: &str,
    ) -> Result<ip::Model, SocialLoginError> {
        ip::Entity::find()
            .filter(ip::Column::Code.eq(provider_code))
            .filter(ip::Column::Kind.is_in([
                IdentityProviderKind::Oauth2,
                IdentityProviderKind::Oidc,
                IdentityProviderKind::Wechat,
            ]))
            .filter(ip::Column::Enabled.eq(true))
            .one(self.db)
            .await
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?
            .ok_or(SocialLoginError::ProviderNotFound)
    }

    pub async fn prepare_login_state(
        &self,
        provider: &ip::Model,
        redirect: &str,
        flow: LoginFlow<'_>,
    ) -> Result<PreparedLoginState, SocialLoginError> {
        crate::service::provider::validate_configuration(
            provider,
            provider.client_secret_enc.is_some(),
        )
        .map_err(|_| SocialLoginError::ProviderMisconfigured)?;
        let state_token = pero_utils::crypto::generate_token();
        let state_hash = pero_utils::crypto::sha256_hex(&state_token);

        let needs_pkce = matches!(
            provider.kind,
            IdentityProviderKind::Oauth2 | IdentityProviderKind::Oidc
        );
        let pkce = if needs_pkce {
            Some(pero_utils::oauth::pkce::PkcePair::generate())
        } else {
            None
        };

        let nonce =
            (provider.kind == IdentityProviderKind::Oidc).then(pero_utils::crypto::generate_nonce);
        let mut social_value = crate::cache::key::SocialStateValue {
            reauth_session: None,
            mfa_recovery_session: None,
            redirect: pero_utils::redirect::safe_site_redirect(redirect, "/account/profile"),
            auth_request_id: None,
            provider_id: provider.id.to_string(),
            nonce: nonce.clone(),
            code_verifier: pkce.as_ref().map(|p| p.code_verifier.clone()),
            reauthenticate_after: None,
            account_link: None,
        };
        let authorization_ttl = self.oauth2_config.authorization_request_ttl_seconds;
        let ttl_seconds = match &flow {
            LoginFlow::Reauthenticate { .. } | LoginFlow::MfaRecovery { .. } => {
                authorization_ttl.min(300)
            }
            LoginFlow::AccountLink { .. } => {
                authorization_ttl.min(self.oauth2_config.auth_code_ttl_seconds)
            }
            _ => authorization_ttl,
        };
        let select_account = matches!(
            flow,
            LoginFlow::Authorize {
                select_account: true,
                ..
            }
        ) && nonce.is_some();
        match flow {
            LoginFlow::Login => {}
            LoginFlow::Authorize { request, .. } => {
                social_value.auth_request_id = Some(request.id.to_string());
                if crate::service::oauth::requires_credential_time(request) {
                    social_value.reauthenticate_after = Some(request.created_at.unix_timestamp());
                }
            }
            LoginFlow::AccountLink {
                user_id,
                session_id,
            } => {
                social_value.account_link = Some((user_id, session_id));
            }
            LoginFlow::Reauthenticate { session_id } => {
                social_value.reauth_session = Some(session_id);
                social_value.reauthenticate_after =
                    Some(time::OffsetDateTime::now_utc().unix_timestamp());
            }
            LoginFlow::MfaRecovery { session_id } => {
                social_value.mfa_recovery_session = Some(session_id);
                social_value.reauthenticate_after =
                    Some(time::OffsetDateTime::now_utc().unix_timestamp());
            }
        }
        let force_login = social_value.reauthenticate_after.is_some();
        if force_login && provider.kind != IdentityProviderKind::Oidc {
            return Err(SocialLoginError::ProviderMisconfigured);
        }

        let auth_endpoint = provider.authorization_endpoint.as_deref().unwrap_or("");
        if auth_endpoint.is_empty()
            || pero_utils::redirect::validate_provider_endpoint_uri(auth_endpoint).is_err()
        {
            return Err(SocialLoginError::ProviderMisconfigured);
        }

        let client_id = provider.client_id.as_deref().unwrap_or("");
        let redirect_uri = helper::social_callback_url(&self.sso_config.base_url, &provider.code);
        let provider_scopes = provider.scopes.join(" ");

        let adapter = Self::adapter_for(&provider.kind);
        let mut authorize_url = adapter.build_authorize_url(&adapter::AuthorizeParams {
            endpoint: auth_endpoint.to_owned(),
            client_id: client_id.to_owned(),
            redirect_uri,
            scope: provider_scopes,
            state: state_token,
            code_challenge: pkce.map(|p| p.code_challenge),
        });

        if let Some(nonce) = nonce {
            pero_utils::encode::append_query_param(&mut authorize_url, "nonce", &nonce);
        }
        let prompt = match (force_login, select_account) {
            (true, true) => Some("login select_account"),
            (true, false) => Some("login"),
            (false, true) => Some("select_account"),
            (false, false) => None,
        };
        if let Some(prompt) = prompt {
            pero_utils::encode::append_query_param(&mut authorize_url, "prompt", prompt);
        }
        if force_login {
            pero_utils::encode::append_query_param(&mut authorize_url, "max_age", "0");
        }

        let key = social_state
            .key_with_ttl(Duration::from_secs(ttl_seconds), &state_hash)
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?;
        self.cache
            .set(key, &social_value)
            .await
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?;

        Ok(PreparedLoginState {
            state_hash,
            authorize_url,
            ttl_seconds,
        })
    }

    pub async fn validate_callback_state(
        &self,
        state_hash: &str,
        provider_code: &str,
    ) -> Result<ValidatedCallbackState, SocialLoginError> {
        let social_value = match social_state.key(state_hash) {
            Ok(key) => self
                .cache
                .take::<crate::cache::key::SocialStateValue>(key)
                .await
                .map_err(|e| SocialLoginError::Internal(e.to_string()))?,
            Err(_) => return Err(SocialLoginError::InvalidState),
        };
        let social_value = social_value.ok_or(SocialLoginError::InvalidState)?;

        let auth_request_id = match social_value.auth_request_id {
            Some(ref raw) => {
                Some(Uuid::parse_str(raw).map_err(|_| SocialLoginError::InvalidState)?)
            }
            None => None,
        };
        let provider_id = Uuid::parse_str(&social_value.provider_id)
            .map_err(|_| SocialLoginError::InvalidState)?;

        let provider = find_provider_with_secret(self.db, provider_id)
            .await
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?;
        let provider = match provider {
            Some(p) if p.provider.code == provider_code && p.provider.enabled => p,
            _ => return Err(SocialLoginError::InvalidState),
        };

        Ok(ValidatedCallbackState {
            social_value,
            provider,
            auth_request_id,
        })
    }

    pub async fn exchange_code(
        &self,
        provider: &ProviderWithSecret,
        code: &str,
        code_verifier: &Option<String>,
    ) -> Result<TokenResult, SocialLoginError> {
        let endpoint = provider
            .provider
            .token_endpoint
            .as_deref()
            .ok_or_else(|| SocialLoginError::TokenExchangeFailed("no token_endpoint".into()))?;
        pero_utils::redirect::validate_provider_endpoint_uri(endpoint)
            .map_err(|_| SocialLoginError::TokenExchangeFailed("invalid token_endpoint".into()))?;
        let client_id = provider.provider.client_id.as_deref().unwrap_or("");
        let secret = provider.client_secret.as_deref().unwrap_or("");
        let redirect =
            helper::social_callback_url(&self.sso_config.base_url, &provider.provider.code);

        let adapter = Self::adapter_for(&provider.provider.kind);
        adapter
            .exchange_code(ExchangeCodeParams {
                http_client: self.http_client,
                token_endpoint: endpoint,
                client_id,
                client_secret: secret,
                code,
                redirect_uri: &redirect,
                code_verifier: code_verifier.as_deref(),
            })
            .await
            .map_err(SocialLoginError::TokenExchangeFailed)
    }

    pub async fn fetch_userinfo(
        &self,
        provider: &ProviderWithSecret,
        token_result: &TokenResult,
        nonce: Option<&str>,
        reauthenticate_after: Option<i64>,
    ) -> Result<SocialUserInfo, SocialLoginError> {
        let oidc_claims = if provider.provider.kind == IdentityProviderKind::Oidc {
            Some(
                self.validate_oidc_token(
                    &provider.provider,
                    token_result,
                    nonce,
                    reauthenticate_after,
                )
                .await?,
            )
        } else {
            None
        };
        let endpoint = provider
            .provider
            .userinfo_endpoint
            .as_deref()
            .ok_or_else(|| SocialLoginError::UserinfoFailed("no userinfo_endpoint".into()))?;
        pero_utils::redirect::validate_provider_endpoint_uri(endpoint)
            .map_err(|_| SocialLoginError::UserinfoFailed("invalid userinfo_endpoint".into()))?;

        let adapter = Self::adapter_for(&provider.provider.kind);
        let adapter_info = adapter
            .fetch_userinfo(self.http_client, endpoint, token_result)
            .await
            .map_err(SocialLoginError::UserinfoFailed)?;

        let authenticated_at = oidc_claims
            .as_ref()
            .and_then(|claims| claims.get("auth_time")?.as_i64())
            .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
            .map(|at| at.min(time::OffsetDateTime::now_utc()));
        if let Some(claims) = oidc_claims
            && claims.get("sub").and_then(serde_json::Value::as_str)
                != Some(adapter_info.sub.as_str())
        {
            return Err(SocialLoginError::UserinfoFailed(
                "upstream subject mismatch".into(),
            ));
        }
        if adapter_info.sub.is_empty() {
            return Err(SocialLoginError::UserinfoFailed("missing subject".into()));
        }
        let mut email = adapter_info.email;
        let mut email_verified = adapter_info.email_verified;

        if email.is_none()
            && matches!(
                provider.provider.kind,
                IdentityProviderKind::Oauth2 | IdentityProviderKind::Oidc
            )
            && let Some((e, v)) = self
                .fetch_provider_emails(provider, &token_result.access_token)
                .await?
        {
            email = Some(e);
            email_verified = v;
        }

        Ok(SocialUserInfo {
            authenticated_at,
            sub: adapter_info.sub,
            email,
            email_verified,
            name: adapter_info.name,
            avatar_url: adapter_info.avatar_url,
            profile_extra: adapter_info.profile_extra,
        })
    }

    async fn fetch_provider_emails(
        &self,
        provider: &ProviderWithSecret,
        access_token: &str,
    ) -> Result<Option<(String, bool)>, SocialLoginError> {
        let endpoint = match provider
            .provider
            .settings
            .get("emails_endpoint")
            .and_then(|v| v.as_str())
        {
            Some(e) => e,
            None => return Ok(None),
        };
        pero_utils::redirect::validate_provider_endpoint_uri(endpoint)
            .map_err(|_| SocialLoginError::UserinfoFailed("invalid emails_endpoint".into()))?;
        let resp = self
            .http_client
            .get(endpoint)
            .header(
                http::header::USER_AGENT,
                http::HeaderValue::from_static("Pero/1.0"),
            )
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| SocialLoginError::UserinfoFailed(format!("emails fetch: {e}")))?;
        let emails: serde_json::Value = resp
            .json()
            .map_err(|e| SocialLoginError::UserinfoFailed(format!("emails parse: {e}")))?;
        let Some(list) = emails.as_array() else {
            return Ok(None);
        };
        for entry in list {
            let is_primary = entry
                .get("primary")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let is_verified = entry
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_primary && let Some(addr) = helper::str_field(entry, "email") {
                return Ok(Some((addr, is_verified)));
            }
        }
        for entry in list {
            let is_verified = entry
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_verified && let Some(addr) = helper::str_field(entry, "email") {
                return Ok(Some((addr, true)));
            }
        }
        Ok(None)
    }

    pub async fn resolve_identity(
        &self,
        provider: &ProviderWithSecret,
        info: &SocialUserInfo,
        auth_request_id: Option<Uuid>,
        redirect: &str,
        purpose: LoginPurpose,
    ) -> Result<IdentityResolution, SocialLoginError> {
        let existing = identities::Entity::find()
            .filter(identities::Column::ProviderId.eq(provider.provider.id))
            .filter(identities::Column::Subject.eq(&info.sub))
            .filter(identities::Column::UnboundAt.is_null())
            .one(self.db)
            .await
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?;

        if let Some(identity) = existing {
            if purpose == LoginPurpose::Registration {
                return Ok(IdentityResolution::AlreadyBound);
            }
            if matches!(purpose, LoginPurpose::BoundAccount(user_id) if identity.user_id != user_id)
            {
                return Ok(IdentityResolution::NeedsRegistration);
            }
            let user = users::Entity::find_by_id(identity.user_id)
                .one(self.db)
                .await
                .map_err(|e| SocialLoginError::Internal(e.to_string()))?
                .ok_or_else(|| SocialLoginError::Internal("user not found".into()))?;
            if user.deleted_at.is_some() || user.status != UserStatus::Active {
                return Err(SocialLoginError::Internal("user unavailable".into()));
            }
            let id = identity.id;
            let now = time::OffsetDateTime::now_utc();
            let mut a: identities::ActiveModel = identity.into();
            a.profile = Set(info.profile());
            a.last_login_at = Set(Some(now));
            a.update(self.db)
                .await
                .map_err(|e| SocialLoginError::Internal(e.to_string()))?;
            return Ok(IdentityResolution::Resolved {
                user_id: user.id,
                identity_id: id,
            });
        }

        if info.sub.is_empty() {
            return Err(SocialLoginError::Internal("no subject".into()));
        }

        if purpose == LoginPurpose::Login
            && let Some(user) = self.find_social_link_user(info).await?
        {
            let nonce = self
                .create_social_link(provider, info, &user, auth_request_id, redirect)
                .await?;
            return Ok(IdentityResolution::NeedsAccountLink { nonce });
        }

        Ok(IdentityResolution::NeedsRegistration)
    }

    pub async fn find_social_link_user(
        &self,
        info: &SocialUserInfo,
    ) -> Result<Option<users::Model>, SocialLoginError> {
        if !info.email_verified {
            return Ok(None);
        }

        let Some(email) = info
            .email
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };

        let user = users::Entity::find()
            .filter(users::Column::Email.eq(email))
            .filter(users::Column::DeletedAt.is_null())
            .one(self.db)
            .await
            .map_err(|e| SocialLoginError::Internal(e.to_string()))?;

        match user {
            Some(u) if u.status == UserStatus::Active => Ok(Some(u)),
            Some(_) => Err(SocialLoginError::Internal("user unavailable".into())),
            None => Ok(None),
        }
    }
}

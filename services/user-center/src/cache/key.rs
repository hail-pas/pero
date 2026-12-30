use crate::service::authentication::passkey;
use pero_cache_redis::cache_key_specs;
use serde::{Deserialize, Serialize};

cache_key_specs! {
    error = pero_error::AppError;

    pub passkey_login: PasskeyLoginKey => crate::web::sso::passkey::Login {
        pattern: "passkey:login:{hash}", ttl: 120, args: (hash: &str),
    }
    pub passkey_reauth: PasskeyReauthKey => passkey::Reauthentication {
        pattern: "passkey:reauth:v1:{hash}", ttl: 120, args: (hash: &str),
    }
    pub passkey_reauth_attempt: PasskeyReauthAttemptKey => u32 {
        pattern: "passkey:reauth-attempt:{user}", ttl: 300, args: (user: &str),
    }
    pub passkey_attempt: PasskeyAttemptKey => u32 {
        pattern: "passkey:attempt:{user}", ttl: 300, args: (user: &str),
    }
    pub passkey_registration: PasskeyRegistrationKey => passkey::Registration {
        pattern: "passkey:register:{hash}", ttl: 120, args: (hash: &str),
    }

    pub integration_test: IntegrationTestKey => IntegrationTestValue {
        pattern: "integration_test:v2:{hash}", ttl: 600, args: (hash: &str),
    }

    pub mfa_attempt: MfaAttemptKey => u32 { pattern: "mfa_attempt:{user}", ttl: 300, args: (user: &str), }

    pub pending_req: PendingReqKey => PendingReqValue {
        pattern: "pending_req:{nonce}",
        ttl: 600,
        args: (nonce: &str),
    }

    pub social_state: SocialStateKey => SocialStateValue {
        pattern: "social:{state_hash}",
        ttl: 600,
        args: (state_hash: &str),
    }

    pub social_link: SocialLinkKey => SocialLinkValue {
        pattern: "social_link:{nonce}",
        ttl: 600,
        args: (nonce: &str),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReqValue {
    pub auth_request_id: uuid::Uuid,
    pub step: PendingReqStep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingReqStep {
    Login {
        expected_user: Option<uuid::Uuid>,
        select_account: bool,
    },
    Mfa {
        user_id: uuid::Uuid,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SocialStateValue {
    pub reauth_session: Option<uuid::Uuid>,
    pub mfa_recovery_session: Option<uuid::Uuid>,
    pub redirect: String,
    pub auth_request_id: Option<uuid::Uuid>,
    pub account_link: Option<(uuid::Uuid, uuid::Uuid)>,
    pub provider_id: uuid::Uuid,
    pub provider_updated_at: time::OffsetDateTime,
    pub nonce: Option<String>,
    pub code_verifier: Option<String>,
    pub reauthenticate_after: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialLinkValue {
    pub redirect: String,
    pub auth_request_id: Option<uuid::Uuid>,
    pub user_id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub provider_updated_at: time::OffsetDateTime,
    pub provider_name: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IntegrationTestValue {
    pub binding: DiagnosticBinding,
    pub user_id: uuid::Uuid,
    pub session_id: uuid::Uuid,
    pub app_id: uuid::Uuid,
    pub client_id: uuid::Uuid,
    pub verifier: String,
    pub nonce: String,
    pub code: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DiagnosticBinding {
    pub request_id: uuid::Uuid,
    pub expires_at: i64,
    pub client_version: i64,
    pub access_version: i64,
    pub workspace: DiagnosticWorkspace,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticWorkspace {
    System,
    Tenant {
        id: uuid::Uuid,
        version: i64,
        member_version: i64,
    },
}

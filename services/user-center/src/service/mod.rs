pub mod access;
pub(crate) mod access_diagnostics;
pub mod access_group;
pub mod account;
pub mod account_security;
pub mod account_sync;
pub mod admin;
pub mod admin_sessions;
pub mod app;
pub mod app_session;
pub mod application_request;
pub mod client;
pub mod contact;
pub(crate) mod delivery;
pub(crate) mod device;
pub mod enrollment;
pub mod integration;
pub mod keys;
pub mod login;
pub mod logout;
pub mod mfa;
pub mod monitor;
pub mod notify;
pub mod oauth;
pub mod passkey;
pub mod password;
pub(crate) mod portal;
pub mod provider;
pub mod recovery;
pub mod resync;
pub mod scope;
pub mod security;
pub mod session;
pub mod social;
pub mod token;
pub mod user;
pub mod verification;

#[derive(Debug, thiserror::Error)]
pub enum ManagementError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Validation(String),
    #[error("Management dependency unavailable")]
    Dependency(sea_orm::DbErr),
    #[error("Credential processing unavailable")]
    Credential(#[from] pero_error::AppError),
}

impl From<sea_orm::DbErr> for ManagementError {
    fn from(error: sea_orm::DbErr) -> Self {
        if crate::db::error::is_unique_violation(&error) {
            Self::Invalid("update_failed")
        } else {
            Self::Dependency(error)
        }
    }
}

pub mod tenant;
pub mod tenant_admin;
pub mod tenant_application;
pub mod tenant_context;
pub mod tenant_policy;
pub mod token_status;

pub mod backchannel;

pub mod permissions;

//! Service domains shared by the HTTP handlers, workers and library consumers.
pub mod accounts;
pub mod administration;
pub mod admission;
pub mod applications;
pub mod authentication;
pub mod messaging;
pub mod monitor;
pub mod oauth2;
pub mod organizations;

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

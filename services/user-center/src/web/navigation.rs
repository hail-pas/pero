use sea_orm::DatabaseConnection;

use crate::db::entity::users;
use crate::service::{
    ManagementError,
    permissions::{self, Access, Permission},
};
use crate::web::util::UserInfo;

/// One navigation contract for home, account pages and authorized dashboard pages.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UserLayout {
    pub user_username: String,
    pub user_name: String,
    pub user_avatar_url: String,
    pub can_access_dashboard: bool,
    pub has_visible_apps: bool,
    pub admin_access: Option<Access>,
}

impl UserLayout {
    pub async fn from_user(
        db: &DatabaseConnection,
        user: &users::Model,
    ) -> Result<Self, sea_orm::DbErr> {
        let access = match permissions::load(db, user.id).await {
            Ok(access) => Some(access),
            Err(ManagementError::Invalid("forbidden")) => None,
            Err(ManagementError::Dependency(error)) => return Err(error),
            Err(error) => return Err(sea_orm::DbErr::Custom(error.to_string())),
        };
        Ok(Self::build(user, access))
    }

    pub(super) fn build(user: &users::Model, access: Option<Access>) -> Self {
        let info = UserInfo::from_user(user);
        Self {
            user_username: info.username,
            user_name: info.name,
            user_avatar_url: info.avatar_url,
            can_access_dashboard: access.is_some(),
            has_visible_apps: access
                .as_ref()
                .is_some_and(|access| access.has_app_permission(Permission::AppsRead)),
            admin_access: access,
        }
    }
}

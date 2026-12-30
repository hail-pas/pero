use crate::{
    db::{
        entity::{
            apps, identity_provider_keys, identity_providers, oauth_clients, user_app_access, users,
        },
        enums::{CommonStatus, UserStatus},
    },
    service::{
        administration::permissions::{Access, Permission as P},
        admission::application_request::PENDING_REQUESTS,
    },
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, ExprTrait, QueryFilter, QueryOrder,
    QuerySelect, sea_query::Expr,
};
use uuid::Uuid;

fn non_empty(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

// === Apps ===

#[derive(sea_orm::FromQueryResult)]
pub struct AppWithCategory {
    #[sea_orm(nested)]
    pub app: apps::Model,
    pub category: Option<String>,
}

pub async fn list_apps(
    db: &DatabaseConnection,
    page: u64,
    q: &str,
    status: &str,
    access: &Access,
    pending_for: Option<Uuid>,
) -> Result<(Vec<AppWithCategory>, u64), DbErr> {
    let mut query = apps::Entity::find()
        .order_by_desc(apps::Column::CreatedAt)
        .order_by_desc(apps::Column::Id);
    if !access.super_admin || pending_for.is_some() {
        query = query.filter(apps::Column::System.eq(false));
    }
    if !access.super_admin {
        let permission = if pending_for.is_some() {
            P::AppsMembersManage
        } else {
            P::AppsRead
        };
        query = query.filter(apps::Column::Id.is_in(access.app_ids(permission)));
    }

    if let Some(reviewer) = pending_for {
        query = query.filter(Expr::cust_with_values(
            format!(
                "EXISTS (SELECT 1 FROM current_app_requests r
                         WHERE r.app_id = apps.id AND {PENDING_REQUESTS})"
            ),
            [sea_orm::Value::from(access.super_admin), reviewer.into()],
        ));
    }

    if let Some(s) = non_empty(status)
        && let Ok(v) = CommonStatus::try_from_str(s)
    {
        query = query.filter(apps::Column::Status.eq(v));
    }
    if let Some(search) = non_empty(q) {
        let pattern = format!("%{}%", escape_like(search));
        query = query.filter(
            Expr::col(apps::Column::Code)
                .like(&pattern)
                .or(Expr::col(apps::Column::Name).like(&pattern)),
        );
    }

    let query = query
        .expr_as(
            Expr::cust(
                "(SELECT c.name::text FROM app_portal_settings s
                  JOIN portal_categories c ON c.id=s.category_id AND c.enabled
                  WHERE s.app_id=apps.id)",
            ),
            "category",
        )
        .into_model::<AppWithCategory>();
    crate::db::page(db, query, page).await
}

pub async fn find_app_by_id(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<Option<apps::Model>, DbErr> {
    apps::Entity::find_by_id(id).one(db).await
}

pub async fn list_clients_by_app(
    db: &DatabaseConnection,
    app_id: Uuid,
) -> Result<Vec<oauth_clients::Model>, DbErr> {
    oauth_clients::Entity::find()
        .filter(oauth_clients::Column::AppId.eq(app_id))
        .order_by_asc(oauth_clients::Column::CreatedAt)
        .order_by_asc(oauth_clients::Column::Id)
        .all(db)
        .await
}

// === Users ===

pub(crate) fn visible_users(access: &Access) -> sea_orm::Select<users::Entity> {
    let mut query = users::Entity::find().filter(users::Column::DeletedAt.is_null());
    if !access.super_admin {
        query = query.filter(Expr::cust(
            "NOT EXISTS (SELECT 1 FROM admin_roles r WHERE r.user_id=users.id)",
        ));
    }
    query
}

pub async fn list_users(
    db: &DatabaseConnection,
    page: u64,
    q: &str,
    status: &str,
    access: &Access,
) -> Result<(Vec<users::Model>, u64), DbErr> {
    let mut query = visible_users(access)
        .order_by_desc(users::Column::CreatedAt)
        .order_by_desc(users::Column::Id);
    if let Some(s) = non_empty(status)
        && let Ok(v) = UserStatus::try_from_str(s)
    {
        query = query.filter(users::Column::Status.eq(v));
    }
    if let Some(search) = non_empty(q) {
        let pattern = format!("%{}%", escape_like(search));
        let mut search = Expr::col(users::Column::Username).like(&pattern);
        if access.can_global(P::UsersSensitiveRead) {
            search = search
                .or(Expr::col(users::Column::Email).like(&pattern))
                .or(Expr::col(users::Column::Phone).like(&pattern));
        }
        query = query.filter(search);
    }

    crate::db::page(db, query, page).await
}

pub async fn find_user_by_id(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<Option<users::Model>, DbErr> {
    users::Entity::find_by_id(id).one(db).await
}

#[derive(Debug, sea_orm::FromQueryResult, serde::Serialize)]
pub struct UserIdentityRow {
    pub id: uuid::Uuid,
    pub kind: String,
    pub provider_name: String,
    pub provider_code: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<time::OffsetDateTime>,
}

pub async fn list_user_identities(
    db: &DatabaseConnection,
    user_id: Uuid,
) -> Result<Vec<UserIdentityRow>, DbErr> {
    use sea_orm::FromQueryResult;
    UserIdentityRow::find_by_statement(crate::db::pg(
        "SELECT i.id, i.kind::text, i.last_login_at, p.name AS provider_name, p.code::text AS provider_code
         FROM identities i JOIN identity_providers p ON p.id=i.provider_id
         WHERE i.user_id=$1 AND i.unbound_at IS NULL ORDER BY i.created_at, i.id",
        [user_id.into()],
    ))
    .all(db)
    .await
}

#[derive(Debug, Clone, serde::Serialize, sea_orm::FromQueryResult)]
pub struct UserAccessRow {
    pub access_revision: i64,
    pub direct: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub until: Option<time::OffsetDateTime>,
    pub app_id: uuid::Uuid,
    pub app_code: String,
    pub app_name: String,
    pub app_logo_url: Option<String>,
    pub status: String,
}

pub async fn list_user_access(
    db: &DatabaseConnection,
    user_id: Uuid,
    access: &Access,
) -> Result<Vec<UserAccessRow>, DbErr> {
    let mut query = super::user::effective_app_access()
        .filter(user_app_access::Column::AdmissionOrigin.ne("none"));
    if !access.super_admin {
        query =
            query.filter(user_app_access::Column::AppId.is_in(access.app_ids(P::AppsMembersRead)));
    }
    query
        .filter(user_app_access::Column::UserId.eq(user_id))
        .inner_join(apps::Entity)
        .select_only()
        .columns([
            user_app_access::Column::AccessRevision,
            user_app_access::Column::AppId,
        ])
        .expr_as(
            Expr::cust("user_app_access.direct_source IS NOT NULL"),
            "direct",
        )
        .column_as(user_app_access::Column::ExplicitUntil, "until")
        .expr_as(Expr::cust("user_app_access.status::text"), "status")
        .expr_as(Expr::cust("apps.code::text"), "app_code")
        .column_as(apps::Column::Name, "app_name")
        .column_as(apps::Column::LogoUrl, "app_logo_url")
        .order_by_asc(apps::Column::Name)
        .order_by_asc(apps::Column::Id)
        .into_model::<UserAccessRow>()
        .all(db)
        .await
}

pub async fn list_all_apps_brief(
    db: &DatabaseConnection,
    access: Option<&Access>,
) -> Result<Vec<(Uuid, String, String, bool)>, DbErr> {
    let mut query = apps::Entity::find();
    if !access.is_some_and(|access| access.super_admin) {
        query = query.filter(apps::Column::System.eq(false));
    }
    if let Some(access) = access.filter(|a| !a.super_admin) {
        query = query.filter(apps::Column::Id.is_in(access.app_ids(P::AppsMembersManage)));
    }
    if access.is_some() {
        query = query.filter(apps::Column::Status.eq(CommonStatus::Active));
    }
    query
        .select_only()
        .columns([
            apps::Column::Id,
            apps::Column::Code,
            apps::Column::Name,
            apps::Column::System,
        ])
        .order_by_asc(apps::Column::Name)
        .into_tuple()
        .all(db)
        .await
}

// === Providers ===

pub async fn list_providers(
    db: &DatabaseConnection,
    page: u64,
) -> Result<(Vec<identity_providers::Model>, u64), DbErr> {
    let query = identity_providers::Entity::find()
        .order_by_asc(identity_providers::Column::CreatedAt)
        .order_by_asc(identity_providers::Column::Id);
    crate::db::page(db, query, page).await
}

pub async fn find_provider_by_id(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<Option<identity_providers::Model>, DbErr> {
    identity_providers::Entity::find_by_id(id).one(db).await
}

pub async fn list_keys_by_provider(
    db: &DatabaseConnection,
    provider_id: Uuid,
) -> Result<Vec<identity_provider_keys::Model>, DbErr> {
    identity_provider_keys::Entity::find()
        .filter(identity_provider_keys::Column::ProviderId.eq(provider_id))
        .order_by_desc(identity_provider_keys::Column::CreatedAt)
        .order_by_desc(identity_provider_keys::Column::Id)
        .all(db)
        .await
}

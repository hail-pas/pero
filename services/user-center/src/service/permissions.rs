//! Fixed permission catalog and explicit application grants. Always read from the primary DB.
use super::{ManagementError, security as sec};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, FromQueryResult, QueryFilter,
    QuerySelect, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "users.read")]
    UsersRead,
    #[serde(rename = "users.sensitive.read")]
    UsersSensitiveRead,
    #[serde(rename = "users.create")]
    UsersCreate,
    #[serde(rename = "users.update")]
    UsersUpdate,
    #[serde(rename = "users.contact.update")]
    UsersContactUpdate,
    #[serde(rename = "users.status.update")]
    UsersStatusUpdate,
    #[serde(rename = "users.password.reset")]
    UsersPasswordReset,
    #[serde(rename = "apps.read")]
    AppsRead,
    #[serde(rename = "apps.manage")]
    AppsManage,
    #[serde(rename = "clients.read")]
    ClientsRead,
    #[serde(rename = "clients.manage")]
    ClientsManage,
    #[serde(rename = "clients.secret.rotate")]
    ClientsSecretRotate,
    #[serde(rename = "apps.members.read")]
    AppsMembersRead,
    #[serde(rename = "apps.members.manage")]
    AppsMembersManage,
    #[serde(rename = "providers.read")]
    ProvidersRead,
    #[serde(rename = "events.read")]
    EventsRead,
    #[serde(rename = "audit.read")]
    AuditRead,
    #[serde(rename = "notifications.read")]
    NotificationsRead,
    #[serde(rename = "notifications.retry")]
    NotificationsRetry,
}
impl Permission {
    pub fn code(self) -> &'static str {
        match self {
            Self::UsersRead => "users.read",
            Self::UsersSensitiveRead => "users.sensitive.read",
            Self::UsersCreate => "users.create",
            Self::UsersUpdate => "users.update",
            Self::UsersContactUpdate => "users.contact.update",
            Self::UsersStatusUpdate => "users.status.update",
            Self::UsersPasswordReset => "users.password.reset",
            Self::AppsRead => "apps.read",
            Self::AppsManage => "apps.manage",
            Self::ClientsRead => "clients.read",
            Self::ClientsManage => "clients.manage",
            Self::ClientsSecretRotate => "clients.secret.rotate",
            Self::AppsMembersRead => "apps.members.read",
            Self::AppsMembersManage => "apps.members.manage",
            Self::ProvidersRead => "providers.read",
            Self::EventsRead => "events.read",
            Self::AuditRead => "audit.read",
            Self::NotificationsRead => "notifications.read",
            Self::NotificationsRetry => "notifications.retry",
        }
    }
    pub fn is_app(self) -> bool {
        matches!(
            self,
            Self::AppsRead
                | Self::AppsManage
                | Self::ClientsRead
                | Self::ClientsManage
                | Self::ClientsSecretRotate
                | Self::AppsMembersRead
                | Self::AppsMembersManage
        )
    }
    pub fn dependencies(self) -> &'static [Self] {
        match self {
            Self::UsersRead => &[],
            Self::UsersSensitiveRead => &[Self::UsersRead],
            Self::UsersCreate => &[Self::UsersRead],
            Self::UsersUpdate => &[Self::UsersRead],
            Self::UsersContactUpdate => &[Self::UsersRead, Self::UsersSensitiveRead],
            Self::UsersStatusUpdate => &[Self::UsersRead],
            Self::UsersPasswordReset => &[Self::UsersRead],
            Self::AppsRead => &[],
            Self::AppsManage => &[Self::AppsRead],
            Self::ClientsRead => &[Self::AppsRead],
            Self::ClientsManage => &[Self::ClientsRead],
            Self::ClientsSecretRotate => &[Self::ClientsRead],
            Self::AppsMembersRead => &[Self::AppsRead],
            Self::AppsMembersManage => &[Self::AppsMembersRead],
            Self::ProvidersRead => &[],
            Self::EventsRead => &[],
            Self::AuditRead => &[],
            Self::NotificationsRead => &[],
            Self::NotificationsRetry => &[Self::NotificationsRead],
        }
    }
}
pub fn catalog() -> serde_json::Value {
    use Permission::*;
    let definitions = [
        (UsersRead, "用户查询", ""),
        (UsersSensitiveRead, "完整联系方式", ""),
        (UsersCreate, "创建用户", ""),
        (UsersUpdate, "修改资料", ""),
        (UsersContactUpdate, "修改联系方式", ""),
        (UsersStatusUpdate, "启停账户", ""),
        (UsersPasswordReset, "重置密码", ""),
        (AppsRead, "应用查询", ""),
        (AppsManage, "应用管理", "高影响：可编辑应用资料及启停应用"),
        (ClientsRead, "客户端查询", ""),
        (
            ClientsManage,
            "客户端管理",
            "高影响：可修改登录回调、scope、类型及创建客户端密钥",
        ),
        (ClientsSecretRotate, "客户端密钥轮换", ""),
        (AppsMembersRead, "成员查询", ""),
        (AppsMembersManage, "成员管理", ""),
        (ProvidersRead, "提供方摘要", ""),
        (EventsRead, "全局登录记录", "包含 IP 等全局敏感元数据"),
        (AuditRead, "全局操作审计", ""),
        (NotificationsRead, "通知记录", ""),
        (NotificationsRetry, "重试通知", ""),
    ];
    serde_json::Value::Array(definitions.into_iter().map(|(permission,name,risk)|serde_json::json!({"code":permission,"scope":if permission.is_app(){"app"}else{"global"},"group":permission.code().split('.').next(),"name":name,"risk":risk,"dependencies":permission.dependencies()})).collect())
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, sea_orm::FromJsonQueryResult)]
pub struct Grants {
    pub revision: i64,
    pub global_permissions: BTreeSet<Permission>,
    pub app_grants: BTreeMap<Uuid, BTreeSet<Permission>>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Access {
    pub super_admin: bool,
    #[serde(flatten)]
    pub grants: Grants,
}
impl Access {
    pub fn can_global(&self, p: Permission) -> bool {
        !p.is_app() && (self.super_admin || self.grants.global_permissions.contains(&p))
    }
    pub fn can_app(&self, id: Uuid, p: Permission) -> bool {
        p.is_app()
            && (self.super_admin
                || self
                    .grants
                    .app_grants
                    .get(&id)
                    .is_some_and(|s| s.contains(&p)))
    }
    pub fn has_app_permission(&self, p: Permission) -> bool {
        p.is_app()
            && (self.super_admin || self.grants.app_grants.values().any(|set| set.contains(&p)))
    }
    pub fn app_ids(&self, p: Permission) -> Vec<Uuid> {
        self.grants
            .app_grants
            .iter()
            .filter(|(_, s)| s.contains(&p))
            .map(|(id, _)| *id)
            .collect()
    }
    pub fn require_global(&self, p: Permission) -> Result<(), ManagementError> {
        if self.can_global(p) {
            Ok(())
        } else {
            Err(ManagementError::Invalid("forbidden"))
        }
    }
    pub fn require_app(&self, id: Uuid, p: Permission) -> Result<(), ManagementError> {
        if !self.can_app(id, Permission::AppsRead) {
            return Err(ManagementError::Invalid("not_found"));
        }
        if self.can_app(id, p) {
            Ok(())
        } else {
            Err(ManagementError::Invalid("forbidden"))
        }
    }
}
/// Read a role's revision and permission sets in one PostgreSQL snapshot.
/// The outer query supplies the admin_roles row as r.
pub(crate) const GRANTS_SQL: &str = "CASE WHEN r.role='admin' THEN jsonb_build_object(
    'revision', r.permission_revision,
    'global_permissions', ARRAY(SELECT permission FROM admin_permissions WHERE user_id=r.user_id),
    'app_grants', COALESCE((
        SELECT jsonb_object_agg(app_id, permissions) FROM (
            SELECT g.app_id, array_agg(g.permission) AS permissions
            FROM admin_app_permissions g JOIN apps a ON a.id=g.app_id
            WHERE g.user_id=r.user_id AND NOT a.system GROUP BY g.app_id
        ) AS per_app
    ), '{}'::jsonb)
) END";

pub async fn load<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<Access, ManagementError> {
    #[derive(FromQueryResult)]
    struct Role {
        role: String,
        grants: Option<Grants>,
    }
    let row = Role::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("SELECT r.role, {GRANTS_SQL} AS grants FROM admin_roles r WHERE r.user_id=$1"),
        [user.into()],
    ))
    .one(db)
    .await?
    .ok_or(ManagementError::Invalid("forbidden"))?;
    match (row.role.as_str(), row.grants) {
        ("super_admin", None) => Ok(Access {
            super_admin: true,
            ..Default::default()
        }),
        ("admin", Some(grants)) => {
            validate(&grants)?;
            Ok(Access {
                super_admin: false,
                grants,
            })
        }
        _ => Err(ManagementError::Invalid("forbidden")),
    }
}
fn validate(g: &Grants) -> Result<(), ManagementError> {
    for (set, app) in std::iter::once((&g.global_permissions, false))
        .chain(g.app_grants.values().map(|s| (s, true)))
    {
        for p in set {
            if p.is_app() != app || p.dependencies().iter().any(|d| !set.contains(d)) {
                return Err(ManagementError::Invalid("invalid_permission_dependencies"));
            }
        }
    }
    Ok(())
}
/// A trusted session supplied by the dashboard extractor, never deserialized from input.
#[derive(Clone)]
pub struct Actor {
    pub session: crate::state::session::SsoSession,
    pub recent_auth: sec::RecentAuthPolicy,
}
pub async fn authorize(
    db: &sea_orm::DatabaseTransaction,
    actor: &Actor,
) -> Result<Access, ManagementError> {
    super::admin::lock_policy(db).await?;
    // Protect the actor from credential/status changes without blocking token
    // issuance, which locks app/access rows before taking a shared user lock.
    let user = crate::db::entity::users::Entity::find_by_id(actor.session.user_id)
        .filter(crate::db::entity::users::Column::DeletedAt.is_null())
        .lock_shared()
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("forbidden"))?;
    if user.status != crate::db::enums::UserStatus::Active || !sec::mfa_enabled(db, user.id).await?
    {
        return Err(ManagementError::Invalid("forbidden"));
    }
    use crate::db::entity::sso_sessions;
    let now = time::OffsetDateTime::now_utc();
    let policy = actor.recent_auth;
    let session = policy
        .valid_sessions(now)
        .filter(sso_sessions::Column::Id.eq(actor.session.id))
        .filter(sso_sessions::Column::UserId.eq(user.id))
        .lock_shared()
        .one(db)
        .await?;
    let Some(session) = session.filter(|s| s.mfa_required) else {
        return Err(ManagementError::Invalid("forbidden"));
    };
    policy.require_sensitive(&session, time::OffsetDateTime::now_utc())?;
    load(db, user.id).await
}
pub async fn require_super(
    db: &sea_orm::DatabaseTransaction,
    actor: &Actor,
) -> Result<(), ManagementError> {
    if !authorize(db, actor).await?.super_admin {
        return Err(ManagementError::Invalid("forbidden"));
    }
    Ok(())
}
pub async fn protect_user<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    id: Uuid,
) -> Result<(), ManagementError> {
    if !access.super_admin && sec::role(db, id).await?.is_some() {
        return Err(ManagementError::Invalid("not_found"));
    }
    Ok(())
}
pub async fn app<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    id: Uuid,
    p: Permission,
) -> Result<(), ManagementError> {
    let a = crate::db::entity::apps::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if a.system && !access.super_admin {
        return Err(ManagementError::Invalid("not_found"));
    }
    access.require_app(id, p)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantInput {
    pub app_id: Uuid,
    pub permissions: BTreeSet<Permission>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replace {
    pub revision: i64,
    pub global_permissions: BTreeSet<Permission>,
    pub app_grants: Vec<GrantInput>,
    pub csrf_token: String,
}
pub async fn replace(
    db: &sea_orm::DatabaseConnection,
    actor: &Actor,
    target: Uuid,
    input: Replace,
    audit_id: Uuid,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    let access = authorize(&txn, actor).await?;
    if !access.super_admin {
        return Err(ManagementError::Invalid("forbidden"));
    }
    let user = super::password::PasswordIdentityService::lock_user(&txn, target).await?;
    if user.status != crate::db::enums::UserStatus::Active
        || user.deleted_at.is_some()
        || sec::role(&txn, target).await?.as_deref() != Some("admin")
    {
        return Err(ManagementError::Invalid("not_found"));
    }
    let before = load(&txn, target).await?.grants;
    if before.revision != input.revision {
        return Err(ManagementError::Invalid("permission_revision_conflict"));
    }
    let mut after = Grants {
        global_permissions: input.global_permissions,
        ..Default::default()
    };
    for grant in input.app_grants {
        if grant.permissions.is_empty()
            || after
                .app_grants
                .insert(grant.app_id, grant.permissions)
                .is_some()
        {
            return Err(ManagementError::Invalid("invalid_request"));
        }
    }
    validate(&after)?;
    if before.global_permissions == after.global_permissions
        && before.app_grants == after.app_grants
    {
        return Ok(());
    }
    if !after.app_grants.is_empty() {
        let app_ids: Vec<_> = after.app_grants.keys().copied().collect();
        let apps = txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT count(*) AS total, count(*) FILTER (WHERE system) AS protected
             FROM apps WHERE id = ANY($1::uuid[])",
                [app_ids.into()],
            ))
            .await?
            .ok_or(ManagementError::Invalid("not_found"))?;
        if apps.try_get::<i64>("", "total")? != after.app_grants.len() as i64 {
            return Err(ManagementError::Invalid("not_found"));
        }
        if apps.try_get::<i64>("", "protected")? > 0 {
            return Err(ManagementError::Invalid("invalid_request"));
        }
    }
    sec::execute(
        &txn,
        "DELETE FROM admin_permissions WHERE user_id=$1",
        vec![target.into()],
    )
    .await?;
    sec::execute(
        &txn,
        "DELETE FROM admin_app_permissions WHERE user_id=$1",
        vec![target.into()],
    )
    .await?;
    if !after.global_permissions.is_empty() {
        let codes: Vec<_> = after
            .global_permissions
            .iter()
            .map(|p| p.code().to_owned())
            .collect();
        sec::execute(
            &txn,
            "INSERT INTO admin_permissions(user_id,permission) SELECT $1, unnest($2::text[])",
            vec![target.into(), codes.into()],
        )
        .await?;
    }
    if !after.app_grants.is_empty() {
        let (ids, codes): (Vec<_>, Vec<_>) = after
            .app_grants
            .iter()
            .flat_map(|(id, grants)| grants.iter().map(|p| (*id, p.code().to_owned())))
            .unzip();
        sec::execute(
            &txn,
            "INSERT INTO admin_app_permissions(user_id,app_id,permission)
             SELECT $1, id, code FROM unnest($2::uuid[], $3::text[]) AS grants(id, code)",
            vec![target.into(), ids.into(), codes.into()],
        )
        .await?;
    }
    if before.global_permissions.contains(&Permission::UsersCreate)
        && !after.global_permissions.contains(&Permission::UsersCreate)
    {
        super::enrollment::invalidate_sponsor(&txn, target).await?;
    }
    after.revision = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE admin_roles SET permission_revision=DEFAULT WHERE user_id=$1
             RETURNING permission_revision",
            [target.into()],
        ))
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?
        .try_get("", "permission_revision")?;
    fn entries(g: &Grants) -> BTreeSet<(Option<Uuid>, Permission)> {
        g.global_permissions
            .iter()
            .map(|p| (None, *p))
            .chain(
                g.app_grants
                    .iter()
                    .flat_map(|(id, s)| s.iter().map(move |p| (Some(*id), *p))),
            )
            .collect()
    }
    let old = entries(&before);
    let new = entries(&after);
    let diff = |items: Vec<&(Option<Uuid>, Permission)>| {
        items.into_iter().map(|(id,p)|serde_json::json!({"scope":if id.is_some(){"app"}else{"global"},"app_id":id,"permission":p})).collect::<Vec<_>>()
    };
    let details = serde_json::json!({"actor_id":actor.session.user_id,"target_id":target,"before_revision":before.revision,"after_revision":after.revision,"added":diff(new.difference(&old).collect()),"removed":diff(old.difference(&new).collect())});
    let updated=txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,"UPDATE audit_events SET details=$2,outcome='success',http_status=200 WHERE id=$1 AND actor_id=$3",[audit_id.into(),details.into(),actor.session.user_id.into()])).await?;
    if updated.rows_affected() != 1 {
        return Err(ManagementError::Dependency(sea_orm::DbErr::Custom(
            "Permission audit missing".into(),
        )));
    }
    super::session::SessionService::revoke_all_login_state_for_user_in_db(
        &txn,
        target,
        "admin_permissions_changed",
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependencies_are_scoped_to_the_same_application() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut grants = Grants::default();
        grants.app_grants.insert(
            a,
            BTreeSet::from([Permission::AppsRead, Permission::ClientsRead]),
        );
        grants
            .app_grants
            .insert(b, BTreeSet::from([Permission::ClientsManage]));
        assert!(validate(&grants).is_err());
        grants.app_grants.insert(
            b,
            BTreeSet::from([
                Permission::AppsRead,
                Permission::ClientsRead,
                Permission::ClientsManage,
            ]),
        );
        assert!(validate(&grants).is_ok());
        grants.global_permissions.insert(Permission::ClientsManage);
        assert!(validate(&grants).is_err());
    }
}

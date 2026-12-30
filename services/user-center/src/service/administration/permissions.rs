//! Fixed permission catalog and explicit application grants. Always read from the primary DB.
use crate::service::{ManagementError, authentication::security as sec};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, FromQueryResult, QueryFilter, QuerySelect,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

// Keep wire names, persisted grants and the management catalog in one declaration.
macro_rules! permissions {
    ($($variant:ident, $code:literal, $scope:ident, [$($needs:ident),*], $name:literal, $risk:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum Permission {
            $(#[serde(rename = $code)] $variant,)*
        }

        impl Permission {
            pub fn code(self) -> &'static str {
                match self { $(Self::$variant => $code,)* }
            }

            pub fn is_app(self) -> bool {
                match self { $(Self::$variant => permissions!(@scope $scope),)* }
            }

            pub fn dependencies(self) -> &'static [Self] {
                match self { $(Self::$variant => &[$(Self::$needs),*],)* }
            }
        }

        pub fn catalog() -> serde_json::Value {
            let definitions = [$( (Permission::$variant, $name, $risk), )*];
            serde_json::Value::Array(definitions.into_iter().map(|(p, name, risk)| {
                serde_json::json!({
                    "code": p, "scope": if p.is_app() { "app" } else { "global" },
                    "group": p.code().split('.').next(), "name": name, "risk": risk,
                    "dependencies": p.dependencies()
                })
            }).collect())
        }
    };
    (@scope app) => { true };
    (@scope global) => { false };
}

permissions! {
    UsersRead, "users.read", global, [], "用户查询", "";
    UsersSensitiveRead, "users.sensitive.read", global, [UsersRead], "完整联系方式", "";
    UsersCreate, "users.create", global, [UsersRead], "创建用户", "";
    UsersUpdate, "users.update", global, [UsersRead], "修改资料", "";
    UsersContactUpdate, "users.contact.update", global, [UsersRead, UsersSensitiveRead], "修改联系方式", "";
    UsersStatusUpdate, "users.status.update", global, [UsersRead], "启停账户", "";
    UsersPasswordReset, "users.password.reset", global, [UsersRead], "重置密码", "";
    AppsRead, "apps.read", app, [], "应用查询", "";
    AppsManage, "apps.manage", app, [AppsRead], "应用管理", "高影响：可编辑应用资料及启停应用";
    ClientsRead, "clients.read", app, [AppsRead], "客户端查询", "";
    ClientsManage, "clients.manage", app, [ClientsRead], "客户端管理", "高影响：可修改登录回调、scope、类型及创建客户端密钥";
    ClientsSecretRotate, "clients.secret.rotate", app, [ClientsRead], "客户端密钥轮换", "";
    ClientsDiagnose, "clients.diagnose", app, [ClientsRead], "应用接入诊断", "";
    DeliveriesRead, "deliveries.read", app, [ClientsRead], "应用投递查询", "";
    DeliveriesRetry, "deliveries.retry", app, [DeliveriesRead], "应用投递重试", "";
    AppsMembersRead, "apps.members.read", app, [AppsRead], "成员查询", "";
    AppsMembersManage, "apps.members.manage", app, [AppsMembersRead], "成员管理", "";
    ProvidersRead, "providers.read", global, [], "提供方摘要", "";
    EventsRead, "events.read", global, [], "全局登录记录", "包含 IP 等全局敏感元数据";
    AuditRead, "audit.read", global, [], "全局操作审计", "";
    NotificationsRead, "notifications.read", global, [], "通知记录", "";
    NotificationsRetry, "notifications.retry", global, [NotificationsRead], "重试通知", "";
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

#[derive(FromQueryResult)]
pub(crate) struct Role {
    role: String,
    grants: Option<Grants>,
}

impl Role {
    pub(crate) fn access(self) -> Result<Access, ManagementError> {
        match (self.role.as_str(), self.grants) {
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
}

pub async fn load<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<Access, ManagementError> {
    Role::find_by_statement(crate::db::pg(
        format!("SELECT r.role, {GRANTS_SQL} AS grants FROM admin_roles r WHERE r.user_id=$1"),
        [user.into()],
    ))
    .one(db)
    .await?
    .ok_or(ManagementError::Invalid("forbidden"))?
    .access()
}

pub(crate) enum DashboardAccess {
    Enroll,
    Verify,
    Granted(Access),
}

/// Resolve the role, factor and live browser proof in the same snapshot.
/// Sensitive mutations still lock and revalidate their actor inside the transaction.
pub(crate) async fn dashboard(
    db: &impl ConnectionTrait,
    session: &crate::state::session::SsoSession,
    idle: u64,
) -> Result<DashboardAccess, ManagementError> {
    #[derive(FromQueryResult)]
    struct Gate {
        #[sea_orm(nested)]
        role: Role,
        enrolled: bool,
        verified: bool,
    }
    let gate = Gate::find_by_statement(crate::db::pg(
        format!(
            "SELECT r.role, {GRANTS_SQL} AS grants, f.enabled IS TRUE AS enrolled,
                        s.mfa_verified_at IS NOT NULL AS verified
                 FROM admin_roles r
                 JOIN users u ON u.id=r.user_id AND u.status='active' AND u.deleted_at IS NULL
                 JOIN sso_sessions s ON s.user_id=u.id AND s.id=$2
                 LEFT JOIN user_mfa f ON f.user_id=u.id
                 WHERE r.user_id=$1 AND s.session_kind='browser' AND NOT s.recovery_pending
                   AND s.revoked_at IS NULL AND s.expires_at>$3
                   AND s.last_seen_at>$3 - $4*interval '1 second'"
        ),
        [
            session.user_id.into(),
            session.id.into(),
            time::OffsetDateTime::now_utc().into(),
            (idle as f64).into(),
        ],
    ))
    .one(db)
    .await?
    .ok_or(ManagementError::Invalid("forbidden"))?;
    let access = gate.role.access()?;
    Ok(match (gate.enrolled, gate.verified) {
        (false, _) => DashboardAccess::Enroll,
        (_, false) => DashboardAccess::Verify,
        (true, true) => DashboardAccess::Granted(access),
    })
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
    require_actor_session(db, actor).await?;
    load(db, user.id).await
}

pub(in crate::service) async fn require_actor_session(
    db: &sea_orm::DatabaseTransaction,
    actor: &Actor,
) -> Result<(), ManagementError> {
    use crate::db::entity::sso_sessions;
    let now = time::OffsetDateTime::now_utc();
    let policy = actor.recent_auth;
    let session = policy
        .valid_sessions(now)
        .filter(sso_sessions::Column::Id.eq(actor.session.id))
        .filter(sso_sessions::Column::UserId.eq(actor.session.user_id))
        .lock_shared()
        .one(db)
        .await?;
    let Some(session) = session.filter(|s| s.mfa_required) else {
        return Err(ManagementError::Invalid("forbidden"));
    };
    policy.require_sensitive(&session, time::OffsetDateTime::now_utc())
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
    use crate::db::entity::apps;
    let system = apps::Entity::find_by_id(id)
        .select_only()
        .column(apps::Column::System)
        .into_tuple::<bool>()
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if system && !access.super_admin {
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
    let user = crate::service::accounts::password::PasswordIdentityService::lock_user(&txn, target)
        .await?;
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
            .query_one_raw(crate::db::pg(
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
        crate::service::admission::enrollment::invalidate_sponsor(&txn, target).await?;
    }
    after.revision = txn
        .query_one_raw(crate::db::pg(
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
    let updated = txn
        .execute_raw(crate::db::pg(
            "UPDATE audit_events SET details=$2,outcome='success',http_status=200
             WHERE id=$1 AND actor_id=$3",
            [
                audit_id.into(),
                details.into(),
                actor.session.user_id.into(),
            ],
        ))
        .await?;
    if updated.rows_affected() != 1 {
        return Err(ManagementError::Dependency(sea_orm::DbErr::Custom(
            "Permission audit missing".into(),
        )));
    }
    crate::service::authentication::session::SessionService::revoke_all_login_state_for_user_in_db(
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

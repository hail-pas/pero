//! The only reusable live tenant-context decision. Business permissions stay in applications.
use sea_orm::{ConnectionTrait, DbBackend, DbErr, FromQueryResult, Statement};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Clone, FromQueryResult, Serialize)]
pub struct TenantContext {
    pub tenant_id: Uuid,
    pub tenant_kind: String,
    pub membership_role: String,
    #[serde(skip)]
    pub access_until: Option<time::OffsetDateTime>,
    pub tenant_version: i64,
    pub tenant_member_version: i64,
}
#[derive(Debug, Clone, FromQueryResult, Serialize)]
pub struct TenantChoice {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub role: String,
}

const TENANT_ADMISSION: &str = "FROM tenants t
    JOIN tenant_members m ON m.tenant_id=t.id
    JOIN apps a ON a.id=$2
    JOIN users u ON u.id=m.user_id
    LEFT JOIN app_access_terms ua ON ua.user_id=m.user_id AND ua.app_id=a.id
    WHERE m.user_id=$1 AND u.status='active' AND u.deleted_at IS NULL
      AND m.status='active' AND t.status='active' AND a.status='active'
      AND (a.tenant_mode='both' OR a.tenant_mode=t.kind)
      AND (t.kind='personal' OR a.organization_access='open'
           OR EXISTS (SELECT 1 FROM tenant_app_grants g WHERE g.tenant_id=t.id AND g.app_id=a.id))";

const ACTIVE_ACCESS: &str = "ua.status='active' AND (ua.admission_origin='explicit'
    OR (ua.admission_origin='organization' AND a.organization_auto_access AND t.kind='organization'))";

/// A launch that does not need labels only distinguishes zero, one and several.
pub(super) async fn launch_choices<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<Vec<Uuid>, DbErr> {
    db.query_all_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("SELECT t.id {TENANT_ADMISSION} AND ({ACTIVE_ACCESS}) LIMIT 2"),
        [user.into(), app.into()],
    ))
    .await?
    .into_iter()
    .map(|row| row.try_get("", "id"))
    .collect()
}

/// Correlate with the page's application, without materializing tenant names.
pub(super) fn portal_has_space() -> String {
    let admission = TENANT_ADMISSION.replace("$2", "page.id");
    format!("EXISTS (SELECT 1 {admission} AND ({ACTIVE_ACCESS}))")
}

pub async fn choices<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<Vec<TenantChoice>, DbErr> {
    load_choices(db, user, app, "false").await
}

async fn load_choices<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    first_access: &'static str,
) -> Result<Vec<TenantChoice>, DbErr> {
    TenantChoice::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT t.id,t.kind,t.name,m.role {TENANT_ADMISSION}
                 AND (({ACTIVE_ACCESS}) OR ({first_access}))
                 ORDER BY (t.kind='personal') DESC,t.name,t.id"
        ),
        [user.into(), app.into()],
    ))
    .all(db)
    .await
}

const ORGANIZATION_FIRST_ACCESS: &str = "t.kind='organization' AND a.organization_auto_access
         AND (ua.user_id IS NULL OR ua.admission_origin='none')
         AND EXISTS (SELECT 1 FROM registration_policies WHERE app_id IS NULL AND NOT emergency_stop)";

/// A diagnostic must explain even a missing admission. Join this projection
/// to the requested space without changing the predicates used for issuance.
pub(super) fn admission_preview_sql() -> String {
    format!(
        "SELECT t.id, ({ACTIVE_ACCESS}) IS TRUE AS active,
                ({ORGANIZATION_FIRST_ACCESS}) IS TRUE AS candidate
         {TENANT_ADMISSION}"
    )
}

/// Preview only the first-access paths actually available in this space.
pub(crate) async fn interactive_choices<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    super_admin: bool,
    personal: bool,
) -> Result<Vec<TenantChoice>, DbErr> {
    let first_access = if super_admin {
        "true"
    } else if personal {
        // first_login_policy already excludes past grants, denials and emergency stops.
        "t.kind='personal' OR a.organization_auto_access"
    } else {
        ORGANIZATION_FIRST_ACCESS
    };
    load_choices(db, user, app, first_access).await
}

pub async fn active<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    tenant: Uuid,
) -> Result<Option<TenantContext>, DbErr> {
    context(db, user, app, tenant, false).await
}

/// Checks the requested space before the user has applied for individual access.
pub(crate) async fn eligible<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    tenant: Uuid,
) -> Result<Option<TenantContext>, DbErr> {
    context(db, user, app, tenant, true).await
}

async fn context<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    tenant: Uuid,
    allow_first_access: bool,
) -> Result<Option<TenantContext>, DbErr> {
    TenantContext::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT t.id AS tenant_id,t.kind AS tenant_kind,m.role AS membership_role,
                        pero_tenant_version(t.auth_version, (SELECT epoch FROM tenant_app_epochs
                            WHERE tenant_id=t.id AND app_id=a.id)) AS tenant_version,
                        m.auth_version AS tenant_member_version,
                        CASE WHEN t.kind='organization' AND a.organization_auto_access AND ua.organization_activated
                             THEN NULL ELSE ua.explicit_until END AS access_until
                 {TENANT_ADMISSION} AND ($3 OR ({ACTIVE_ACCESS})) AND t.id=$4"
        ),
        [
            user.into(),
            app.into(),
            allow_first_access.into(),
            tenant.into(),
        ],
    ))
    .one(db)
    .await
}
/// Policy mutations lock the tenant before its memberships. Issuance takes
/// shared locks before device/grant rows, then rechecks the live context.
pub(crate) async fn lock_context<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    tenant: Option<Uuid>,
) -> Result<bool, DbErr> {
    let Some(tenant) = tenant else {
        return Ok(true);
    };
    if db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM tenants WHERE id=$1 FOR SHARE",
            [tenant.into()],
        ))
        .await?
        .is_none()
    {
        return Ok(false);
    }
    Ok(db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT user_id FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 FOR SHARE",
            [tenant.into(), user.into()],
        ))
        .await?
        .is_some())
}

/// A stale tenant grant must not trigger session-wide or app-wide revocation.
pub(crate) async fn grant_context_is_current<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    tenant: Option<Uuid>,
    tenant_version: Option<i64>,
    member_version: Option<i64>,
) -> Result<bool, DbErr> {
    if let Some(tenant) = tenant {
        return Ok(active(db, user, app, tenant).await?.is_some_and(|ctx| {
            Some(ctx.tenant_version) == tenant_version
                && Some(ctx.tenant_member_version) == member_version
        }));
    }
    use sea_orm::EntityTrait;
    Ok(crate::db::entity::apps::Entity::find_by_id(app)
        .one(db)
        .await?
        .is_some_and(|app| app.system))
}

/// Whether the user belongs to any currently admitted organization for this app.
/// Explicitly disabled user-app grants are still authoritative.
pub async fn auto_eligible<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<bool, DbErr> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT pero_organization_eligible($1,$2) AS eligible",
            [user.into(), app.into()],
        ))
        .await?;
    row.ok_or(DbErr::Custom("missing eligibility result".into()))?
        .try_get("", "eligible")
}
pub async fn resolve<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    requested: Option<Uuid>,
) -> Result<Option<TenantContext>, DbErr> {
    if let Some(tenant) = requested {
        return active(db, user, app, tenant).await;
    }
    let options = choices(db, user, app).await?;
    if options.len() != 1 {
        return Ok(None);
    }
    active(db, user, app, options[0].id).await
}

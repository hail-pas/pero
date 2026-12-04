//! Basic organization governance. Business roles and data remain application-owned.
use super::ManagementError as Error;
use pero_cache_redis::{
    rate_limit::{RateLimitError, enforce_rate_limit},
    rate_limit_key::{rl_tenant_invite_actor, rl_tenant_invite_recipient},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr,
    EntityTrait, FromQueryResult, QueryFilter, QuerySelect, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy)]
pub enum Actor<'a> {
    Account(
        &'a crate::state::session::SsoSession,
        &'a crate::config::SsoConfig,
    ),
    Delegated(
        &'a super::token_status::ActiveAccess,
        &'a crate::config::SsoConfig,
    ),
}

impl Actor<'_> {
    fn user_id(self) -> Uuid {
        match self {
            Self::Account(session, _) => session.user_id,
            Self::Delegated(access, _) => access.user.id,
        }
    }

    pub(super) async fn authorize(
        self,
        txn: &DatabaseTransaction,
        organization: Option<Uuid>,
    ) -> Result<crate::db::entity::users::Model> {
        use crate::db::{entity::users, enums::UserStatus, helper::session::lock_active};
        let (session, config) = match self {
            Self::Account(session, config) => (session, config),
            Self::Delegated(access, config) => {
                return authorize_delegation(txn, access, config, organization, false).await;
            }
        };
        // Match token issuance: shared user and session locks before the organization lock.
        let user = users::Entity::find_by_id(session.user_id)
            .filter(users::Column::Status.eq(UserStatus::Active))
            .filter(users::Column::DeletedAt.is_null())
            .lock_shared()
            .one(txn)
            .await?
            .ok_or(Error::Invalid("unauthorized"))?;
        let current = lock_active(txn, session.id, user.id, config.session_idle_ttl_seconds)
            .await?
            .ok_or(Error::Invalid("unauthorized"))?;
        super::security::RecentAuthPolicy::from(config)
            .require_sensitive(&current, time::OffsetDateTime::now_utc())?;
        if let Some(id) = organization {
            lock_organization(txn, id).await?;
        }
        Ok(user)
    }
}

async fn authorize_delegation(
    txn: &DatabaseTransaction,
    access: &super::token_status::ActiveAccess,
    config: &crate::config::SsoConfig,
    organization: Option<Uuid>,
    allow_personal_recovery: bool,
) -> Result<crate::db::entity::users::Model> {
    use crate::db::{
        entity::{oauth_clients, sso_sessions},
        enums::CommonStatus,
        helper::session::app_query,
    };
    let context = access.tenant.as_ref();
    let tenant = context.map(|tenant| tenant.tenant_id);
    if !access
        .claims
        .scope
        .split_whitespace()
        .any(|scope| scope == "tenant.manage")
        || organization.is_some()
            && organization != tenant
            && !(allow_personal_recovery && context.is_some_and(|t| t.tenant_kind == "personal"))
    {
        return Err(Error::Invalid("forbidden"));
    }
    // Keep the client, grant, user and session stable until the organization write commits.
    let client = oauth_clients::Entity::find_by_id(access.client.id)
        .lock_shared()
        .one(txn)
        .await?
        .filter(|client| {
            client.status == CommonStatus::Active
                && client.token_version == access.claims.client_version
        })
        .ok_or(Error::Invalid("unauthorized"))?;
    let user = access.user.id;
    let grant = super::access::lock_grant_access(txn, user, client.app_id)
        .await?
        .filter(|grant| grant.token_version == access.claims.access_version)
        .ok_or(Error::Invalid("unauthorized"))?;
    let session = app_query(
        time::OffsetDateTime::now_utc(),
        config.session_idle_ttl_seconds,
        client.app_id,
    )
    .filter(sso_sessions::Column::Id.eq(access.sso_session_id))
    .filter(sso_sessions::Column::UserId.eq(user))
    .lock_shared()
    .one(txn)
    .await?;
    if session.is_none() {
        return Err(Error::Invalid("unauthorized"));
    }
    if let Some(id) = organization {
        lock_organization(txn, id).await?;
    }
    if !super::tenant_context::lock_context(txn, user, tenant).await?
        || !super::tenant_context::grant_context_is_current(
            txn,
            user,
            client.app_id,
            tenant,
            access.claims.tenant_version,
            access.claims.tenant_member_version,
        )
        .await?
        || super::app_session::sso_for_client(
            txn,
            access.client_session_id,
            user,
            client.id,
            client.app_id,
            tenant,
        )
        .await?
            != Some(access.sso_session_id)
        || access.claims.exp <= time::OffsetDateTime::now_utc().unix_timestamp()
    {
        return Err(Error::Invalid("unauthorized"));
    }
    Ok(grant.user)
}

#[derive(FromQueryResult, Serialize)]
pub struct Tenant {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub slug: Option<String>,
    pub status: String,
    pub platform_suspended: bool,
    pub role: String,
    pub max_members: i32,
}
#[derive(FromQueryResult, Serialize)]
pub struct Member {
    pub user_id: Uuid,
    pub username: String,
    pub name: String,
    pub role: String,
    pub status: String,
}
#[derive(FromQueryResult, Serialize)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
}
async fn exec<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    args: Vec<sea_orm::Value>,
) -> std::result::Result<u64, DbErr> {
    Ok(db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            args,
        ))
        .await?
        .rows_affected())
}
pub(super) async fn audit<C: ConnectionTrait>(
    db: &C,
    actor: Uuid,
    action: &str,
    target: &str,
) -> std::result::Result<(), DbErr> {
    exec(
        db,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) SELECT id,username,$2,$3,'success',200 FROM users WHERE id=$1",
        vec![actor.into(), action.into(), target.into()],
    )
    .await?;
    Ok(())
}
pub async fn list<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<Vec<Tenant>> {
    Ok(Tenant::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT t.id,t.kind,t.name,t.slug::text,t.status,t.platform_suspended,m.role,t.max_members FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id WHERE m.user_id=$1 AND m.status='active' AND t.status<>'deleted' ORDER BY (t.kind='personal') DESC,t.name",
        [user.into()])).all(db).await?)
}
pub async fn get<C: ConnectionTrait>(db: &C, user: Uuid, id: Uuid) -> Result<Tenant> {
    Tenant::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT t.id,t.kind,t.name,t.slug::text,t.status,t.platform_suspended,m.role,t.max_members FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id WHERE t.id=$1 AND t.status<>'deleted' AND m.user_id=$2 AND m.status='active'",
        [id.into(), user.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("not_found"))
}
/// Membership is checked before exposing the organization roster.
pub async fn members<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    id: Uuid,
    input: &MemberFilter,
) -> Result<Members> {
    if get(db, user, id).await?.kind != "organization" {
        return Err(Error::Invalid("forbidden"));
    }
    list_members(db, id, input).await
}

#[derive(Default, Deserialize)]
pub struct MemberFilter {
    pub member_page: Option<u64>,
    pub member_q: Option<String>,
}
#[derive(Default, Serialize)]
pub struct Members {
    pub rows: Vec<Member>,
    pub total: i64,
    pub page: u64,
    pub total_pages: u64,
    pub q: String,
}

const MEMBER_PAGE_SIZE: i64 = 20;
const FILTERED_MEMBERS: &str = "FROM tenant_members m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.status='active' AND ($2='' OR u.username::text ILIKE '%'||$2||'%' OR u.nickname ILIKE '%'||$2||'%')";

/// Shared roster query; callers must authorize access to the organization first.
pub async fn list_members<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    input: &MemberFilter,
) -> Result<Members> {
    let page = crate::config::page_number(input.member_page);
    let q = input
        .member_q
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(100)
        .collect::<String>();
    let count_query = if q.is_empty() {
        Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT count(*)::bigint AS n FROM tenant_members WHERE tenant_id=$1 AND status='active'",
            [tenant.into()],
        )
    } else {
        Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("SELECT count(*)::bigint AS n {FILTERED_MEMBERS}"),
            [tenant.into(), q.as_str().into()],
        )
    };
    let total: i64 = db
        .query_one_raw(count_query)
        .await?
        .ok_or(Error::Invalid("not_found"))?
        .try_get("", "n")?;
    let total_pages = (total.max(0) as u64).div_ceil(MEMBER_PAGE_SIZE as u64);
    let page = page.min(total_pages.max(1));
    let offset = (page as i64 - 1) * MEMBER_PAGE_SIZE;
    let rows = Member::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("SELECT m.user_id,u.username::text,COALESCE(u.nickname,u.username::text) AS name,m.role,m.status {FILTERED_MEMBERS} ORDER BY (m.role='owner') DESC,m.joined_at,m.user_id LIMIT $3 OFFSET $4"),
        [tenant.into(), q.as_str().into(), MEMBER_PAGE_SIZE.into(), offset.into()],
    )).all(db).await?;
    Ok(Members {
        rows,
        total,
        page,
        total_pages,
        q,
    })
}

const INVITATION_STATUS: &str = "CASE
    WHEN i.status = 'pending' AND i.expires_at <= now() THEN 'expired'
    WHEN i.status = 'pending' AND t.status = 'deleted' THEN 'revoked'
    WHEN i.status = 'pending' AND t.status = 'disabled' THEN 'blocked'
    ELSE i.status END";

pub async fn invitations<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    id: Uuid,
) -> Result<Vec<Invitation>> {
    governance(db, user, id).await?;
    Ok(Invitation::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        format!("SELECT i.id,i.email::text,i.role,{INVITATION_STATUS} AS status,i.expires_at FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id WHERE i.tenant_id=$1 ORDER BY i.created_at DESC LIMIT 100"),[id.into()])).all(db).await?)
}

#[derive(FromQueryResult, Serialize)]
pub struct ReceivedInvitation {
    pub id: Uuid,
    pub tenant_name: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
}

pub async fn received_invitations<C: ConnectionTrait>(
    db: &C,
    user: &crate::db::entity::users::Model,
) -> Result<Vec<ReceivedInvitation>> {
    let email = super::contact::ContactChannel::Email.verified_value(user);
    Ok(
        ReceivedInvitation::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!(
                "SELECT i.id, t.name AS tenant_name, {INVITATION_STATUS} AS status, i.expires_at
                FROM tenant_invitations i JOIN tenants t ON t.id = i.tenant_id
                WHERE i.accepted_user_id = $1 OR (i.status <> 'accepted' AND i.email = $2::citext)
                ORDER BY i.created_at DESC, i.id DESC"
            ),
            [user.id.into(), email.into()],
        ))
        .all(db)
        .await?,
    )
}

async fn governance<C: ConnectionTrait>(db: &C, user: Uuid, id: Uuid) -> Result<Tenant> {
    let t = get(db, user, id).await?;
    if t.kind != "organization" || !matches!(t.role.as_str(), "owner" | "admin") {
        return Err(Error::Invalid("forbidden"));
    }
    Ok(t)
}

/// Governance mutations lock the organization before checking roles. This prevents
/// a concurrent removal or demotion from authorizing a later privileged write.
async fn lock_organization<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<()> {
    db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM tenants WHERE id=$1 AND kind='organization' AND status<>'deleted' FOR UPDATE",
        [id.into()],
    ))
    .await?
    .ok_or(Error::Invalid("not_found"))?;
    Ok(())
}

/// Serialize account deactivation with owner changes so no organization loses
/// its last active owner. The caller locks the user's creation policy first.
pub(super) async fn ensure_other_active_owner(
    db: &sea_orm::DatabaseTransaction,
    user: Uuid,
) -> Result<()> {
    db.query_all_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT t.id FROM tenants t JOIN tenant_members m ON m.tenant_id=t.id WHERE m.user_id=$1 AND m.role='owner' AND m.status='active' AND t.kind='organization' AND t.status<>'deleted' ORDER BY t.id FOR UPDATE OF t",
        [user.into()],
    ))
    .await?;
    let orphaned = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT m.tenant_id FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id WHERE m.user_id=$1 AND m.role='owner' AND m.status='active' AND t.kind='organization' AND t.status<>'deleted' AND NOT EXISTS(SELECT 1 FROM tenant_members other JOIN users other_user ON other_user.id=other.user_id WHERE other.tenant_id=m.tenant_id AND other.user_id<>$1 AND other.role='owner' AND other.status='active' AND other_user.status='active' AND other_user.deleted_at IS NULL) LIMIT 1",
            [user.into()],
        ))
        .await?;
    if orphaned.is_some() {
        return Err(Error::Invalid("last_tenant_owner"));
    }
    Ok(())
}

pub async fn create(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    name: &str,
    slug: &str,
) -> Result<Uuid> {
    let name = name.trim();
    let slug = slug.trim().to_lowercase();
    if name.is_empty()
        || name.chars().count() > 100
        || slug.len() < 3
        || slug.len() > 64
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    // Membership and application admission both populate tenant application history.
    super::admin::lock_policy(&txn).await?;
    super::tenant_policy::authorize_create(&txn, actor.user_id()).await?;
    let user = actor.authorize(&txn, None).await?;
    if user.email_verified_at.is_none() && user.phone_verified_at.is_none() {
        return Err(Error::Invalid("tenant_verified_contact_required"));
    }
    let user = user.id;
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO tenants(kind,name,slug,created_by) VALUES('organization',$1,$2,$3) RETURNING id",
            [name.into(), slug.into(), user.into()],
        ))
        .await
        .map_err(|error| {
            if crate::db::error::is_unique_violation(&error) {
                Error::Invalid("tenant_slug_exists")
            } else {
                error.into()
            }
        })?
        .ok_or(Error::Invalid("update_failed"))?;
    let id: Uuid = row.try_get("", "id")?;
    exec(
        &txn,
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![id.into(), user.into()],
    )
    .await?;
    audit(&txn, user, "tenant.created", &id.to_string()).await?;
    txn.commit().await?;
    Ok(id)
}
pub async fn rename(db: &DatabaseConnection, actor: Actor<'_>, id: Uuid, name: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    let user = actor.authorize(&txn, Some(id)).await?.id;
    if governance(&txn, user, id).await?.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    exec(
        &txn,
        "UPDATE tenants SET name=$2,updated_at=now() WHERE id=$1 AND kind='organization'",
        vec![id.into(), name.into()],
    )
    .await?;
    audit(&txn, user, "tenant.renamed", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}
pub async fn update_member(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    target: Uuid,
    action: &str,
) -> Result<()> {
    if !matches!(action, "owner" | "admin" | "member" | "remove") {
        return Err(Error::Invalid("invalid_request"));
    }
    let txn = db.begin().await?;
    if action == "owner" {
        // Serialize new owners with account deactivation/closure, which only
        // locks organizations the target already owns.
        super::admin::lock_policy(&txn).await?;
    }
    let actor = actor.authorize(&txn, Some(tenant)).await?.id;
    let actor_role = if action == "remove" && actor == target {
        let space = get(&txn, actor, tenant).await?;
        if space.kind != "organization" {
            return Err(Error::Invalid("forbidden"));
        }
        space.role
    } else {
        governance(&txn, actor, tenant).await?.role
    };
    let current = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT role,status FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE",
            [tenant.into(), target.into()],
        ))
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    let role: String = current.try_get("", "role")?;
    let status: String = current.try_get("", "status")?;
    if status != "active"
        || (role == "owner" && actor_role != "owner")
        || (action == "owner" && actor_role != "owner")
        || (actor != target && actor_role == "admin" && (role != "member" || action != "remove"))
        || (actor == target && action != "remove" && actor_role != "owner")
    {
        return Err(Error::Invalid("forbidden"));
    }
    if action == "owner" {
        let active = txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT 1 FROM users WHERE id=$1 AND status='active' AND deleted_at IS NULL",
                [target.into()],
            ))
            .await?
            .is_some();
        if !active {
            return Err(Error::Invalid("not_found"));
        }
    }
    if role == "owner" && action != "owner" {
        let row=txn.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT count(*)::bigint AS n FROM tenant_members m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.user_id<>$2 AND m.role='owner' AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL",[tenant.into(),target.into()])).await?.ok_or(Error::Invalid("not_found"))?;
        let count: i64 = row.try_get("", "n")?;
        if count == 0 {
            return Err(Error::Invalid("last_tenant_owner"));
        }
    }
    if action == "remove" {
        exec(&txn,"UPDATE tenant_members SET status='removed',auth_version=auth_version+1,updated_at=now() WHERE tenant_id=$1 AND user_id=$2",vec![tenant.into(),target.into()]).await?;
        // Revoke any unused invitation for the removed member, or it could restore
        // access immediately after removal. The tenant lock also serializes acceptance.
        exec(&txn,"UPDATE tenant_invitations SET status='revoked' WHERE tenant_id=$1 AND email=(SELECT email FROM users WHERE id=$2 AND email_verified_at IS NOT NULL) AND status='pending'",vec![tenant.into(),target.into()]).await?;
        exec(&txn,"UPDATE refresh_tokens SET revoked_at=now(),revoke_reason='tenant_member_removed' WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL",vec![tenant.into(),target.into()]).await?;
        exec(&txn,"DELETE FROM authorization_codes WHERE tenant_id=$1 AND user_id=$2 AND consumed_at IS NULL",vec![tenant.into(),target.into()]).await?;
    } else {
        exec(
            &txn,
            "UPDATE tenant_members SET role=$3,auth_version=auth_version+1,updated_at=now() WHERE tenant_id=$1 AND user_id=$2 AND role<>$3",
            vec![tenant.into(), target.into(), action.into()],
        )
        .await?;
    }
    // An invitation loses its authority when its issuer loses the corresponding role.
    if matches!(role.as_str(), "owner" | "admin") && role != action && action != "owner" {
        exec(
            &txn,
            "UPDATE tenant_invitations SET status='revoked'
             WHERE tenant_id=$1 AND invited_by=$2 AND status='pending' AND (role='admin' OR $3)",
            vec![tenant.into(), target.into(), (action != "admin").into()],
        )
        .await?;
    }
    audit(
        &txn,
        actor,
        &format!("tenant.member.{action}"),
        &format!("{tenant}/{target}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
pub async fn leave(db: &DatabaseConnection, actor: Actor<'_>, tenant: Uuid) -> Result<()> {
    update_member(db, actor, tenant, actor.user_id(), "remove").await
}
pub async fn invite(
    state: &crate::state::app::AppState,
    actor: Actor<'_>,
    id: Uuid,
    email: &str,
    role: &str,
) -> Result<()> {
    invite_from_client(state, actor, id, email, role, None).await
}

pub async fn invite_from_client(
    state: &crate::state::app::AppState,
    actor: Actor<'_>,
    id: Uuid,
    email: &str,
    role: &str,
    client_id: Option<Uuid>,
) -> Result<()> {
    let email = super::enrollment::email(email)?;
    if !matches!(role, "admin" | "member") {
        return Err(Error::Invalid("invalid_request"));
    }
    if !state.config.notification.available("email") {
        return Err(Error::Invalid("notification_disabled"));
    }
    let txn = state.db.begin().await?;
    if let Some(client_id) = client_id {
        use crate::db::{entity::oauth_clients, enums::CommonStatus};
        use sea_orm::EntityTrait;
        oauth_clients::Entity::find_by_id(client_id)
            .lock_shared()
            .one(&txn)
            .await?
            .filter(|client| {
                client.status == CommonStatus::Active
                    && client
                        .login_uri
                        .as_deref()
                        .is_some_and(super::client::valid_login_uri)
            })
            .ok_or(Error::Invalid("enrollment_unavailable"))?;
    }
    let user = actor.authorize(&txn, Some(id)).await?.id;
    let space = governance(&txn, user, id).await?;
    if space.status != "active" {
        return Err(Error::Invalid("tenant_disabled"));
    }
    if !can_invite(&txn, id).await? {
        return Err(Error::Invalid("tenant_member_limit"));
    }
    if space.role != "owner" {
        if role == "admin" {
            return Err(Error::Invalid("forbidden"));
        }
        // Reissuing a member invitation must not replace an active Owner-issued admin invitation.
        let protected = txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT id FROM tenant_invitations WHERE tenant_id=$1 AND email=$2::citext AND status='pending' AND role='admin' AND expires_at>now()",
                [id.into(), email.clone().into()],
            ))
            .await?;
        if protected.is_some() {
            return Err(Error::Invalid("forbidden"));
        }
    }
    // Bound notification abuse both per sender and recipient. Hash the email in cache keys.
    let actor_key = rl_tenant_invite_actor
        .key(&user.to_string())
        .map_err(Error::Credential)?;
    let recipient_key = rl_tenant_invite_recipient
        .key(&pero_utils::crypto::sha256_hex(&email))
        .map_err(Error::Credential)?;
    for (key, limit) in [(&actor_key, 10), (&recipient_key, 3)] {
        match enforce_rate_limit(&state.cache, key, limit).await {
            Ok(()) => {}
            Err(RateLimitError::Denied { .. }) => return Err(Error::Invalid("rate_limited")),
            Err(RateLimitError::Redis(error)) => return Err(Error::Credential(error)),
        }
    }
    let token = pero_utils::crypto::generate_token();
    let hash = pero_utils::crypto::sha256_hex(&token);
    let expiry = time::OffsetDateTime::now_utc() + time::Duration::days(7);
    exec(&txn,"UPDATE tenant_invitations SET status='revoked' WHERE tenant_id=$1 AND email=$2::citext AND status='pending'",vec![id.into(),email.clone().into()]).await?;
    let mut link =
        pero_utils::oauth::url::issuer_endpoint(&state.config.sso.base_url, "sso/register");
    pero_utils::encode::append_query_param(&mut link, "invitation", &token);
    let notification = super::notify::enqueue(
        &txn,
        user,
        &super::notify::Notification {
            channel: "email",
            kind: "tenant_invitation",
            to: &email,
            code: None,
            link: &link,
        },
        expiry,
    )
    .await?;
    exec(&txn,"INSERT INTO tenant_invitations(tenant_id,email,role,token_hash,invited_by,expires_at,client_id,notification_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",vec![id.into(),email.clone().into(),role.into(),hash.into(),user.into(),expiry.into(),client_id.into(),notification.into()]).await?;
    audit(&txn, user, "tenant.invitation.created", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}
pub async fn revoke_invite(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    invitation: Uuid,
) -> Result<()> {
    let txn = db.begin().await?;
    let user = actor.authorize(&txn, Some(tenant)).await?.id;
    let actor_role = governance(&txn, user, tenant).await?.role;
    let changed = exec(
        &txn,
        "UPDATE tenant_invitations SET status='revoked' WHERE id=$1 AND tenant_id=$2 AND status='pending' AND (role='member' OR $3)",
        vec![invitation.into(), tenant.into(), (actor_role == "owner").into()],
    )
    .await?;
    if changed != 1 {
        return Err(Error::Invalid("not_found"));
    }
    audit(
        &txn,
        user,
        "tenant.invitation.revoked",
        &format!("{tenant}/{invitation}"),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
#[derive(FromQueryResult, Serialize)]
pub struct InviteDetail {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub email: String,
    pub role: String,
    pub client_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    pub status: String,
    #[serde(skip)]
    pub(crate) accepted_user_id: Option<Uuid>,
}
pub async fn invitation<C: ConnectionTrait>(db: &C, token: &str) -> Result<InviteDetail> {
    let invite = invitation_progress(db, token).await?;
    if invite.status != "pending" {
        return Err(Error::Invalid("invalid_invitation"));
    }
    Ok(invite)
}

pub async fn invitation_progress<C: ConnectionTrait>(db: &C, token: &str) -> Result<InviteDetail> {
    let hash = pero_utils::crypto::sha256_hex(token);
    InviteDetail::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
        format!("SELECT i.tenant_id,t.name AS tenant_name,i.email::text,i.role,i.client_id,c.app_id,i.accepted_user_id,{INVITATION_STATUS} AS status FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id LEFT JOIN oauth_clients c ON c.id=i.client_id WHERE i.token_hash=$1"),
        [hash.into()])).one(db).await?.ok_or(Error::Invalid("not_found"))
}
async fn accept_in_transaction(
    txn: &sea_orm::DatabaseTransaction,
    user: Uuid,
    tenant: Uuid,
    token: &str,
) -> Result<()> {
    let hash = pero_utils::crypto::sha256_hex(token);
    let row=txn.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT i.id,i.role FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id JOIN users u ON u.id=$2 WHERE i.token_hash=$1 AND i.tenant_id=$3 AND i.status='pending' AND i.expires_at>now() AND t.status='active' AND t.kind='organization' AND u.email=i.email AND u.email_verified_at IS NOT NULL AND u.status='active' AND u.deleted_at IS NULL AND EXISTS (SELECT 1 FROM tenant_members inviter JOIN users issuer ON issuer.id=inviter.user_id WHERE inviter.tenant_id=i.tenant_id AND inviter.user_id=i.invited_by AND inviter.status='active' AND issuer.status='active' AND issuer.deleted_at IS NULL AND (inviter.role='owner' OR (inviter.role='admin' AND i.role='member'))) FOR UPDATE OF i",
        [hash.into(),user.into(),tenant.into()])).await?.ok_or(Error::Invalid("invalid_invitation"))?;
    let id: Uuid = row.try_get("", "id")?;
    let role: String = row.try_get("", "role")?;
    let joined = txn.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT user_id FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
        [tenant.into(), user.into()],
    )).await?.is_some();
    if !joined {
        if !can_invite(txn, tenant).await? {
            return Err(Error::Invalid("tenant_member_limit"));
        }
        exec(txn,"INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role,status='active',auth_version=tenant_members.auth_version+1,updated_at=now()",vec![tenant.into(),user.into(),role.into()]).await?;
    }
    exec(
        txn,
        "UPDATE tenant_invitations SET status='accepted',accepted_at=now(),accepted_user_id=$2 WHERE id=$1",
        vec![id.into(), user.into()],
    )
    .await?;
    audit(txn, user, "tenant.invitation.accepted", &tenant.to_string()).await?;
    Ok(())
}

pub async fn finalize_invitation(
    state: &crate::state::app::AppState,
    token: &str,
    username: &str,
    password: &str,
    session: Option<&crate::state::session::SsoSession>,
    proof: Option<&super::enrollment::SocialProof>,
) -> Result<super::enrollment::EnrollmentResult> {
    use super::{enrollment, password::PasswordIdentityService, user::RegistrationCredential};
    use crate::db::entity::users;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    let initial = invitation(&state.db, token).await?;
    let exists = users::Entity::find()
        .filter(users::Column::Email.eq(initial.email.clone()))
        .filter(users::Column::DeletedAt.is_null())
        .one(&state.db)
        .await?
        .is_some();
    if !exists && session.is_some() {
        return Err(Error::Invalid("enrollment_sign_out_required"));
    }
    if !exists {
        crate::db::helper::user::validate_username(username).map_err(Error::Invalid)?;
    }
    let proof = proof.filter(|proof| {
        proof.is_fresh()
            && proof.invitation_hash.as_deref()
                == Some(pero_utils::crypto::sha256_hex(token).as_str())
    });
    let hash = if !exists && proof.is_none() {
        state
            .config
            .password
            .validate_password(password)
            .map_err(Error::Validation)?;
        Some(PasswordIdentityService::hash_password(password).await?)
    } else {
        None
    };
    let txn = state.db.begin().await?;
    super::admin::lock_policy(&txn).await?;
    let policy = enrollment::policy(&txn, None).await?;
    // Authenticate and lock the existing user before taking the organization lock.
    let existing = users::Entity::find()
        .filter(users::Column::Email.eq(initial.email.clone()))
        .filter(users::Column::DeletedAt.is_null())
        .one(&txn)
        .await?;
    policy
        .check_tenant_invitation(&initial.email, existing.is_some())
        .map_err(Error::Invalid)?;
    let existing = if let Some(user) = existing {
        let session = session
            .filter(|s| s.user_id == user.id)
            .ok_or(Error::Invalid("existing_account_login_required"))?;
        // The authenticated account and its single-use mailbox invitation
        // are sufficient for joining an organization. Platform administrators
        // retain the stronger recent-authentication requirement.
        let is_admin = super::security::role(&txn, user.id).await?.is_some();
        let user = if is_admin {
            super::account_security::lock_recent_account_session(&txn, session, &state.config.sso)
                .await?
        } else {
            super::account_security::lock_account_session(&txn, session, &state.config.sso).await?
        };
        Some((user, is_admin))
    } else {
        None
    };
    lock_organization(&txn, initial.tenant_id).await?;
    let invite = invitation(&txn, token).await?;
    let (user_id, identity) = if let Some((user, is_admin)) = existing {
        if user
            .email
            .as_deref()
            .and_then(|email| enrollment::email(email).ok())
            .as_deref()
            != Some(invite.email.as_str())
        {
            return Err(Error::Invalid("invalid_invitation"));
        }
        if user.email_verified_at.is_none() {
            if is_admin {
                return Err(Error::Invalid("invalid_invitation"));
            }
            exec(
                &txn,
                "UPDATE users SET email_verified_at=now(),updated_at=now() WHERE id=$1",
                vec![user.id.into()],
            )
            .await?;
        }
        (user.id, None)
    } else {
        if session.is_some() {
            return Err(Error::Invalid("enrollment_sign_out_required"));
        }
        let credential = if let Some(proof) = proof {
            RegistrationCredential::Social {
                provider_id: proof.provider,
                subject: &proof.subject,
            }
        } else {
            RegistrationCredential::Password(hash.ok_or(Error::Invalid("invalid_request"))?)
        };
        let (user, identity) = super::user::create_registered_user(
            &txn,
            username,
            Some(invite.email.clone()),
            None,
            true,
            credential,
        )
        .await?;
        (user.id, Some(identity))
    };
    accept_in_transaction(&txn, user_id, invite.tenant_id, token).await?;
    txn.commit().await?;
    Ok(enrollment::EnrollmentResult {
        user_id,
        authenticated_at: proof.and_then(|proof| proof.authenticated_at),
        identity,
        app_id: invite.app_id,
        client_id: invite.client_id,
        auth_request_id: None,
        tenant_id: Some(invite.tenant_id),
    })
}

/// Set an explicit target state so client retries cannot accidentally restore access.
pub async fn set_status(
    db: &DatabaseConnection,
    actor: Actor<'_>,
    tenant: Uuid,
    status: &str,
) -> Result<()> {
    validate_status(status)?;
    let txn = db.begin().await?;
    // Serialize activation and its history trigger with application admission.
    super::admin::lock_policy(&txn).await?;
    let user = match actor {
        Actor::Delegated(access, config) => {
            // A disabled organization can only be recovered with a personal-workspace token.
            authorize_delegation(&txn, access, config, Some(tenant), status == "active").await?
        }
        Actor::Account(..) => actor.authorize(&txn, Some(tenant)).await?,
    }
    .id;
    let space = get(&txn, user, tenant).await?;
    if space.role != "owner"
        || matches!(actor, Actor::Delegated(access, _)
            if access.tenant.as_ref().map(|space| space.tenant_id) != Some(tenant)
                && space.status != "disabled")
    {
        return Err(Error::Invalid("forbidden"));
    }
    if status == "active" && space.platform_suspended {
        return Err(Error::Invalid("tenant_platform_suspended"));
    }
    apply_status(&txn, user, tenant, status, false).await?;
    txn.commit().await?;
    Ok(())
}

/// The platform super administrator can suspend or recover an organization.
pub async fn set_status_admin(
    db: &DatabaseConnection,
    actor: &super::permissions::Actor,
    tenant: Uuid,
    status: &str,
) -> Result<()> {
    validate_status(status)?;
    let txn = db.begin().await?;
    super::permissions::require_super(&txn, actor).await?;
    lock_organization(&txn, tenant).await?;
    apply_status(&txn, actor.session.user_id, tenant, status, true).await?;
    txn.commit().await?;
    Ok(())
}

fn validate_status(status: &str) -> Result<()> {
    if !matches!(status, "active" | "disabled") {
        return Err(Error::Invalid("invalid_tenant_status"));
    }
    Ok(())
}

async fn apply_status<C: ConnectionTrait>(
    db: &C,
    actor: Uuid,
    tenant: Uuid,
    status: &str,
    platform_action: bool,
) -> Result<()> {
    let changed = exec(
        db,
        "UPDATE tenants SET status=$2,platform_suspended=CASE WHEN $3 THEN $2='disabled' ELSE platform_suspended END,auth_version=auth_version+1,updated_at=now() WHERE id=$1 AND kind='organization' AND status IN ('active','disabled') AND (status<>$2 OR ($3 AND platform_suspended<>($2='disabled')))",
        vec![tenant.into(), status.into(), platform_action.into()],
    )
    .await?;
    if changed == 0 {
        return Ok(());
    }
    exec(
        db,
        "UPDATE refresh_tokens SET revoked_at=now(),revoke_reason='tenant_status_changed' WHERE tenant_id=$1 AND revoked_at IS NULL",
        vec![tenant.into()],
    )
    .await?;
    exec(
        db,
        "DELETE FROM authorization_codes WHERE tenant_id=$1 AND consumed_at IS NULL",
        vec![tenant.into()],
    )
    .await?;
    if status == "disabled" {
        exec(
            db,
            "UPDATE authorization_requests SET completed_at=now() WHERE tenant_id=$1 AND completed_at IS NULL",
            vec![tenant.into()],
        )
        .await?;
    }
    audit(db, actor, "tenant.status.updated", &tenant.to_string()).await?;
    Ok(())
}

/// Explicit, irreversible organization closure. Retain the ID and membership history so
/// downstream applications can reconcile, and never infer emptiness from membership count.
pub async fn delete(
    state: &crate::state::app::AppState,
    session: &crate::state::session::SsoSession,
    id: Uuid,
    confirmation: &str,
) -> Result<()> {
    let txn = state.db.begin().await?;
    super::admin::read_lock_policy(&txn).await?;
    let actor = Actor::Account(session, &state.config.sso)
        .authorize(&txn, Some(id))
        .await?
        .id;
    let space = get(&txn, actor, id).await?;
    if space.kind != "organization" || space.role != "owner" {
        return Err(Error::Invalid("forbidden"));
    }
    // Platform suspension takes precedence over owner-controlled closure.
    if space.platform_suspended {
        return Err(Error::Invalid("tenant_platform_suspended"));
    }
    if space.slug.as_deref() != Some(confirmation.trim()) {
        return Err(Error::Invalid("tenant_confirmation_mismatch"));
    }
    let row = txn.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT count(*)::bigint AS n FROM tenant_members WHERE tenant_id=$1 AND status='active' AND user_id<>$2",
        [id.into(),actor.into()])).await?.ok_or(Error::Invalid("not_found"))?;
    if row.try_get::<i64>("", "n")? != 0 {
        return Err(Error::Invalid("tenant_has_members"));
    }
    // Keep the tenant row and ID as a tombstone; 'deleted' cannot be toggled back.
    exec(&txn, "UPDATE tenants SET status='deleted',slug=NULL,auth_version=auth_version+1,updated_at=now() WHERE id=$1",vec![id.into()]).await?;
    exec(
        &txn,
        "DELETE FROM tenant_app_requests WHERE tenant_id=$1",
        vec![id.into()],
    )
    .await?;
    exec(
        &txn,
        "UPDATE tenant_invitations SET status='revoked' WHERE tenant_id=$1 AND status='pending'",
        vec![id.into()],
    )
    .await?;
    exec(&txn, "UPDATE refresh_tokens SET revoked_at=COALESCE(revoked_at,now()),revoke_reason=COALESCE(revoke_reason,'tenant_deleted') WHERE tenant_id=$1",vec![id.into()]).await?;
    exec(
        &txn,
        "DELETE FROM authorization_codes WHERE tenant_id=$1 AND consumed_at IS NULL",
        vec![id.into()],
    )
    .await?;
    exec(&txn, "UPDATE authorization_requests SET completed_at=now() WHERE tenant_id=$1 AND completed_at IS NULL",vec![id.into()]).await?;
    audit(&txn, actor, "tenant.deleted", &id.to_string()).await?;
    txn.commit().await?;
    Ok(())
}

/// Checks organization membership capacity; callers performing admission hold the tenant row lock.
pub async fn can_invite<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(membership_capacity(db, id).await?.1)
}

pub async fn membership_capacity<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<(i64, bool)> {
    let row = db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT t.status,t.max_members,(SELECT count(*)::bigint FROM tenant_members m WHERE m.tenant_id=t.id AND m.status='active') AS member_count FROM tenants t WHERE t.id=$1 AND t.kind='organization'",
        [id.into()],
    )).await?.ok_or(Error::Invalid("not_found"))?;
    let status: String = row.try_get("", "status")?;
    let max_members: i32 = row.try_get("", "max_members")?;
    let member_count: i64 = row.try_get("", "member_count")?;
    Ok((
        member_count,
        status == "active" && member_count < i64::from(max_members),
    ))
}

//! UserInfo, introspection and revocation use the same live session and workspace.
use crate::{
    db::entity::{oauth_clients, users},
    service::organizations::tenant_context::{
        CONTEXT_COLUMNS, LIVE_CLIENT_SESSIONS, TenantContext,
    },
    state::app::AppState,
};
use pero_utils::oauth::jwt::{self, AccessTokenClaims};
use sea_orm::{ConnectionTrait, FromQueryResult};
use time::OffsetDateTime;
use uuid::Uuid;

pub struct ActiveAccess {
    pub claims: AccessTokenClaims,
    pub user: users::Model,
    pub client_id: Uuid,
    pub app_id: Uuid,
    pub(crate) public_client: bool,
    pub mfa_verified_at: Option<OffsetDateTime>,
    pub device_session: bool,
    pub(crate) is_superadmin: bool,
    last_seen_at: OffsetDateTime,
    pub sso_session_id: Uuid,
    pub client_session_id: Uuid,
    pub tenant: Option<TenantContext>,
}

impl ActiveAccess {
    pub(crate) async fn touch_device(
        &self,
        db: &impl ConnectionTrait,
        config: &crate::config::SsoConfig,
    ) -> Result<(), sea_orm::DbErr> {
        if self.device_session {
            crate::db::helper::session::touch_if_due(
                db,
                self.sso_session_id,
                self.last_seen_at,
                config,
            )
            .await?;
        }
        Ok(())
    }
}

pub async fn active_access(
    state: &AppState,
    token: &str,
) -> Result<Option<ActiveAccess>, sea_orm::DbErr> {
    let result = active_access_in(&state.db, &state.config, token).await?;
    if let Some(access) = &result {
        access.touch_device(&state.db, &state.config.sso).await?;
    }
    Ok(result)
}

pub(crate) async fn active_access_in<C: ConnectionTrait>(
    db: &C,
    config: &crate::config::AppConfig,
    token: &str,
) -> Result<Option<ActiveAccess>, sea_orm::DbErr> {
    let Ok((kid, audience)) = jwt::unverified_selectors(token) else {
        return Ok(None);
    };
    let Some(client) = crate::db::helper::signing_key::user_token_key(db, &kid, &audience).await?
    else {
        return Ok(None);
    };
    let Ok(claims) = jwt::verify_access_token(
        token,
        &config.oidc.issuer,
        &client.identifier,
        &client.public_key_pem,
    ) else {
        return Ok(None);
    };
    let Ok(id) = Uuid::parse_str(&claims.sub) else {
        return Ok(None);
    };
    let tenant = match claims.tenant_id.as_deref().map(Uuid::parse_str).transpose() {
        Ok(id) => id,
        Err(_) => return Ok(None),
    };
    let Some(sid) = claims.sid.as_deref().and_then(|v| Uuid::parse_str(v).ok()) else {
        return Ok(None);
    };
    #[derive(FromQueryResult)]
    struct LiveSession {
        #[sea_orm(nested)]
        user: users::Model,
        sso_id: Uuid,
        public_client: bool,
        scopes: Vec<String>,
        mfa_verified_at: Option<OffsetDateTime>,
        session_kind: String,
        last_seen_at: OffsetDateTime,
        is_superadmin: bool,
        #[sea_orm(nested)]
        tenant: Option<TenantContext>,
    }
    // Use a single snapshot for role, policy revisions, workspace and session.
    // The client may be a public sibling and not locked by the caller.
    let sql = format!(
        "SELECT u.id,u.username::text,u.email::text,u.phone::text,u.email_verified_at,u.phone_verified_at,
                u.nickname,u.avatar_url,u.status::text,u.created_at,u.updated_at,u.deleted_at,
                oc.type='public' AS public_client,oc.scopes,
                s.id AS sso_id,s.mfa_verified_at,s.session_kind,s.last_seen_at,
                EXISTS (SELECT FROM admin_roles r WHERE r.user_id=u.id AND r.role='super_admin') AS is_superadmin,
                {CONTEXT_COLUMNS}
         FROM {} AND c.id=$4 AND s.user_id=$5 AND c.tenant_id IS NOT DISTINCT FROM $6
           AND oc.token_version=$7 AND ua.token_version=$8 AND to_timestamp($9::bigint)>statement_timestamp()",
        *LIVE_CLIENT_SESSIONS
    );
    let Some(session) = LiveSession::find_by_statement(crate::db::pg(
        sql,
        [
            client.id.into(),
            client.app_id.into(),
            (config.sso.session_idle_ttl_seconds as i64).into(),
            sid.into(),
            id.into(),
            tenant.into(),
            claims.client_version.into(),
            claims.access_version.into(),
            claims.exp.into(),
        ],
    ))
    .one(db)
    .await?
    else {
        return Ok(None);
    };
    if !claims
        .scope
        .split_whitespace()
        .all(|s| super::scope::contains(&session.scopes, s))
    {
        return Ok(None);
    }
    if tenant.is_some()
        && session.tenant.as_ref().is_none_or(|ctx| {
            !ctx.matches_versions(claims.tenant_version, claims.tenant_member_version)
                || Some(ctx.tenant_kind.as_str()) != claims.tenant_kind.as_deref()
        })
    {
        return Ok(None);
    }
    Ok(Some(ActiveAccess {
        claims,
        user: session.user,
        client_id: client.id,
        app_id: client.app_id,
        public_client: session.public_client,
        is_superadmin: session.is_superadmin,
        last_seen_at: session.last_seen_at,
        mfa_verified_at: session.mfa_verified_at,
        device_session: session.session_kind == "device",
        sso_session_id: session.sso_id,
        client_session_id: sid,
        tenant: session.tenant,
    }))
}

#[derive(FromQueryResult)]
pub(crate) struct LiveRefresh {
    pub user_id: Uuid,
    pub client_session_id: Uuid,
    pub scopes: Vec<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    #[sea_orm(nested)]
    pub tenant: Option<TenantContext>,
    issued_tenant: Option<Uuid>,
    issued_version: Option<i64>,
    issued_member_version: Option<i64>,
}

pub(crate) enum RefreshUse {
    Inspect,
    Revoke,
}

/// Rotation predecessors may revoke their own family, but are never active.
/// Resolve the opaque credential and its exact RP/SSO pair in one statement.
pub(crate) async fn live_refresh(
    db: &impl ConnectionTrait,
    client: &oauth_clients::Model,
    token: &str,
    idle_ttl: u64,
    usage: RefreshUse,
) -> Result<Option<LiveRefresh>, sea_orm::DbErr> {
    // Our opaque refresh tokens are base64url. A JWT cannot match this table.
    if token.contains('.') {
        return Ok(None);
    }
    // Start with the unique token hash. Without this bounded lateral lookup
    // PostgreSQL can enumerate every active session for the client first.
    let sql = format!(
        "SELECT r.user_id,r.client_session_id,r.scopes,r.created_at,r.expires_at,
                r.tenant_id AS issued_tenant,r.tenant_version AS issued_version,
                r.tenant_member_version AS issued_member_version,workspace.*
         FROM refresh_tokens r
         CROSS JOIN LATERAL (
            SELECT {CONTEXT_COLUMNS} FROM {}
              AND c.id=r.client_session_id AND s.id=r.session_id AND s.user_id=r.user_id
              AND c.tenant_id IS NOT DISTINCT FROM r.tenant_id
            LIMIT 1
         ) workspace
         WHERE r.token_hash=$4 AND r.client_id=$1 AND r.app_id=$2
           AND r.expires_at>statement_timestamp()
           AND (r.revoked_at IS NULL OR ($5 AND r.revoke_reason='rotation'))",
        *LIVE_CLIENT_SESSIONS,
    );
    let result = LiveRefresh::find_by_statement(crate::db::pg(
        sql,
        [
            client.id.into(),
            client.app_id.into(),
            (idle_ttl as i64).into(),
            pero_utils::crypto::sha256_hex(token).into(),
            matches!(usage, RefreshUse::Revoke).into(),
        ],
    ))
    .one(db)
    .await?;
    Ok(result.filter(|row| {
        (row.issued_tenant.is_none()
            || row.tenant.as_ref().is_some_and(|ctx| {
                ctx.matches_versions(row.issued_version, row.issued_member_version)
            }))
            && (matches!(usage, RefreshUse::Revoke)
                || super::scope::allowed(&row.scopes, &client.scopes))
    }))
}

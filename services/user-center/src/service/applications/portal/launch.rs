use super::Error;
use crate::{
    db::entity::sso_sessions,
    service::{
        accounts::account_security,
        administration::admin,
        admission::access,
        applications::{app::homepage, client},
        authentication::security::{RecentAuthPolicy, execute},
        organizations::tenant_context,
    },
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{DatabaseTransaction, FromQueryResult, TransactionTrait};
use time::OffsetDateTime;
use uuid::Uuid;

pub(super) const CLIENT_SQL: &str =
    "cl.status='active' AND cl.purpose='user' AND 'authorization_code'=ANY(cl.grant_types)";
const CHANGED: Error = Error::Invalid("portal_space_changed");
const UNAVAILABLE: Error = Error::Invalid("portal_entry_unavailable");

struct Grant {
    home: Option<String>,
    revision: i64,
    session: sso_sessions::Model,
}

async fn lock(
    txn: &DatabaseTransaction,
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
) -> Result<Grant, Error> {
    admin::read_lock_policy(txn).await?;
    let app = access::ordinary_app(txn, id).await.map_err(|e| match e {
        Error::Invalid("enrollment_unavailable") => Error::Invalid("not_found"),
        other => other,
    })?;
    // Keep app → grant → account lock order. The effective view uses statement_timestamp(),
    // so only decide eligibility after waiting for the grant and account locks.
    access::lock_user_app_access(txn, session.user_id, id)
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    let (_, current) = account_security::lock_account(txn, session, &state.config.sso).await?;
    let grant = access::active_app_access(txn, session.user_id, id)
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    Ok(Grant {
        home: app.homepage_url,
        revision: grant.access_revision,
        session: current,
    })
}

#[derive(FromQueryResult)]
struct Entry {
    bound: bool,
    login_uri: Option<String>,
    remembered: bool,
    tenant_id: Option<Uuid>,
}
async fn entry(txn: &DatabaseTransaction, user: Uuid, id: Uuid) -> Result<Entry, Error> {
    Entry::find_by_statement(crate::db::pg(format!(
            "SELECT s.launch_client_id IS NOT NULL AS bound,cl.login_uri,
                    p.app_id IS NOT NULL AS remembered,p.tenant_id
             FROM apps a LEFT JOIN app_portal_settings s ON s.app_id=a.id
             LEFT JOIN oauth_clients cl ON cl.app_id=a.id AND cl.id=s.launch_client_id AND {CLIENT_SQL}
             LEFT JOIN user_portal_spaces p ON p.app_id=a.id AND p.user_id=$1 WHERE a.id=$2"
        ),
        [user.into(), id.into()],
    ))
    .one(txn)
    .await?
    .ok_or(Error::Invalid("not_found"))
}

async fn validate_space(
    txn: &DatabaseTransaction,
    user: Uuid,
    id: Uuid,
    tenant: Uuid,
) -> Result<(), Error> {
    if !tenant_context::lock_context(txn, user, Some(tenant)).await?
        || tenant_context::active(txn, user, id, tenant)
            .await?
            .is_none()
    {
        return Err(CHANGED);
    }
    Ok(())
}
async fn remember_space(
    txn: &DatabaseTransaction,
    user: Uuid,
    id: Uuid,
    tenant: Uuid,
) -> Result<(), Error> {
    execute(
        txn,
        "INSERT INTO user_portal_spaces(user_id,app_id,tenant_id) VALUES($1,$2,$3)
         ON CONFLICT(user_id,app_id) DO UPDATE SET tenant_id=excluded.tenant_id
         WHERE user_portal_spaces.tenant_id IS DISTINCT FROM excluded.tenant_id",
        vec![user.into(), id.into(), tenant.into()],
    )
    .await?;
    Ok(())
}

pub(crate) async fn preference(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
    action: &str,
    tenant: Option<Uuid>,
) -> Result<(), Error> {
    let user = session.user_id;
    let txn = state.db.begin().await?;
    let grant = lock(&txn, state, session, id).await?;
    match (action, tenant) {
        ("favorite", None) => {
            execute(
                &txn,
                "INSERT INTO user_portal_apps(user_id,app_id,favorited_at) VALUES($1,$2,statement_timestamp())
                 ON CONFLICT(user_id,app_id) DO UPDATE SET favorited_at=excluded.favorited_at
                 WHERE user_portal_apps.favorited_at IS NULL",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("unfavorite", None) => {
            execute(
                &txn,
                "MERGE INTO user_portal_apps p USING (VALUES($1::uuid,$2::uuid)) e(uid,aid)
             ON p.user_id=e.uid AND p.app_id=e.aid
             WHEN MATCHED AND p.last_opened_at IS NULL THEN DELETE
             WHEN MATCHED AND p.favorited_at IS NOT NULL THEN UPDATE SET favorited_at=NULL",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("clear_space", None) => {
            execute(
                &txn,
                "DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("save_space", Some(space)) => {
            if !entry(&txn, user, id)
                .await?
                .login_uri
                .as_deref()
                .is_some_and(client::valid_login_uri)
            {
                return Err(UNAVAILABLE);
            }
            validate_space(&txn, user, id, space).await?;
            remember_space(&txn, user, id, space).await?;
        }
        _ => return Err(Error::Invalid("invalid_request")),
    }
    RecentAuthPolicy::from(&state.config.sso)
        .require_live(&grant.session, OffsetDateTime::now_utc())?;
    txn.commit().await?;
    Ok(())
}
async fn history(
    txn: &DatabaseTransaction,
    user: Uuid,
    id: Uuid,
    revision: i64,
) -> Result<(), sea_orm::DbErr> {
    // Record only the grant that was used for the launch. A shared lock on
    // that row serializes revocation without locking the entire account again.
    execute(
        txn,
        "INSERT INTO user_portal_apps(user_id,app_id,last_opened_at)
         SELECT g.user_id,g.app_id,statement_timestamp()
         FROM effective_user_app_access g JOIN apps a ON a.id=g.app_id
         WHERE g.user_id=$1 AND g.app_id=$2 AND g.access_revision=$3
           AND g.status='active' AND a.status='active' FOR SHARE OF g
         ON CONFLICT(user_id,app_id) DO UPDATE
         SET last_opened_at=GREATEST(user_portal_apps.last_opened_at,excluded.last_opened_at)",
        vec![user.into(), id.into(), revision.into()],
    )
    .await
}

/// Only the member's own workspaces are diagnostic targets. Keep this out of
/// the paged catalogue: a single app can be shared by many organizations.
#[derive(serde::Serialize, FromQueryResult)]
pub(super) struct Guidance {
    id: Uuid,
    name: String,
    kind: String,
    next: String,
}

pub(super) async fn guidance(
    txn: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    space: Option<Uuid>,
) -> Result<Vec<Guidance>, Error> {
    let preview = tenant_context::admission_preview_sql();
    let admin = access::SUPER_ADMIN_ACCESS_SQL;
    let first = access::first_login_policy(txn, user, app).await?.is_some();
    Ok(Guidance::find_by_statement(crate::db::pg(format!("SELECT t.id,t.name,t.kind,
            CASE WHEN p.id IS NOT NULL AND
                (p.candidate OR (t.kind='personal' AND $3) OR EXISTS ({admin})) THEN 'login'
                 WHEN p.id IS NOT NULL THEN 'access'
                 WHEN r.status='pending' THEN 'pending'
                 WHEN m.role='owner' THEN 'request'
                 WHEN EXISTS (SELECT 1 FROM inbox_messages i WHERE i.kind='tenant_app_suggested'
                    AND i.tenant_id=t.id AND i.app_id=a.id AND i.created_at>statement_timestamp()-interval '1 day') THEN 'sent'
                 ELSE 'suggest' END AS next
            FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
            JOIN apps a ON a.id=$2 AND (a.tenant_mode='both' OR a.tenant_mode=t.kind)
            LEFT JOIN ({preview}) p ON p.id=t.id
            LEFT JOIN tenant_app_requests r ON r.tenant_id=t.id AND r.app_id=a.id
            WHERE m.user_id=$1 AND m.status='active' AND t.status='active'
              AND NOT COALESCE(p.active,false) AND ($4::uuid IS NULL OR t.id=$4)
            ORDER BY t.kind DESC,t.name,t.id"),
        [user.into(),app.into(),first.into(),space.into()])).all(txn).await?)
}

#[derive(serde::Serialize, FromQueryResult)]
pub(super) struct Invited {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    #[serde(skip)]
    uri: String,
    #[sea_orm(skip)]
    host: String,
}

pub(super) async fn invited(
    txn: &DatabaseTransaction,
    user: Uuid,
    app: Uuid,
    id: Uuid,
) -> Result<Option<Invited>, Error> {
    let entry = Invited::find_by_statement(crate::db::pg(format!("SELECT i.id,i.tenant_id,i.expires_at,t.name,cl.login_uri AS uri
                 FROM tenant_invitations i JOIN oauth_clients cl ON cl.id=i.client_id
                 JOIN tenants t ON t.id=i.tenant_id AND t.status='active'
                 JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=i.invitee_id AND m.status='active'
                 WHERE i.id=$3 AND i.invitee_id=$1 AND i.status='accepted' AND i.expires_at>statement_timestamp()
                    AND cl.app_id=$2 AND cl.login_uri IS NOT NULL AND {CLIENT_SQL}"),
        [user.into(),app.into(),id.into()])).one(txn).await?;
    Ok(entry
        .filter(|v| client::valid_login_uri(&v.uri))
        .and_then(|mut v| {
            v.host = url::Url::parse(&v.uri).ok()?.host_str()?.to_owned();
            Some(v)
        }))
}

/// Launch only the registered login URI. The interactive OAuth transaction
/// remains the sole authority for opening a new grant.
pub(crate) async fn start(
    state: &AppState,
    session: &SsoSession,
    app: Uuid,
    tenant: Uuid,
    invitation: Option<Uuid>,
) -> Result<String, Error> {
    let txn = state.db.begin().await?;
    let user = session.user_id;
    admin::read_lock_policy(&txn).await?;
    access::ordinary_app(&txn, app).await?;
    if access::lock_user_app_access(&txn, user, app)
        .await?
        .as_ref()
        .is_some_and(access::blocked)
    {
        return Err(CHANGED);
    }
    let (_, current) = account_security::lock_account(&txn, session, &state.config.sso).await?;
    if !tenant_context::lock_context(&txn, user, Some(tenant)).await? {
        return Err(CHANGED);
    }
    let active = tenant_context::active(&txn, user, app, tenant)
        .await?
        .is_some();
    if !active
        && !guidance(&txn, user, app, Some(tenant))
            .await?
            .iter()
            .any(|v| v.next == "login")
    {
        return Err(CHANGED);
    }
    let uri = if let Some(id) = invitation {
        invited(&txn, user, app, id)
            .await?
            .filter(|v| v.tenant_id == tenant)
            .ok_or(CHANGED)?
            .uri
    } else {
        entry(&txn, user, app)
            .await?
            .login_uri
            .filter(|v| client::valid_login_uri(v))
            .ok_or(UNAVAILABLE)?
    };
    RecentAuthPolicy::from(&state.config.sso).require_live(&current, OffsetDateTime::now_utc())?;
    txn.commit().await?;
    Ok(crate::web::login_flow::login_target(
        uri,
        Some(tenant),
        None,
    ))
}

pub(crate) async fn open(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
    tenant: Option<Uuid>,
    remember: bool,
) -> Result<String, Error> {
    let user = session.user_id;
    let txn = state.db.begin().await?;
    let grant = lock(&txn, state, session, id).await?;
    let entry = entry(&txn, user, id).await?;
    let target = if entry.bound {
        let uri = entry
            .login_uri
            .filter(|v| client::valid_login_uri(v))
            .ok_or(UNAVAILABLE)?;
        let space = if let Some(space) = tenant {
            space
        } else if remember {
            return Err(Error::Invalid("invalid_request"));
        } else if entry.remembered {
            entry.tenant_id.ok_or(CHANGED)?
        } else {
            let choices = tenant_context::launch_choices(&txn, user, id).await?;
            let [choice] = choices.as_slice() else {
                return Err(CHANGED);
            };
            *choice
        };
        validate_space(&txn, user, id, space).await?;
        if remember {
            remember_space(&txn, user, id, space).await?;
        } else if tenant.is_some() && entry.remembered && entry.tenant_id != tenant {
            // A one-time choice keeps a still valid default, but releases an invalid one.
            let valid = if let Some(saved) = entry.tenant_id {
                tenant_context::active(&txn, user, id, saved)
                    .await?
                    .is_some()
            } else {
                false
            };
            if !valid {
                execute(
                    &txn,
                    "DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
                    vec![user.into(), id.into()],
                )
                .await?;
            }
        }
        crate::web::login_flow::login_target(uri, Some(space), None)
    } else {
        if tenant.is_some() || remember {
            return Err(Error::Invalid("invalid_request"));
        }
        let uri = grant
            .home
            .as_deref()
            .and_then(homepage)
            .ok_or(UNAVAILABLE)?;
        if tenant_context::launch_choices(&txn, user, id)
            .await?
            .is_empty()
        {
            return Err(CHANGED);
        }
        uri.into()
    };
    RecentAuthPolicy::from(&state.config.sso)
        .require_live(&grant.session, OffsetDateTime::now_utc())?;
    txn.commit().await?;
    // An independent short write cannot roll back an explicitly saved space.
    let recorded = crate::db::helper::best_effort(
        &state.db,
        std::time::Duration::from_millis(300),
        async |txn| history(txn, user, id, grant.revision).await,
    )
    .await;
    if recorded.is_none() {
        tracing::warn!("Portal history unavailable");
    }
    Ok(target)
}

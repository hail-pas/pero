use super::Error;
use crate::{
    db::entity::sso_sessions,
    service::{
        access, account_security, admin,
        app::homepage,
        client,
        security::{RecentAuthPolicy, execute},
        tenant_context,
    },
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{DatabaseTransaction, DbBackend, FromQueryResult, Statement, TransactionTrait};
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
    Entry::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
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
        ("open", None) => {
            if grant.home.as_deref().and_then(homepage).is_none() {
                return Err(Error::Invalid("not_found"));
            }
            history(&txn, user, id, grant.revision).await?;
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

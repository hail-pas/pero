//! Self-service access for authenticated users of ordinary applications.
use super::{ManagementError as Error, access, permissions, security::execute};
use crate::{
    db::entity::users,
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, FromQueryResult, Statement, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

// Both the portal and authenticated request flow evaluate the effective registration policy.
pub(crate) const ACCESS_MODE_SQL: &str = "CASE
    WHEN COALESCE(p.mode, platform.mode) <> 'self_service' THEN 'managed'
    WHEN COALESCE(p.approval_required, platform.approval_required) THEN 'approval'
    ELSE 'open'
END";

// A pending request has no retry time. Use the same boundary for writes,
// diagnostics and the portal's next refresh.
pub(super) const RESUBMIT_AT_SQL: &str = "CASE prev.status
    WHEN 'approved' THEN statement_timestamp()
    WHEN 'rejected' THEN prev.updated_at + interval '5 minutes'
    WHEN 'closed' THEN prev.updated_at + interval '10 seconds' END";

#[derive(FromQueryResult)]
pub struct Policy {
    pub mode: String,
    pub paused: bool,
    pub domains: Vec<String>,
}

pub async fn policy<C: ConnectionTrait>(db: &C, app: Uuid) -> Result<Policy, Error> {
    Policy::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT {ACCESS_MODE_SQL} AS mode, platform.emergency_stop AS paused,
                    COALESCE(p.domains, platform.domains) AS domains
                 FROM registration_policies platform
                 LEFT JOIN registration_policies p ON p.app_id = $1
                 WHERE platform.app_id IS NULL"
        ),
        [app.into()],
    ))
    .one(db)
    .await?
    .ok_or(Error::Invalid("enrollment_unavailable"))
}

pub(crate) fn check_email_domain(
    domains: &[String],
    user: &users::Model,
) -> Result<(), &'static str> {
    if domains.is_empty() {
        return Ok(());
    }
    let address = super::contact::ContactChannel::Email
        .verified_value(user)
        .ok_or("verified_email_required")?;
    if !super::enrollment::email_domain_allowed(domains, address) {
        return Err("email_domain_not_allowed");
    }
    Ok(())
}

pub(super) async fn close_if_managed<C: ConnectionTrait>(
    db: &C,
    app: Option<Uuid>,
) -> Result<(), sea_orm::DbErr> {
    execute(
        db,
        "UPDATE application_access_requests r SET status = 'closed',
             updated_at = LEAST(statement_timestamp(), COALESCE(r.renewal_base, r.requested_until))
         FROM registration_policies platform
         LEFT JOIN registration_policies p ON p.app_id = $1
         WHERE platform.app_id IS NULL AND r.status = 'pending'
           AND COALESCE(p.mode, platform.mode) <> 'self_service'
           AND (r.app_id = $1 OR ($1::uuid IS NULL AND NOT EXISTS (
               SELECT 1 FROM registration_policies override
               WHERE override.app_id = r.app_id)))",
        vec![app.into()],
    )
    .await
}

#[derive(FromQueryResult, serde::Serialize)]
pub struct RequestStatus {
    pub id: Uuid,
    pub status: String,
    pub reason: String,
}

pub async fn current<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
) -> Result<Option<RequestStatus>, sea_orm::DbErr> {
    RequestStatus::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id, status, reason FROM current_app_requests WHERE user_id = $1 AND app_id = $2",
        [user.into(), app.into()],
    ))
    .one(db)
    .await
}

#[derive(FromQueryResult, serde::Serialize)]
pub struct ApplicantRequest {
    pub id: Uuid,
    pub intent: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub until: Option<OffsetDateTime>,
    pub app_id: Uuid,
    pub app_name: String,
    pub app_code: String,
    pub tenant_id: Option<Uuid>,
    pub tenant_name: Option<String>,
    pub status: String,
    pub reason: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: time::OffsetDateTime,
}

pub async fn for_applicant<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    request: Option<Uuid>,
) -> Result<Vec<ApplicantRequest>, Error> {
    Ok(
        ApplicantRequest::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT r.id, a.id AS app_id, a.name AS app_name, a.code::text AS app_code,
                r.tenant_id, r.tenant_name, r.status, r.reason, r.updated_at,r.intent,r.until
         FROM (
             SELECT id, app_id, NULL::uuid AS tenant_id, NULL::text AS tenant_name,
                    status, NULLIF(reason, '') AS reason, updated_at,intent, CASE WHEN status='approved' THEN approved_until ELSE requested_until END AS until
             FROM current_app_requests WHERE user_id = $1
             UNION ALL
             SELECT r.request_id, r.app_id, t.id, t.name, r.status, NULL, r.updated_at,NULL,NULL
             FROM tenant_app_requests r
             JOIN tenants t ON t.id = r.tenant_id AND t.status <> 'deleted'
             JOIN tenant_members m ON m.tenant_id = t.id AND m.user_id = $1 AND m.status = 'active'
             WHERE r.requested_by = $1
         ) r JOIN apps a ON a.id = r.app_id
         WHERE $2::uuid IS NULL OR r.id=$2
         ORDER BY r.updated_at DESC, a.id, r.tenant_id",
            [user.into(), request.into()],
        ))
        .all(db)
        .await?,
    )
}

pub async fn current_reminder<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    reminder: Uuid,
) -> Result<bool, Error> {
    Ok(db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT 1 FROM account_messages WHERE id=$1 AND user_id=$2 AND app_id=$3 AND kind='app_access_expiring' AND current",
        [reminder.into(), user.into(), app.into()],
    )).await?.is_some())
}

#[derive(Default)]
pub struct RequestTerm<'a> {
    pub reminder_id: Option<Uuid>,
    pub until: Option<OffsetDateTime>,
    pub renew: bool,
    pub note: &'a str,
    pub independent: bool,
}

pub async fn submit(state: &AppState, session: &SsoSession, app: Uuid) -> Result<bool, Error> {
    submit_term(state, session, app, RequestTerm::default()).await
}

/// A true result means the caller may continue the normal authorization flow.
pub async fn submit_term(
    state: &AppState,
    session: &SsoSession,
    app: Uuid,
    term: RequestTerm<'_>,
) -> Result<bool, Error> {
    let txn = state.db.begin().await?;
    // A first grant has no access row to lock. Serialize its creation with other
    // admission writers before taking the account lock.
    super::admin::lock_policy(&txn).await?;
    let app = access::ordinary_app(&txn, app).await?;
    let existing_access = access::lock_user_app_access(&txn, session.user_id, app.id).await?;
    let user =
        super::account_security::lock_account_session(&txn, session, &state.config.sso).await?;
    if let Some(reminder) = term.reminder_id
        && !current_reminder(&txn, session.user_id, app.id, reminder).await?
    {
        return Err(Error::Invalid("reminder_changed"));
    }
    let current = existing_access.as_ref();
    if current.is_some_and(access::blocked) {
        return Err(Error::Invalid("app_access_disabled"));
    }
    if term.independent && term.until.is_none() {
        return Err(Error::Invalid("invalid_expiry"));
    }
    let base = if term.renew {
        let existing = current
            .filter(|r| access::direct(r))
            .ok_or(Error::Invalid("invalid_expiry"))?;
        if !existing
            .direct_expires_at
            .zip(term.until)
            .is_some_and(|(prev, next)| next > prev)
        {
            return Err(Error::Invalid("invalid_expiry"));
        }
        existing.direct_expires_at
    } else {
        if current.is_some_and(access::direct)
            || (!term.independent && current.is_some_and(access::explicit))
        {
            return Ok(true);
        }
        None
    };
    if term.note.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    let policy = policy(&txn, app.id).await?;
    if app.tenant_mode == "organization" || policy.paused || policy.mode == "managed" {
        return Err(Error::Invalid("registration_closed"));
    }
    check_email_domain(&policy.domains, &user).map_err(Error::Invalid)?;
    // A renewal lapses with the original grant, even if its requested end is
    // still in the future. Account locks and audit writes can both block.
    let check_deadline = || {
        if base
            .or(term.until)
            .is_some_and(|end| end <= OffsetDateTime::now_utc())
        {
            return Err(Error::Invalid("invalid_expiry"));
        }
        Ok(())
    };
    check_deadline()?;
    if policy.mode == "open" {
        access::grant_explicit(
            &txn,
            session.user_id,
            app.id,
            session.user_id,
            access::GrantSource::SelfService,
            term.until,
        )
        .await?;
        check_deadline()?;
        txn.commit().await?;
        return Ok(true);
    }
    let id = Uuid::now_v7();
    let inserted = txn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("INSERT INTO application_access_requests (id,user_id,app_id,intent,requested_until,request_note,renewal_base)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (user_id, app_id) DO UPDATE SET id = EXCLUDED.id, status = 'pending',
                 intent=EXCLUDED.intent, requested_until=EXCLUDED.requested_until, approved_until=NULL,
                 request_note=EXCLUDED.request_note,renewal_base=EXCLUDED.renewal_base,
                 decided_by = NULL, reason = '', created_at = now(), updated_at = now()
             WHERE EXISTS (
                 SELECT 1 FROM current_app_requests prev
                 WHERE prev.id=application_access_requests.id AND ({RESUBMIT_AT_SQL})<=statement_timestamp()
             )"),
            [id.into(), session.user_id.into(), app.id.into(),(if term.renew {"renew"}else{"join"}).into(),term.until.into(),term.note.trim().into(),base.into()],
        ))
        .await?
        .rows_affected();
    if inserted == 0 {
        return if self::current(&txn, session.user_id, app.id)
            .await?
            .is_some_and(|r| r.status == "pending")
        {
            Ok(false)
        } else {
            Err(Error::Invalid("rate_limited"))
        };
    }
    access::audit(
        &txn,
        session.user_id,
        session.user_id,
        app.id,
        "app_access_requested",
        serde_json::json!({"request_id": id}),
    )
    .await?;
    check_deadline()?;
    txn.commit().await?;
    Ok(false)
}

pub async fn withdraw(
    state: &AppState,
    session: &SsoSession,
    app: Uuid,
    request: Option<Uuid>,
) -> Result<(), Error> {
    let request = request.ok_or(Error::Invalid("invalid_request"))?;
    let txn = state.db.begin().await?;
    super::admin::read_lock_policy(&txn).await?;
    access::ordinary_app(&txn, app).await?;
    super::account_security::lock_account_session(&txn, session, &state.config.sso).await?;
    let updated = txn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE application_access_requests r SET status='closed', updated_at=now()
             FROM current_app_requests c
             WHERE r.id=c.id AND r.status='pending' AND c.status='pending'
               AND c.id=$1 AND c.user_id=$2 AND c.app_id=$3",
            [request.into(), session.user_id.into(), app.into()],
        ))
        .await?;
    if updated.rows_affected() == 0 {
        return Err(Error::Invalid("request_not_pending"));
    }
    access::audit(
        &txn,
        session.user_id,
        session.user_id,
        app,
        "app_access_request_withdrawn",
        serde_json::json!({"request_id": request}),
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Read just the due range of the partial index while holding the policy lock.
pub(crate) async fn close_expired<C: ConnectionTrait>(db: &C) -> Result<bool, sea_orm::DbErr> {
    let closed = db
        .execute_raw(Statement::from_string(
            DbBackend::Postgres,
            "UPDATE application_access_requests r SET status='closed', updated_at=due.expires_at
             FROM (
                 SELECT id, expires_at FROM current_app_requests
                 WHERE stored_status='pending' AND requested_until IS NOT NULL
                   AND expires_at<=statement_timestamp()
                 ORDER BY expires_at LIMIT 100
             ) due WHERE r.id=due.id",
        ))
        .await?;
    Ok(closed.rows_affected() == 100)
}

pub(super) async fn close<C: ConnectionTrait>(
    db: &C,
    user: Option<Uuid>,
    app: Option<Uuid>,
) -> Result<u64, sea_orm::DbErr> {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE application_access_requests SET status = 'closed',
             updated_at = LEAST(statement_timestamp(), COALESCE(renewal_base, requested_until))
         WHERE status = 'pending' AND ($1::uuid IS NULL OR user_id = $1) AND ($2::uuid IS NULL OR app_id = $2)",
        [user.into(), app.into()],
    ))
    .await
    .map(|result| result.rows_affected())
}

#[derive(FromQueryResult, serde::Serialize)]
pub struct PendingRequest {
    pub intent: String,
    pub request_note: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub requested_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub current_until: Option<OffsetDateTime>,
    pub id: Uuid,
    pub username: String,
}

// Match the partial queue index before checking whether a request has expired.
pub(crate) const PENDING_REQUESTS: &str =
    "r.stored_status = 'pending' AND r.status = 'pending' AND r.user_id <> $2
    AND ($1 OR NOT EXISTS (SELECT 1 FROM admin_roles a WHERE a.user_id = r.user_id))";

#[derive(FromQueryResult)]
pub(crate) struct PendingApp {
    pub(crate) app_id: Uuid,
    pub(crate) name: String,
    pub(crate) count: i64,
}

pub(crate) async fn pending_apps<C: ConnectionTrait>(
    db: &C,
    access: &permissions::Access,
    reviewer: Uuid,
) -> Result<Vec<PendingApp>, Error> {
    let app_ids = access.app_ids(permissions::Permission::AppsMembersManage);
    if !access.super_admin && app_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = PendingApp::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT r.app_id, a.name, count(*) AS count FROM current_app_requests r
             JOIN apps a ON a.id = r.app_id AND NOT a.system
             WHERE {PENDING_REQUESTS} AND ($1 OR r.app_id = ANY($3::uuid[]))
             GROUP BY r.app_id, a.name"
        ),
        [access.super_admin.into(), reviewer.into(), app_ids.into()],
    ))
    .all(db)
    .await?;
    Ok(rows)
}

pub async fn pending<C: ConnectionTrait>(
    db: &C,
    app: Uuid,
    page: u64,
    include_admins: bool,
    reviewer: Uuid,
) -> Result<(Vec<PendingRequest>, bool), sea_orm::DbErr> {
    let size = crate::config::DASHBOARD_PAGE_SIZE as i64;
    let mut rows = PendingRequest::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT r.id, u.username::text,r.intent,r.request_note,r.requested_until,
                    r.renewal_base AS current_until
             FROM current_app_requests r
             JOIN users u ON u.id = r.user_id
             WHERE {PENDING_REQUESTS} AND r.app_id = $3
             ORDER BY r.created_at, r.id LIMIT $4 OFFSET $5"
        ),
        [
            include_admins.into(),
            reviewer.into(),
            app.into(),
            (size + 1).into(),
            ((page as i64 - 1) * size).into(),
        ],
    ))
    .all(db)
    .await?;
    let has_more = rows.len() > size as usize;
    rows.truncate(size as usize);
    Ok((rows, has_more))
}

pub async fn review(
    db: &DatabaseConnection,
    actor: &permissions::Actor,
    app: Uuid,
    request: Uuid,
    approve: bool,
    until: Option<OffsetDateTime>,
    reason: &str,
) -> Result<Uuid, Error> {
    let txn = db.begin().await?;
    let permission = permissions::authorize(&txn, actor).await?;
    permissions::app(
        &txn,
        &permission,
        app,
        permissions::Permission::AppsMembersManage,
    )
    .await?;
    let application = access::ordinary_app(&txn, app).await?;
    let row = txn.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT user_id,requested_until,renewal_base FROM current_app_requests WHERE id = $1 AND app_id = $2 AND status = 'pending'",
        [request.into(), app.into()],
    )).await?.ok_or(Error::Invalid("request_not_pending"))?;
    let user: Uuid = row.try_get("", "user_id")?;
    let requested: Option<OffsetDateTime> = row.try_get("", "requested_until")?;
    let base: Option<OffsetDateTime> = row.try_get("", "renewal_base")?;
    if actor.session.user_id == user {
        return Err(Error::Invalid("cannot_review_own_request"));
    }
    if reason.chars().count() > 500 {
        return Err(Error::Invalid("invalid_request"));
    }
    permissions::protect_user(&txn, &permission, user).await?;
    let (status, end, reason) = if approve {
        let policy = policy(&txn, app).await?;
        if application.tenant_mode == "organization" || policy.paused || policy.mode == "managed" {
            return Err(Error::Invalid("registration_closed"));
        }
        let end = until.or(requested);
        if requested.zip(end).is_some_and(|(limit, e)| e > limit) {
            return Err(Error::Invalid("invalid_expiry"));
        }
        let current = access::lock_user_app_access(&txn, user, app).await?;
        if let Some(base) = base {
            if !current
                .as_ref()
                .is_some_and(|r| access::direct(r) && r.direct_expires_at == Some(base))
            {
                return Err(Error::Invalid("request_not_pending"));
            }
            if end.is_none_or(|end| end <= base) {
                return Err(Error::Invalid("invalid_expiry"));
            }
        }
        if !policy.domains.is_empty() {
            let applicant = super::password::PasswordIdentityService::lock_user(&txn, user).await?;
            check_email_domain(&policy.domains, &applicant).map_err(Error::Invalid)?;
        }
        ("approved", end, "")
    } else {
        ("rejected", None, reason.trim())
    };
    // Decide against the live request before a new grant replaces the renewal base.
    let updated = txn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE application_access_requests r
             SET status=$2, decided_by=$3, approved_until=$4, reason=$5, updated_at=now()
             FROM current_app_requests c WHERE r.id=c.id AND c.id=$1 AND c.status='pending'",
            [
                request.into(),
                status.into(),
                actor.session.user_id.into(),
                end.into(),
                reason.into(),
            ],
        ))
        .await?;
    if updated.rows_affected() == 0 {
        return Err(Error::Invalid("request_not_pending"));
    }
    if approve {
        access::grant_explicit(
            &txn,
            user,
            app,
            actor.session.user_id,
            access::GrantSource::Approval(request),
            end,
        )
        .await?;
    } else {
        access::audit(
            &txn,
            actor.session.user_id,
            user,
            app,
            "app_access_rejected",
            serde_json::json!({"request_id": request, "reason": reason}),
        )
        .await?;
    }
    txn.commit().await?;
    Ok(user)
}

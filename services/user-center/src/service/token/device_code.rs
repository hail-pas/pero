use super::{
    TokenEndpointError as Error, TokenEndpointResult, TokenRequest, TokenService,
    authorization_code::UserGrant,
};
use crate::{
    db::entity::{oauth_clients, sso_sessions},
    service::{
        access, app_session,
        device::{self, Request},
        tenant_context,
    },
};
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend,
    FromQueryResult, QueryFilter, QuerySelect, Set, Statement, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

async fn stop(db: DatabaseTransaction, id: Uuid, status: &str, code: Code) -> TokenEndpointResult {
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
      "UPDATE device_authorizations SET status=$2,decided_at=COALESCE(decided_at,clock_timestamp()) WHERE id=$1 AND status IN ('approved','pending')",[id.into(),status.into()])).await?;
    db.commit().await?;
    Err(Error::error(code))
}

impl TokenService<'_> {
    pub(super) async fn poll(
        &self,
        form: &TokenRequest,
        client: &oauth_clients::Model,
        ip: Option<ipnetwork::IpNetwork>,
        agent: Option<String>,
    ) -> TokenEndpointResult {
        let raw = form
            .device_code
            .as_deref()
            .filter(|_| form.scope.is_none())
            .ok_or_else(|| Error::error(Code::InvalidRequest))?;
        let hash = pero_utils::crypto::sha256_hex(raw);
        let db = self.state.db.begin().await?;
        self.revalidate_grant(&db, client, form.client_secret.as_deref())
            .await?;
        let invalid = || Error::error(Code::InvalidGrant);
        let idle = self.state.config.sso.session_idle_ttl_seconds;
        // Most polls only advance the timer. Never take an approved row's lock
        // here: redemption must acquire the user's grant and session locks first.
        let pending = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "WITH pending AS (
                    SELECT id, next_poll_at>clock_timestamp() AS early
                    FROM device_authorizations
                    WHERE device_code_hash=decode($1,'hex') AND client_id=$2 AND client_version=$3
                      AND status='pending' AND expires_at>clock_timestamp()
                    FOR UPDATE
                 )
                 UPDATE device_authorizations d
                 SET interval_seconds=d.interval_seconds+5*pending.early::int,
                     next_poll_at=clock_timestamp()+make_interval(secs=>d.interval_seconds+5*pending.early::int)
                 FROM pending WHERE d.id=pending.id RETURNING pending.early",
                [hash.clone().into(), client.id.into(), client.token_version.into()],
            ))
            .await?;
        if let Some(row) = pending {
            let early: bool = row.try_get("", "early")?;
            db.commit().await?;
            return Err(Error::error(if early {
                Code::SlowDown
            } else {
                Code::AuthorizationPending
            }));
        }
        // Locate the owner before taking any grant locks. Lock the device request last.
        let read = |lock: bool| {
            Request::find_by_statement(Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT * FROM device_authorizations WHERE device_code_hash=decode($1,'hex') AND client_id=$2 AND client_version=$3 {}",
                    if lock { "FOR UPDATE" } else { "" }
                ),
                [
                    hash.clone().into(),
                    client.id.into(),
                    client.token_version.into(),
                ],
            ))
        };
        let d = read(false).one(&db).await?.ok_or_else(invalid)?;
        let mut locked = None;
        if d.status == "approved" {
            let user = d.user_id.ok_or_else(invalid)?;
            let grant = access::lock_grant_access(&db, user, d.app_id).await?;
            let browser =
                crate::db::helper::session::app_query(OffsetDateTime::now_utc(), idle, d.app_id)
                    .filter(sso_sessions::Column::Id.eq(d.approval_session_id.ok_or_else(invalid)?))
                    .filter(sso_sessions::Column::UserId.eq(user))
                    .lock_shared()
                    .one(&db)
                    .await?;
            if tenant_context::lock_context(&db, user, d.tenant_id).await? {
                app_session::lock_devices(&db, user, d.app_id, None).await?;
                locked = grant.zip(browser);
            }
        }
        let row = read(true).one(&db).await?.ok_or_else(invalid)?;
        match row.status.as_str() {
            "consumed" => return Err(invalid()),
            "denied" => return Err(Error::error(Code::AccessDenied)),
            "expired" => return Err(Error::error(Code::ExpiredToken)),
            _ => {}
        }
        let now = OffsetDateTime::now_utc();
        if row.expires_at <= now {
            return stop(db, d.id, "expired", Code::ExpiredToken).await;
        }
        let early = now < row.next_poll_at;
        if early || d.status == "pending" {
            // A concurrent approval is picked up on the next poll, without reversing lock order.
            db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "UPDATE device_authorizations SET interval_seconds=interval_seconds+$2,
                next_poll_at=clock_timestamp()+make_interval(secs=>interval_seconds+$2) WHERE id=$1",
                [d.id.into(),(if early{5_i32}else{0}).into()])).await?;
            db.commit().await?;
            return Err(Error::error(if early {
                Code::SlowDown
            } else {
                Code::AuthorizationPending
            }));
        }
        let Some((grant, browser)) = locked else {
            return stop(db, d.id, "denied", Code::AccessDenied).await;
        };
        let user = grant.user.id;
        let ctx =
            tenant_context::active(&db, user, d.app_id, d.tenant_id.ok_or_else(invalid)?).await?;
        let evict = device::victim(&db, user, d.app_id, idle).await?;
        let Some(mut ctx) = ctx.filter(|ctx| {
            Some(ctx.tenant_version) == d.tenant_version
                && Some(ctx.tenant_member_version) == d.tenant_member_version
                && Some(grant.token_version) == d.access_version
                && d.app_id == client.app_id
                && d.access_until.is_none_or(|at| at > now)
                && (evict.is_none() || evict == d.evict_app_session_id)
                && crate::service::scope::allowed(&d.scopes, &client.scopes)
        }) else {
            return stop(db, d.id, "denied", Code::AccessDenied).await;
        };
        let end = now + time::Duration::seconds(self.state.config.sso.session_ttl_seconds as i64);
        ctx.access_until = Some(
            [ctx.access_until, d.access_until]
                .into_iter()
                .flatten()
                .fold(end, std::cmp::min),
        );
        let session = sso_sessions::ActiveModel {
            id: Set(Uuid::now_v7()),
            session_kind: Set("device".into()),
            user_id: Set(user),
            token_hash: Set(pero_utils::crypto::sha256_hex(
                &pero_utils::crypto::generate_token(),
            )),
            identity_id: Set(browser.identity_id),
            provider_id: Set(browser.provider_id),
            reauthenticated_at: Set(browser.reauthenticated_at),
            oidc_reauthenticated_at: Set(browser.oidc_reauthenticated_at),
            mfa_required: Set(browser.mfa_required),
            mfa_verified_at: Set(browser.mfa_verified_at),
            ip: Set(ip),
            user_agent: Set(agent),
            expires_at: Set(ctx.access_until.unwrap_or(end)),
            ..Default::default()
        }
        .insert(&db)
        .await?;
        let input = UserGrant {
            tenant: Some(&ctx),
            scopes: &d.scopes,
            code: None,
            admission: app_session::Admission {
                client_id: client.id,
                tenant_id: d.tenant_id,
                admission_session_id: None,
                admission_revoked: false,
                takeover_allowed: evict.is_some(),
            },
        };
        let (body, sid) = self
            .issue_user_tokens(&db, client, input, &grant, &session)
            .await?;
        let written=db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE device_authorizations SET status='consumed',consumed_at=clock_timestamp(),issued_client_session_id=$2
             WHERE id=$1 AND status='approved' AND expires_at>clock_timestamp()",[d.id.into(),sid.into()])).await?;
        if written.rows_affected() != 1 {
            return Err(Error::error(Code::ExpiredToken));
        }
        access::audit(
            &db,
            user,
            user,
            d.app_id,
            "device_redeemed",
            serde_json::json!({"request":d.id,"client":client.id,"evicted":evict}),
        )
        .await?;
        db.commit().await?;
        Ok(body)
    }
}

//! RFC 8628. No browser redirect or synthetic authorization code.
use crate::{
    db::{entity::oauth_clients, helper::session::lock_active},
    service::{
        admission::access,
        oauth2::{
            app_session, scope,
            token::{TokenEndpointError, TokenService},
        },
        organizations::tenant_context,
    },
    state::{app::AppState, session::SsoSession},
};
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use pero_utils::crypto;
use sea_orm::{
    ConnectionTrait, DbErr, EntityTrait, FromQueryResult, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

fn key(s: &AppState) -> &[u8] {
    s.config
        .sso
        .cookie_signing_secret
        .expose_secret()
        .as_bytes()
}
fn mac(s: &AppState, raw: &str) -> String {
    crypto::hmac_sha256(format!("pero/device/user-code/v1/{raw}").as_bytes(), key(s))
}
pub(crate) fn verification_uri(s: &AppState) -> String {
    format!("{}/device", s.config.sso.base_url.trim_end_matches('/'))
}

pub(crate) async fn start(
    s: &AppState,
    client: &oauth_clients::Model,
    requested: Option<&str>,
    secret: Option<&str>,
) -> Result<Value, TokenEndpointError> {
    let mut scopes = scope::parse(requested.unwrap_or("openid"))
        .filter(|v| {
            crate::service::applications::client::device_scopes(v)
                && scope::allowed(v, &client.scopes)
        })
        .ok_or_else(|| TokenEndpointError::error(Code::InvalidScope))?;
    scopes.sort();
    scopes.dedup();
    let db = s.db.begin().await?;
    TokenService::new(s)
        .revalidate_grant(&db, client, secret)
        .await?;
    if db
        .query_one_raw(crate::db::pg(
            "SELECT id FROM apps WHERE id=$1 AND status='active' AND NOT system FOR SHARE",
            [client.app_id.into()],
        ))
        .await?
        .is_none()
    {
        return Err(TokenEndpointError::error(Code::UnauthorizedClient));
    }
    for _ in 0..5 {
        let raw = crypto::generate_token();
        let code = crypto::device_user_code();
        let inserted = db.execute_raw(crate::db::pg(
            "INSERT INTO device_authorizations(client_id,app_id,client_version,scopes,device_code_hash,user_code_mac)
             VALUES($1,$2,$3,$4,decode($5,'hex'),decode($6,'hex')) ON CONFLICT DO NOTHING",
            [client.id.into(),client.app_id.into(),client.token_version.into(),scopes.clone().into(),crypto::sha256_hex(&raw).into(),mac(s,&code).into()])).await?;
        if inserted.rows_affected() == 1 {
            db.commit().await?;
            let display = format!("{}-{}", &code[..4], &code[4..]);
            let uri = verification_uri(s);
            return Ok(
                json!({"device_code":raw,"user_code":display,"verification_uri":uri,
                "verification_uri_complete":format!("{uri}#user_code={display}"),"expires_in":600,"interval":5}),
            );
        }
    }
    Err(TokenEndpointError::error(Code::TemporarilyUnavailable))
}

#[derive(FromQueryResult)]
pub(in crate::service) struct Request {
    pub id: Uuid,
    pub app_id: Uuid,
    pub client_id: Uuid,
    pub client_version: i64,
    pub scopes: Vec<String>,
    pub status: String,
    pub expires_at: OffsetDateTime,
    pub next_poll_at: OffsetDateTime,
    pub user_id: Option<Uuid>,
    pub approval_session_id: Option<Uuid>,
    pub tenant_id: Option<Uuid>,
    pub tenant_version: Option<i64>,
    pub tenant_member_version: Option<i64>,
    pub access_version: Option<i64>,
    pub access_until: Option<OffsetDateTime>,
    pub evict_app_session_id: Option<Uuid>,
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    device_request: Uuid,
    user: Uuid,
    session: Uuid,
    app: Uuid,
    client: Uuid,
    version: i64,
    spaces: Vec<Uuid>,
    policy: Option<i64>,
    evict: Option<Uuid>,
}

pub(in crate::service) async fn victim<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    app: Uuid,
    idle: u64,
) -> Result<Option<Uuid>, DbErr> {
    let row = db
        .query_one_raw(crate::db::pg(
            "SELECT d.id FROM app_sessions d
             JOIN sso_sessions s ON s.id=d.sso_session_id JOIN apps a ON a.id=d.app_id
             WHERE d.user_id=$1 AND d.app_id=$2 AND d.revoked_at IS NULL AND s.revoked_at IS NULL
               AND NOT s.recovery_pending AND s.expires_at>clock_timestamp() AND s.last_seen_at>$3
               AND a.max_sessions>0 ORDER BY d.created_at DESC,d.id DESC OFFSET
               (SELECT GREATEST(max_sessions-1,0) FROM apps WHERE id=$2) LIMIT 1",
            [
                user.into(),
                app.into(),
                (OffsetDateTime::now_utc() - time::Duration::seconds(idle as i64)).into(),
            ],
        ))
        .await?;
    row.map(|r| r.try_get("", "id")).transpose()
}

pub(crate) async fn preview(
    s: &AppState,
    session: &SsoSession,
    raw: &str,
) -> Result<Option<Value>, DbErr> {
    let code = raw.replace([' ', '-'], "").to_ascii_uppercase();
    if code.len() != 8 || !code.bytes().all(|c| crypto::DEVICE_ALPHABET.contains(&c)) {
        return Ok(None);
    }
    let Some(row) = s.db.query_one_raw(crate::db::pg("SELECT d.*,a.name AS app_name,c.identifier,c.name AS client_name,
                (a.enforce_mfa OR COALESCE(g.require_mfa,false)) AND s.mfa_verified_at IS NULL AS setup_mfa,
                'refresh_token'=ANY(c.grant_types) AS allows_refresh
         FROM device_authorizations d
         JOIN oauth_clients c ON c.id=d.client_id AND c.app_id=d.app_id AND c.token_version=d.client_version
         JOIN apps a ON a.id=d.app_id
         JOIN sso_sessions s ON s.id=$2 AND s.user_id=$3
         LEFT JOIN user_app_access g ON g.app_id=a.id AND g.user_id=s.user_id
         WHERE d.user_code_mac=decode($1,'hex') AND d.status='pending' AND d.expires_at>now()
           AND a.status='active' AND NOT a.system AND c.status='active'",
        [mac(s, &code).into(), session.id.into(), session.user_id.into()],
    )).await? else {
        return Ok(None);
    };
    let d = Request::from_query_result(&row, "")?;
    let user = session.user_id;
    let policy = access::first_login_policy(&s.db, user, d.app_id).await?;
    let spaces =
        tenant_context::interactive_choices(&s.db, user, d.app_id, false, policy.is_some()).await?;
    let evict = victim(&s.db, user, d.app_id, s.config.sso.session_idle_ttl_seconds).await?;
    let ticket = Ticket {
        device_request: d.id,
        user,
        session: session.id,
        app: d.app_id,
        client: d.client_id,
        version: d.client_version,
        spaces: spaces.iter().map(|t| t.id).collect(),
        policy,
        evict,
    };
    let token = crypto::encode_signed_json(&ticket, key(s))
        .map_err(|_| DbErr::Custom("Device ticket".into()))?;
    Ok(Some(
        json!({"token":token,"code":format!("{}-{}",&code[..4],&code[4..]),
        "app":row.try_get::<String>("","app_name")?,"client":row.try_get::<Option<String>>("","client_name")?,
        "identifier":row.try_get::<String>("","identifier")?,"scopes":d.scopes,"choices":spaces,"first_login":policy.is_some(),
        "setup_mfa":row.try_get::<bool>("","setup_mfa")?,
        "allows_refresh":row.try_get::<bool>("","allows_refresh")?,
        "evict":evict,"expires_at":d.expires_at.unix_timestamp()}),
    ))
}

pub(crate) async fn decide(
    s: &AppState,
    session: &SsoSession,
    token: &str,
    tenant: Option<Uuid>,
    action: &str,
) -> Result<bool, DbErr> {
    let Ok(t) = crypto::decode_signed_json::<Ticket>(token, key(s)) else {
        return Ok(false);
    };
    if t.session != session.id || t.user != session.user_id {
        return Ok(false);
    }
    let db = s.db.begin().await?;
    crate::service::administration::admin::read_lock_policy(&db).await?;
    let Some(client) = oauth_clients::Entity::find_by_id(t.client)
        .lock_shared()
        .one(&db)
        .await?
        .filter(|c| {
            c.token_version == t.version
                && c.app_id == t.app
                && c.status == crate::db::enums::CommonStatus::Active
        })
    else {
        return Ok(false);
    };
    let idle = s.config.sso.session_idle_ttl_seconds;
    let updated = if action == "deny" {
        if lock_active(&db, t.session, t.user, idle).await?.is_none() {
            return Ok(false);
        }
        db.execute_raw(crate::db::pg(
            "UPDATE device_authorizations SET status='denied',decided_at=clock_timestamp()
             WHERE id=$1 AND status='pending' AND expires_at>clock_timestamp()",
            [t.device_request.into()],
        ))
        .await?
    } else {
        let Some(tenant) = tenant.filter(|id| t.spaces.contains(id)) else {
            return Ok(false);
        };
        let Some(target) = tenant_context::eligible(&db, t.user, t.app, tenant).await? else {
            return Ok(false);
        };
        if target.tenant_kind == "personal"
            && let Some(policy) = t.policy
        {
            let proof = access::FirstLogin {
                request: t.device_request,
                session: t.session,
                client: t.client,
                client_version: t.version,
                tenant,
                policy,
            };
            if !access::open_first(&db, t.user, t.app, &proof).await? {
                return Ok(false);
            }
        } else if target.tenant_kind == "organization"
            && tenant_context::active(&db, t.user, t.app, tenant)
                .await?
                .is_none()
            && !access::activate_organization(&db, session, t.app, idle).await?
        {
            return Ok(false);
        }
        let Some(grant) = access::lock_grant_access(&db, t.user, t.app).await? else {
            return Ok(false);
        };
        let Some(browser) = lock_active(&db, t.session, t.user, idle).await? else {
            return Ok(false);
        };
        if (grant.require_mfa && browser.mfa_verified_at.is_none())
            || !tenant_context::lock_context(&db, t.user, Some(tenant)).await?
        {
            return Ok(false);
        }
        let Some(ctx) = tenant_context::active(&db, t.user, t.app, tenant).await? else {
            return Ok(false);
        };
        app_session::lock_devices(&db, t.user, t.app, None).await?;
        let evict = victim(&db, t.user, t.app, idle).await?;
        if !matches!(action, "allow" | "allow_takeover")
            || evict.is_some() && (action != "allow_takeover" || evict != t.evict)
            || crate::service::authentication::security::RecentAuthPolicy::from(&s.config.sso)
                .require_live(&browser, time::OffsetDateTime::now_utc())
                .is_err()
        {
            return Ok(false);
        }
        db.execute_raw(crate::db::pg(
            "UPDATE device_authorizations
             SET status='approved',decided_at=clock_timestamp(),user_id=$2,approval_session_id=$3,
             tenant_id=$4,tenant_version=$5,tenant_member_version=$6,access_version=$7,access_until=$8,evict_app_session_id=$9
             WHERE id=$1 AND client_id=$10 AND client_version=$11 AND status='pending' AND expires_at>clock_timestamp()",
            [t.device_request.into(),t.user.into(),t.session.into(),tenant.into(),ctx.tenant_version.into(),ctx.tenant_member_version.into(),
             grant.token_version.into(),ctx.access_until.into(),evict.into(),client.id.into(),t.version.into()])).await?
    };
    if updated.rows_affected() != 1 {
        return Ok(false);
    }
    access::audit(
        &db,
        t.user,
        t.user,
        t.app,
        if action == "deny" {
            "device_denied"
        } else {
            "device_approved"
        },
        json!({"request":t.device_request,"client":client.id,"tenant":tenant}),
    )
    .await?;
    db.commit().await?;
    Ok(true)
}

use super::{TokenEndpointError as Error, TokenEndpointResult, TokenRequest, TokenService};
use crate::{
    db::{entity::oauth_clients::Model, helper::signing_key},
    service::{client::service_scope, scope},
};
use pero_api_axum::oauth::TokenSuccessBody;
use pero_error::protocol::oauth::OAuth2ErrorCode as Code;
use pero_utils::oauth::jwt::{self, ServiceAccessTokenClaims};
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, Statement, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

impl From<DbErr> for Error {
    fn from(e: DbErr) -> Self {
        tracing::error!(%e,"OAuth store unavailable");
        Self::error(Code::TemporarilyUnavailable)
    }
}

async fn audit(
    db: &DatabaseTransaction,
    client: &Model,
    action: &str,
    scopes: &str,
) -> Result<(), DbErr> {
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,details)
         VALUES($1,'system/client-credentials',$2,$3,'success',jsonb_build_object('scope',$4::text))",
         [Uuid::nil().into(),action.into(),format!("{}/{}",client.app_id,client.id).into(),scopes.into()])).await?;
    Ok(())
}

impl TokenService<'_> {
    pub(super) async fn client_credentials(
        &self,
        form: &TokenRequest,
        client: &Model,
    ) -> TokenEndpointResult {
        if client.purpose != "service" {
            return Err(Error::error(Code::UnauthorizedClient));
        }
        let mut scopes = form
            .scope
            .as_deref()
            .and_then(scope::parse)
            .filter(|s| scope::allowed(s, &client.scopes) && s.iter().all(|v| service_scope(v)))
            .ok_or_else(|| Error::error(Code::InvalidScope))?;
        scopes.sort();
        scopes.dedup();
        let key = pero_cache_redis::rate_limit_key::rl_token
            .key(&format!("service:{}", client.id))
            .map_err(|_| Error::error(Code::TemporarilyUnavailable))?;
        pero_cache_redis::enforce_rate_limit(&self.state.cache, &key, 60)
            .await
            .map_err(|_| Error::error(Code::TemporarilyUnavailable))?;
        let db = self.state.db.begin().await?;
        self.revalidate_grant(&db, client, form.client_secret.as_deref())
            .await?;
        let app_version=db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT service_token_version FROM apps WHERE id=$1 AND status='active' AND NOT system FOR SHARE",[client.app_id.into()])).await?
            .ok_or_else(||Error::error(Code::UnauthorizedClient))?.try_get("", "service_token_version")?;
        let unavailable = |_| Error::error(Code::TemporarilyUnavailable);
        let key = signing_key::require_active_signing_key(&db)
            .await
            .map_err(unavailable)?;
        let iat = OffsetDateTime::now_utc().unix_timestamp();
        let ttl = i64::from(client.access_token_ttl_seconds);
        let claims = ServiceAccessTokenClaims {
            iss: self.state.config.oidc.issuer.clone(),
            aud: format!("urn:pero:app:{}", client.app_id),
            client_id: client.identifier.clone(),
            sub: format!("service:{}", client.id),
            principal_type: "service".into(),
            scope: scopes.join(" "),
            jti: Uuid::new_v4().to_string(),
            iat,
            exp: iat + ttl,
            client_version: client.token_version,
            app_version,
        };
        let signing = self
            .state
            .signing_keys
            .get(&key.private_key)
            .map_err(|_| Error::error(Code::TemporarilyUnavailable))?;
        let access_token = jwt::sign_service_token(&claims, &key.kid, signing.as_ref())
            .map_err(|_| Error::error(Code::TemporarilyUnavailable))?;
        key.record_issuance(&db, ttl).await?;
        audit(&db, client, "service_token_issued", &claims.scope).await?;
        db.commit().await?;
        Ok(TokenSuccessBody {
            access_token,
            token_type: "Bearer".into(),
            expires_in: ttl,
            scope: claims.scope,
            refresh_token: None,
            id_token: None,
        })
    }
}

// The authenticated caller fixes the expected audience before any claim is read.
pub(crate) async fn inspect(
    db: &DatabaseTransaction,
    issuer: &str,
    token: &str,
    caller: &Model,
) -> Result<Option<ServiceAccessTokenClaims>, DbErr> {
    if token.len() > 16384 || (caller.purpose != "service" && !caller.service_introspection_enabled)
    {
        return Ok(None);
    }
    let Ok(kid) = jwt::decode_jwt_kid(token) else {
        return Ok(None);
    };
    let Some(key) = signing_key::find_verification_key_by_kid(db, &kid).await? else {
        return Ok(None);
    };
    let Ok(c) = jwt::verify_service_token(
        token,
        issuer,
        &format!("urn:pero:app:{}", caller.app_id),
        &key.public_key_pem,
    ) else {
        return Ok(None);
    };
    let Ok(jti) = Uuid::parse_str(&c.jti) else {
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if c.principal_type != "service" || c.iat > now || c.exp <= now {
        return Ok(None);
    }
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.id,c.scopes FROM oauth_clients c JOIN apps a ON a.id=c.app_id
        WHERE c.identifier=$1 AND c.app_id=$2 AND c.purpose='service' AND c.status='active'
        AND c.token_version=$3 AND a.service_token_version=$4 AND NOT a.system AND a.status='active'
        AND to_timestamp($6::bigint)>statement_timestamp()
        AND NOT EXISTS (SELECT 1 FROM revoked_service_tokens WHERE jti=$5)",
            [
                c.client_id.clone().into(),
                caller.app_id.into(),
                c.client_version.into(),
                c.app_version.into(),
                jti.into(),
                c.exp.into(),
            ],
        ))
        .await?;
    let Some(row) = row else { return Ok(None) };
    let id: Uuid = row.try_get("", "id")?;
    let scopes: Vec<String> = row.try_get("", "scopes")?;
    Ok((c.sub == format!("service:{id}")
        && (id == caller.id || caller.service_introspection_enabled)
        && scope::parse(&c.scope).is_some_and(|s| scope::allowed(&s, &scopes)))
    .then_some(c))
}

pub(crate) async fn revoke(
    db: &DatabaseTransaction,
    issuer: &str,
    token: &str,
    client: &Model,
) -> Result<(), DbErr> {
    if let Some(c) = inspect(db, issuer, token, client).await? {
        let result=db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "INSERT INTO revoked_service_tokens(jti,client_id,expires_at) VALUES($1::text::uuid,$2,to_timestamp($3::bigint)) ON CONFLICT DO NOTHING",
            [c.jti.into(),client.id.into(),c.exp.into()])).await?;
        if result.rows_affected() > 0 {
            audit(db, client, "service_token_revoked", &c.scope).await?;
        }
    }
    Ok(())
}

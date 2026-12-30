use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, ExprTrait, FromQueryResult,
    JoinType, QueryFilter, QuerySelect, RelationTrait, sea_query::Expr,
};

use crate::db::crypto_expr::pgp_decrypt_expr;
use crate::db::entity::{identity_provider_keys as ipk, identity_providers as providers};
use crate::db::enums::{IdentityProviderKind, KeyAlgorithm, KeyUse};

#[derive(Clone, FromQueryResult)]
pub struct SigningKeyRow {
    #[sea_orm(nested)]
    pub key: ipk::Model,

    #[sea_orm(from_alias = "private_key_pem")]
    pub private_key_pem: Option<String>,
}

#[derive(FromQueryResult)]
pub struct SigningKeyMaterial {
    id: uuid::Uuid,
    pub kid: String,
    pub private_key: String,
}

fn unrevoked() -> Condition {
    let now = time::OffsetDateTime::now_utc();
    Condition::all()
        .add(ipk::Column::Use.eq(KeyUse::Sig))
        .add(ipk::Column::Algorithm.eq(KeyAlgorithm::Rs256))
        .add(ipk::Column::RevokedAt.is_null())
        .add(
            ipk::Column::NotBefore
                .is_null()
                .or(ipk::Column::NotBefore.lte(now)),
        )
}

/// JWKS publication and online token verification share the same expiry window.
fn verifiable() -> Condition {
    let now = time::OffsetDateTime::now_utc();
    unrevoked().add(
        ipk::Column::ExpiresAt
            .is_null()
            .or(ipk::Column::ExpiresAt.gt(now))
            .or(ipk::Column::LastIssuedUntil.gt(now)),
    )
}

/// An outer join distinguishes a missing local issuer from an empty key set.
fn local_keys(usage: Condition) -> sea_orm::Select<providers::Entity> {
    providers::Entity::find()
        .filter(providers::Column::Kind.eq(IdentityProviderKind::Local))
        .join(
            JoinType::LeftJoin,
            providers::Relation::IdentityProviderKeys
                .def()
                .on_condition(move |_, _| usage.clone()),
        )
        .select_only()
}

pub(crate) async fn verification_keys(
    db: &impl ConnectionTrait,
) -> Result<Vec<(String, String)>, DbErr> {
    let rows = local_keys(verifiable())
        .columns([ipk::Column::Kid, ipk::Column::PublicKeyPem])
        .into_tuple::<(Option<String>, Option<String>)>()
        .all(db)
        .await?;
    if rows.is_empty() {
        return Err(DbErr::Custom("local provider not found".into()));
    }
    Ok(rows
        .into_iter()
        .filter_map(|(kid, pem)| kid.zip(pem))
        .collect())
}

#[derive(FromQueryResult)]
pub(crate) struct UserTokenKey {
    pub public_key_pem: String,
    pub id: uuid::Uuid,
    pub app_id: uuid::Uuid,
    pub identifier: String,
}

/// Resolve both indexed selectors in one round trip. Only a registered user
/// client can be the audience. Its live policy is checked after verification.
pub(crate) async fn user_token_key(
    db: &impl ConnectionTrait,
    kid: &str,
    audience: &str,
) -> Result<Option<UserTokenKey>, DbErr> {
    use crate::db::entity::oauth_clients as oc;
    #[derive(FromQueryResult)]
    struct Row {
        #[sea_orm(nested)]
        selected: Option<UserTokenKey>,
    }
    let mut keys = local_keys(verifiable().add(ipk::Column::Kid.eq(kid)));
    sea_orm::QueryTrait::query(&mut keys).join(
        JoinType::LeftJoin,
        oc::Entity,
        oc::Column::Identifier
            .eq(audience)
            .and(oc::Column::Purpose.eq("user")),
    );
    keys.column(ipk::Column::PublicKeyPem)
        .columns([oc::Column::Id, oc::Column::AppId, oc::Column::Identifier])
        .into_model::<Row>()
        .one(db)
        .await?
        .map(|row| row.selected)
        .ok_or_else(|| DbErr::Custom("local provider not found".into()))
}

async fn public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
    usage: Condition,
) -> Result<Option<String>, DbErr> {
    local_keys(usage.add(ipk::Column::Kid.eq(kid)))
        .column(ipk::Column::PublicKeyPem)
        .into_tuple::<Option<String>>()
        .one(db)
        .await?
        .ok_or_else(|| DbErr::Custom("local provider not found".into()))
}

fn active_local_key() -> sea_orm::Select<ipk::Entity> {
    ipk::Entity::find()
        .inner_join(providers::Entity)
        .filter(providers::Column::Kind.eq(IdentityProviderKind::Local))
        .filter(unrevoked())
        .filter(ipk::Column::Active.eq(true))
        .filter(
            ipk::Column::ExpiresAt
                .is_null()
                .or(ipk::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc())),
        )
}

pub async fn find_active_signing_key<C>(db: &C) -> Result<Option<SigningKeyRow>, DbErr>
where
    C: ConnectionTrait,
{
    active_local_key()
        .expr_as(
            pgp_decrypt_expr(Expr::col(ipk::Column::PrivateKeyPemEnc)),
            "private_key_pem",
        )
        .into_model::<SigningKeyRow>()
        .one(db)
        .await
}

pub async fn require_active_signing_key<C>(db: &C) -> Result<SigningKeyMaterial, DbErr>
where
    C: ConnectionTrait,
{
    // Issuance only needs these three fields. Keep the ciphertext, certificate
    // and provider configuration out of the signing path.
    active_local_key()
        .filter(ipk::Column::PrivateKeyPemEnc.is_not_null())
        .select_only()
        .columns([ipk::Column::Id, ipk::Column::Kid])
        .expr_as(
            pgp_decrypt_expr(Expr::col(ipk::Column::PrivateKeyPemEnc)),
            "private_key",
        )
        .into_model::<SigningKeyMaterial>()
        .one(db)
        .await?
        .ok_or_else(|| DbErr::Custom("no active signing key".into()))
}

impl SigningKeyMaterial {
    /// Finalize issuance just before commit, after signing and other grant writes.
    /// A reserved verification window lets concurrent issuers share the key lock.
    /// Rotation or revocation still needs an exclusive lock on the same row.
    pub async fn record_issuance<C>(&self, db: &C, ttl_seconds: i64) -> Result<(), DbErr>
    where
        C: ConnectionTrait,
    {
        // Only lock rows that already cover this token; never upgrade a shared lock.
        let statement = crate::db::pg(
            "SELECT 1 FROM identity_provider_keys
             WHERE id=$1 AND active AND revoked_at IS NULL
               AND (not_before IS NULL OR not_before<=clock_timestamp())
               AND (expires_at IS NULL OR expires_at>clock_timestamp())
               AND last_issued_until>=statement_timestamp()+make_interval(secs=>$2::bigint+300)
             FOR SHARE",
            [self.id.into(), ttl_seconds.into()],
        );
        if db.query_one_raw(statement).await?.is_some() {
            return Ok(());
        }

        // Reserve one additional minute to amortize writes without shortening retention.
        let result = db.execute_raw(crate::db::pg(
            "UPDATE identity_provider_keys
             SET last_issued_until=GREATEST(last_issued_until,clock_timestamp()+make_interval(secs=>$2::bigint+360))
             WHERE id=$1 AND active AND revoked_at IS NULL
               AND (not_before IS NULL OR not_before<=clock_timestamp())
               AND (expires_at IS NULL OR expires_at>clock_timestamp())",
            [self.id.into(), ttl_seconds.into()])).await?;
        if result.rows_affected() != 1 {
            return Err(DbErr::Custom("signing key changed during issuance".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn find_verification_key_by_kid<C>(
    db: &C,
    kid: &str,
) -> Result<Option<ipk::Model>, DbErr>
where
    C: ConnectionTrait,
{
    let provider = super::identity_provider::find_local_provider(db).await?;

    ipk::Entity::find()
        .filter(ipk::Column::ProviderId.eq(provider.id))
        .filter(verifiable())
        .filter(ipk::Column::Kid.eq(kid))
        .one(db)
        .await
}

pub(crate) async fn verification_public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
) -> Result<Option<String>, DbErr> {
    public_key(db, kid, verifiable()).await
}

/// Historical keys can still identify an expired logout hint until explicitly revoked.
pub(crate) async fn logout_hint_public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
) -> Result<Option<String>, DbErr> {
    public_key(db, kid, unrevoked()).await
}

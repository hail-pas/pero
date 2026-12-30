use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::entity::{authorization_codes, authorization_requests};

pub struct CreateParams<'a> {
    pub code_hash: String,
    pub request: Option<&'a authorization_requests::Model>,
    pub user_id: Uuid,
    pub app_id: Uuid,
    pub tenant: Option<crate::service::organizations::tenant_context::TenantContext>,
    pub client_id: Uuid,
    pub session_id: Uuid,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub expires_at: OffsetDateTime,
    pub takeover_allowed: bool,
}

pub async fn create<C>(
    db: &C,
    params: CreateParams<'_>,
) -> Result<authorization_codes::Model, sea_orm::DbErr>
where
    C: ConnectionTrait,
{
    let now = OffsetDateTime::now_utc();
    let admission = crate::service::oauth2::app_session::latest(
        db,
        params.user_id,
        params.app_id,
        params.session_id,
    )
    .await?;
    let model = authorization_codes::ActiveModel {
        id: Set(Uuid::now_v7()),
        code_hash: Set(params.code_hash),
        authorization_request_id: Set(params.request.map(|r| r.id)),
        diagnostic_request_id: Set(params
            .request
            .filter(|r| r.diagnostic_session_id.is_some())
            .map(|r| r.id)),
        user_id: Set(params.user_id),
        app_id: Set(params.app_id),
        tenant_id: Set(params.tenant.as_ref().map(|c| c.tenant_id)),
        tenant_version: Set(params.tenant.as_ref().map(|c| c.tenant_version)),
        tenant_member_version: Set(params.tenant.as_ref().map(|c| c.tenant_member_version)),
        client_id: Set(params.client_id),
        session_id: Set(params.session_id),
        admission_session_id: Set(admission.as_ref().map(|d| d.id)),
        admission_revoked: Set(admission.is_some_and(|d| d.revoked)),
        takeover_allowed: Set(params.takeover_allowed),
        client_session_id: Set(None),
        redirect_uri: Set(params.redirect_uri),
        scopes: Set(params.scopes),
        nonce: Set(params.nonce),
        code_challenge: Set(params.code_challenge),
        created_at: Set(now),
        expires_at: Set(params.expires_at),
        consumed_at: Set(None),
    };
    model.insert(db).await
}

pub async fn consume_if_valid<C>(
    db: &C,
    id: Uuid,
    client_id: Uuid,
    redirect_uri: &str,
    now: OffsetDateTime,
    client_session_id: Uuid,
) -> Result<bool, sea_orm::DbErr>
where
    C: ConnectionTrait,
{
    let result = authorization_codes::Entity::update_many()
        .col_expr(
            authorization_codes::Column::ConsumedAt,
            sea_orm::sea_query::Expr::value(Some(now)),
        )
        .col_expr(
            authorization_codes::Column::ClientSessionId,
            sea_orm::sea_query::Expr::value(client_session_id),
        )
        .filter(authorization_codes::Column::Id.eq(id))
        .filter(authorization_codes::Column::ClientId.eq(client_id))
        .filter(authorization_codes::Column::RedirectUri.eq(redirect_uri))
        .filter(authorization_codes::Column::ExpiresAt.gt(now))
        .filter(authorization_codes::Column::ConsumedAt.is_null())
        .exec(db)
        .await?;

    Ok(result.rows_affected == 1)
}

//! Filtered history for the approval desk and the signed-in account.
use super::{Error, invalid};
use crate::{db::entity::users, service::accounts::contact::ContactChannel};
use sea_orm::FromQueryResult;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// The same filtered query drives the approval desk and the owner's progress list.
#[derive(Default, Deserialize)]
pub struct ListQuery {
    pub page: Option<u64>,
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub status: String,
    pub app: Option<Uuid>,
    #[serde(default)]
    pub all_apps: Option<bool>,
}
#[derive(Serialize, FromQueryResult)]
pub struct ProgressRow {
    pub id: Uuid,
    pub app_id: Option<Uuid>,
    pub app_name: Option<String>,
    pub group_invitation: bool,
    pub organization_role: Option<String>,
    pub group_name: Option<String>,
    pub email: String,
    pub invitation: bool,
    pub status: String,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}
#[derive(Serialize)]
pub struct ProgressList {
    pub rows: Vec<ProgressRow>,
    pub page: u64,
    pub total_pages: u64,
    pub pending_count: i64,
}

pub(in crate::service) const PENDING_APPROVAL: &str =
    "status='pending_approval' AND expires_at>statement_timestamp()";

pub async fn list(
    db: &sea_orm::DatabaseConnection,
    query: &ListQuery,
    owner: Option<&users::Model>,
) -> Result<ProgressList, Error> {
    if !query.status.is_empty()
        && !matches!(
            query.status.as_str(),
            "pending_verification"
                | "pending_approval"
                | "ready"
                | "completed"
                | "rejected"
                | "revoked"
                | "expired"
        )
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let page = crate::config::page_number(query.page);
    let mut values: Vec<sea_orm::Value> = vec![
        query.q.trim().into(),
        query.status.as_str().into(),
        owner.is_some().into(),
    ];
    // Keep global visibility out of the personal query. A generic plan can
    // then combine the completed-user, email and phone indexes.
    let scope = if let Some(user) = owner {
        values.extend([
            user.id.into(),
            ContactChannel::Email.verified_value(user).into(),
            ContactChannel::Phone.verified_value(user).into(),
        ]);
        "completed_user_id=$4 OR (completed_user_id IS NULL AND group_id IS NULL
            AND (NOT invitation OR app_id IS NULL) AND (organization_role IS NULL OR invited_account=$4)
            AND (email=$5::citext OR phone=$6::citext))"
    } else if query.all_apps.unwrap_or(query.app.is_none()) {
        "true"
    } else if let Some(app) = query.app {
        values.push(app.into());
        "app_id=$4"
    } else {
        "app_id IS NULL AND group_id IS NULL"
    };
    let filter = format!("FROM (
        SELECT e.*, COALESCE(a.name,t.name) AS app_name, g.name AS group_name,
            CASE WHEN e.expires_at<=now() AND e.status IN ('pending_verification','pending_approval','ready')
                 THEN 'expired' ELSE e.status END AS effective_status
        FROM enrollments e LEFT JOIN apps a ON a.id=e.app_id
        LEFT JOIN tenants t ON t.id=e.tenant_id AND e.organization_role IS NOT NULL
        LEFT JOIN access_groups g ON g.id=e.group_id AND NOT $3
    ) e WHERE ({scope})
      AND ($1='' OR strpos(lower(COALESCE(email::text,phone::text)),lower($1))>0 OR strpos(lower(COALESCE(app_name,group_name,'')),lower($1))>0)");
    #[derive(FromQueryResult)]
    struct Counts {
        total: i64,
        pending: i64,
    }
    let counts = Counts::find_by_statement(crate::db::pg(
        format!(
            "SELECT count(*) FILTER (WHERE $2='' OR effective_status=$2) AS total,
                count(*) FILTER (WHERE {PENDING_APPROVAL}) AS pending {filter}"
        ),
        values.clone(),
    ))
    .one(db)
    .await?
    .ok_or_else(invalid)?;
    let size = crate::config::DASHBOARD_PAGE_SIZE;
    let offset = values.len() + 1;
    values.push((((page - 1) * size) as i64).into());
    let rows = ProgressRow::find_by_statement(crate::db::pg(format!(
            "SELECT id,app_id,app_name,organization_role,group_id IS NOT NULL AS group_invitation,group_name,COALESCE(email::text,phone::text,'') AS email,
                    invitation,effective_status AS status,
                    CASE WHEN $3 AND (domain_exception OR (manual_delivery AND email IS NULL))
                         THEN '' ELSE reason END AS reason,
                    created_at,expires_at
             {filter} AND ($2='' OR effective_status=$2)
             ORDER BY (effective_status='pending_approval') DESC,created_at DESC,id DESC LIMIT {size} OFFSET ${offset}"
        ),
        values,
    ))
    .all(db)
    .await?;
    Ok(ProgressList {
        rows,
        page,
        total_pages: (counts.total as u64).div_ceil(size),
        pending_count: counts.pending,
    })
}

//! A read-only projection. Writes use the original, request-bound review services.
use super::{
    application_request::{PENDING_REQUESTS, review_scope},
    enrollment::PENDING_APPROVAL,
};
use crate::service::{
    ManagementError, administration::permissions::Access,
    organizations::tenant_admin::PENDING_APP_REQUESTS,
};
use sea_orm::{ConnectionTrait, FromQueryResult};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Filter {
    kind: String,
    status: String,
    q: String,
    page: Option<u64>,
    #[serde(with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    to: Option<OffsetDateTime>,
}

#[derive(Serialize, FromQueryResult)]
struct Item {
    event_id: Uuid,
    request_id: Uuid,
    kind: String,
    status: String,
    applicant: Option<String>,
    reviewer: Option<String>,
    app_id: Option<Uuid>,
    app_name: Option<String>,
    tenant_id: Option<Uuid>,
    tenant_name: Option<String>,
    note: String,
    reason: String,
    #[serde(with = "time::serde::rfc3339")]
    requested_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    requested_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    approved_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
    urgent: bool,
    can_approve: bool,
}

#[derive(Serialize)]
pub(crate) struct Page {
    items: Vec<Item>,
    page: u64,
    more: bool,
}

fn pending_requests(scope: &str) -> String {
    format!("SELECT r.id AS request_id,r.intent AS kind,r.user_id AS applicant,r.app_id,NULL::uuid AS tenant_id,
         r.request_note AS note,r.requested_until,r.expires_at,r.created_at AS requested_at
        FROM current_app_requests r WHERE {PENDING_REQUESTS} AND {scope}
        UNION ALL
        SELECT request_id,'organization',requested_by,app_id,tenant_id,request_note,NULL,NULL,created_at
        FROM tenant_app_requests r WHERE $1 AND {PENDING_APP_REQUESTS}
        UNION ALL
        SELECT id,'registration',NULL,app_id,tenant_id,COALESCE(organization_role,''),NULL,expires_at,created_at
        FROM enrollments WHERE $1 AND {PENDING_APPROVAL}")
}

#[derive(Serialize, FromQueryResult)]
pub(crate) struct ApprovalQueue {
    pub approvals: serde_json::Value,
    pub approval_apps: serde_json::Value,
}

/// The badge and the review page use the same visibility rules. Count all
/// three queues in one snapshot without a connection per queue on every poll.
pub(crate) async fn queue(
    db: &impl ConnectionTrait,
    access: &Access,
    reviewer: Uuid,
) -> Result<ApprovalQueue, ManagementError> {
    let (ids, scope) = review_scope(Some(access));
    if ids.as_ref().is_some_and(Vec::is_empty) {
        return Ok(ApprovalQueue {
            approvals: serde_json::json!({"registrations":0,"tenants":0,"apps":{}}),
            approval_apps: serde_json::json!([]),
        });
    }
    // Aggregate first so even a generic plan joins each app only once.
    let sql = format!(
        "WITH counts AS (
            SELECT r.app_id,count(*) AS n FROM current_app_requests r
            WHERE {PENDING_REQUESTS} AND {scope} GROUP BY r.app_id
         )
         SELECT jsonb_build_object(
             'registrations',(SELECT count(*) FROM enrollments WHERE $1 AND {PENDING_APPROVAL}),
             'tenants',(SELECT count(*) FROM tenant_app_requests r WHERE $1 AND {PENDING_APP_REQUESTS}),
             'apps',coalesce(jsonb_object_agg(a.id,c.n),'{{}}')
         ) AS approvals,
         coalesce(jsonb_agg(jsonb_build_object('id',a.id,'name',a.name) ORDER BY a.name,a.id),'[]') AS approval_apps
         FROM counts c JOIN apps a ON a.id=c.app_id AND NOT a.system"
    );
    Ok(ApprovalQueue::find_by_statement(crate::db::pg(
        sql,
        [access.super_admin.into(), reviewer.into(), ids.into()],
    ))
    .one(db)
    .await?
    .expect("aggregate row"))
}

const HISTORY: &str = "SELECT event_id,request_id,kind,applicant,app_id,tenant_id,note,requested_until,NULL::timestamptz AS expires_at,
        requested_at,status,reviewer,reason,approved_until,created_at AS decided_at
    FROM approval_history h WHERE ";

pub(crate) async fn personal(
    db: &impl ConnectionTrait,
    user: Uuid,
    page: u64,
) -> Result<Page, ManagementError> {
    list(
        db,
        user,
        None,
        Filter {
            page: Some(page),
            ..Default::default()
        },
    )
    .await
}

pub(crate) async fn list(
    db: &impl ConnectionTrait,
    user: Uuid,
    access: Option<&Access>,
    filter: Filter,
) -> Result<Page, ManagementError> {
    let history = access.is_none() || !matches!(filter.status.as_str(), "" | "pending");
    if filter.q.chars().count() > 100
        || !matches!(
            filter.kind.as_str(),
            "" | "registration" | "join" | "renew" | "organization"
        )
        || !matches!(
            filter.status.as_str(),
            "" | "pending" | "approved" | "rejected" | "closed" | "history"
        )
        || filter.from.zip(filter.to).is_some_and(|(a, b)| a > b)
    {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let super_admin = access.is_some_and(|a| a.super_admin);
    let (ids, scope) = review_scope(access);
    let source = if access.is_none() {
        // A former member cannot retain organization history via a saved URL.
        format!("{HISTORY}$3::uuid[] IS NULL AND h.applicant=$2 AND (h.tenant_id IS NULL OR EXISTS(SELECT 1 FROM tenant_members m
                JOIN tenants t ON t.id=m.tenant_id WHERE m.user_id=$2 AND m.tenant_id=h.tenant_id
                AND t.status<>'deleted' AND m.status='active'))")
    } else if history && super_admin {
        format!("{HISTORY}{scope}")
    } else if history {
        format!(
            "{HISTORY}{scope} AND h.kind IN ('join','renew')
                AND NOT EXISTS (SELECT 1 FROM admin_roles ar WHERE ar.user_id=h.applicant)"
        )
    } else {
        let pending = pending_requests(scope);
        format!("SELECT p.request_id AS event_id,p.*, 'pending'::text AS status,NULL::uuid AS reviewer,''::text AS reason,
                    NULL::timestamptz AS approved_until,NULL::timestamptz AS decided_at FROM ({pending}) p")
    };
    let sort = if history {
        "r.decided_at DESC,r.event_id DESC"
    } else {
        "r.requested_at,r.request_id"
    };
    // On platform-wide history searches, match each name once before joining
    // the results. Keep smaller queues and delegated searches scoped to their rows.
    let query = filter.q.trim();
    let search = if history && super_admin && !query.is_empty() {
        "r.applicant IN (SELECT id FROM users WHERE deleted_at IS NULL AND strpos(lower(username::text),lower($6))>0)
         OR r.app_id IN (SELECT id FROM apps WHERE strpos(lower(name||' '||code::text),lower($6))>0)
         OR r.tenant_id IN (SELECT id FROM tenants WHERE strpos(lower(name),lower($6))>0)
         OR (r.kind='registration' AND r.request_id IN (
             SELECT id FROM enrollments WHERE strpos(lower(concat_ws(' ',email,phone)),lower($6))>0))"
    } else {
        "$6='' OR strpos(lower(concat_ws(' ',u.username,e.email,e.phone,a.name,a.code,t.name)),lower($6))>0"
    };
    let sql = format!(
        "SELECT r.event_id,r.request_id,r.kind,r.status,r.app_id,a.name AS app_name,r.tenant_id,t.name AS tenant_name,
         COALESCE(u.username::text,e.email::text,e.phone::text) AS applicant,
         CASE WHEN $1 OR r.reviewer=$2 THEN reviewer.username::text END AS reviewer,
         r.note,r.reason,r.requested_at,r.decided_at,r.requested_until,r.approved_until,r.expires_at,
         (r.status='pending' AND (r.requested_at<statement_timestamp()-interval '24 hours'
           OR COALESCE(r.expires_at<=statement_timestamp()+interval '1 hour',false))) AS urgent,
         (r.status='pending' AND (r.app_id IS NULL OR a.status='active')
           AND (r.tenant_id IS NULL OR t.status='active')) IS TRUE AS can_approve
         FROM ({source}) r
         LEFT JOIN users u ON u.id=r.applicant AND u.deleted_at IS NULL
         LEFT JOIN users reviewer ON reviewer.id=r.reviewer AND reviewer.deleted_at IS NULL
         LEFT JOIN enrollments e ON $1 AND r.kind='registration' AND e.id=r.request_id
         LEFT JOIN apps a ON a.id=r.app_id
         LEFT JOIN tenants t ON t.id=r.tenant_id
         WHERE (r.app_id IS NULL OR NOT a.system)
           AND ($5='' OR r.kind=$5)
           AND ({search})
           AND ($7::timestamptz IS NULL OR r.requested_at>=$7) AND ($8::timestamptz IS NULL OR r.requested_at<=$8)
           AND ($4 IN ('','history') OR r.status=$4)
         ORDER BY {sort} LIMIT $9 OFFSET $10");
    let page = crate::config::page_number(filter.page);
    let size = crate::config::DASHBOARD_PAGE_SIZE;
    let mut items = Item::find_by_statement(crate::db::pg(
        sql,
        [
            super_admin.into(),
            user.into(),
            ids.into(),
            filter.status.into(),
            filter.kind.into(),
            query.into(),
            filter.from.into(),
            filter.to.into(),
            ((size + 1) as i64).into(),
            (((page - 1) * size) as i64).into(),
        ],
    ))
    .all(db)
    .await?;
    let more = items.len() > size as usize;
    items.truncate(size as usize);
    Ok(Page { items, page, more })
}

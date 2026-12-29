//! The catalogue only previews admission. Opening and preference changes recheck live grants.
use super::{ManagementError as Error, application_request, tenant_context};
use crate::db::entity::users;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, FromQueryResult, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
mod launch;
pub(crate) mod management;
pub(crate) use launch::{open, preference};

#[derive(Default, Deserialize)]
pub(crate) struct Query {
    portal_version: Option<u8>,
    app: Option<Uuid>,
    reminder: Option<Uuid>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    tab: Tab,
    page: Option<u32>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Tab {
    #[default]
    All,
    Active,
    Available,
    Pending,
    Favorites,
    Recent,
}

#[derive(Serialize, FromQueryResult)]
pub(crate) struct AppRow {
    access: Option<serde_json::Value>,
    id: Uuid,
    name: String,
    code: String,
    description: Option<String>,
    logo_url: Option<String>,
    homepage_url: Option<String>,
    status: Option<String>,
    organization_admission: bool,
    organization_only: bool,
    self_service_open: bool,
    opens_immediately: bool,
    #[serde(skip)]
    domains: Vec<String>,
    #[sea_orm(skip)]
    admission_error: Option<&'static str>,
    request_id: Option<Uuid>,
    request_status: Option<String>,
    request_reason: Option<String>,
    request_intent: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    request_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    request_expiry: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    request_retry_at: Option<OffsetDateTime>,
    favorite: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    last_opened_at: Option<OffsetDateTime>,
    require_mfa: bool,
    category: Option<String>,
    notice: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    notice_change: Option<OffsetDateTime>,
    expiring: bool,
    has_space: bool,
    uses_client: bool,
    #[serde(skip)]
    login_uri: Option<String>,
    #[sea_orm(skip)]
    entry_host: Option<String>,
    #[serde(skip)]
    remembered: bool,
    default_tenant_id: Option<Uuid>,
    #[sea_orm(skip)]
    space_reselection_required: bool,
    #[sea_orm(skip)]
    spaces: Vec<tenant_context::TenantChoice>,
}
#[derive(Serialize)]
pub(crate) struct Catalogue {
    portal_version: Option<u8>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    observed_at: Option<OffsetDateTime>,
    rows: Vec<AppRow>,
    selected_app: Option<AppRow>,
    reminder_id: Option<Uuid>,
    categories: Vec<management::Category>,
    page: u32,
    has_next: bool,
}

#[derive(Deserialize, Serialize, sea_orm::FromJsonQueryResult)]
struct PageMetadata {
    #[serde(with = "time::serde::rfc3339")]
    observed_at: OffsetDateTime,
    categories: Vec<management::Category>,
}

struct Directory {
    rows: Vec<AppRow>,
    metadata: Option<PageMetadata>,
    has_next: bool,
}

const LIMIT: usize = 24;
pub(crate) async fn catalogue(
    db: &DatabaseConnection,
    user: &users::Model,
    query: Query,
) -> Result<Catalogue, Error> {
    if query.portal_version.is_some_and(|v| v != 1)
        || query.q.chars().count() > 100
        || query.page == Some(0)
        || query.reminder.is_some() && query.app.is_none()
    {
        return Err(Error::Invalid("invalid_request"));
    }
    // A deep link is itself an explicit opt-in. Bare legacy requests keep every row.
    let paged = query.portal_version.is_some() || query.app.is_some();
    let page = if paged { query.page.unwrap_or(1) } else { 1 };
    let mut reminder_id = None;
    let mut selected_app = None;
    // Only a detail link needs multiple statements in one snapshot.
    let directory = if let Some(app) = query.app {
        let txn = db.begin().await?;
        txn.execute_unprepared("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .await?;
        let directory = load(&txn, user, &query, None, Some(page)).await?;
        if let Some(reminder) = query.reminder
            && application_request::current_reminder(&txn, user.id, app, reminder).await?
        {
            reminder_id = Some(reminder);
        }
        if reminder_id == query.reminder {
            selected_app = load(&txn, user, &Query::default(), Some(app), None)
                .await?
                .rows
                .pop();
            if let Some(row) = &mut selected_app
                && row.status.as_deref() == Some("active")
            {
                row.spaces = tenant_context::choices(&txn, user.id, app).await?;
                row.default_tenant_id = row
                    .default_tenant_id
                    .filter(|id| row.spaces.iter().any(|s| s.id == *id));
                row.space_reselection_required = row.remembered && row.default_tenant_id.is_none();
            }
        }
        txn.commit().await?;
        directory
    } else if paged {
        load(db, user, &query, None, Some(page)).await?
    } else {
        load(db, user, &Query::default(), None, None).await?
    };
    Ok(Catalogue {
        portal_version: paged.then_some(1),
        observed_at: directory.metadata.as_ref().map(|m| m.observed_at),
        rows: directory.rows,
        selected_app,
        reminder_id,
        categories: directory.metadata.map_or_else(Vec::new, |m| m.categories),
        page,
        has_next: directory.has_next,
    })
}

async fn load<C: ConnectionTrait>(
    db: &C,
    user: &users::Model,
    query: &Query,
    id: Option<Uuid>,
    page: Option<u32>,
) -> Result<Directory, Error> {
    let category = match query.category.as_str() {
        "" | "none" => None,
        v => Some(Uuid::parse_str(v).map_err(|_| Error::Invalid("invalid_request"))?),
    };
    let filter = match query.tab {
        Tab::All => "TRUE",
        Tab::Active => "active",
        Tab::Available => {
            "(status IS NULL OR organization_admission)
            AND self_service_open AND NOT organization_only
            AND (cardinality(domains)=0 OR $8::text=ANY(domains))"
        }
        Tab::Pending => "request_id IS NOT NULL AND request_status='pending'",
        Tab::Favorites => "favorite",
        Tab::Recent => "recent",
    };
    let order = if matches!(query.tab, Tab::Recent) {
        "last_opened_at DESC,name,id"
    } else {
        "name,id"
    };
    let mut params = vec![
        user.id.into(),
        id.into(),
        query.q.trim().into(),
        category.into(),
        (query.category == "none").into(),
        page.map(|_| LIMIT as i64 + 1).into(),
        (i64::from(page.unwrap_or(1) - 1) * LIMIT as i64).into(),
    ];
    if matches!(query.tab, Tab::Available) {
        params.push(
            super::contact::ContactChannel::Email
                .verified_value(user)
                .and_then(super::enrollment::email_domain)
                .into(),
        );
    }
    // Only the all-apps tab is independent of grants and requests. Limit it
    // before those joins; every other tab must first qualify the entire set.
    let (directory_limit, filtered_limit) = if matches!(query.tab, Tab::All) && page.is_some() {
        ("ORDER BY a.name,a.id LIMIT $6 OFFSET $7", "")
    } else {
        ("", "LIMIT $6 OFFSET $7")
    };
    // Directory cards use only effective deadlines and the organization fallback.
    // Full sources still belong to the independently fetched detail and legacy rows.
    let access = if page.is_some() {
        "CASE WHEN grant_row.user_id IS NOT NULL THEN jsonb_build_object(
             'until',grant_row.explicit_until,'direct_until',grant_row.direct_expires_at,
             'organization',grant_row.organization_eligible) END"
    } else {
        "pero_access_summary(grant_row,false)"
    };
    // The left join supplies metadata even for an empty page. Only the first row
    // carries it, so a large category menu isn't copied into every card.
    let projection = if page.is_some() {
        format!(
            "SELECT cards.*, CASE WHEN row_number() OVER (ORDER BY {order})=1 THEN (
                 SELECT jsonb_build_object('observed_at',statement_timestamp(),
                                           'categories',COALESCE(jsonb_agg(c ORDER BY c.name,c.id),'[]'))
                 FROM (SELECT id,name,enabled,revision FROM portal_categories WHERE enabled) c
             ) END AS menu
             FROM (VALUES (1)) seed LEFT JOIN cards ON true"
        )
    } else {
        "SELECT * FROM cards".to_owned()
    };
    let sql = format!(
        include_str!("portal/catalogue.sql"),
        projection = projection,
        directory_limit = directory_limit,
        filtered_limit = filtered_limit,
        filter = filter,
        order = order,
        access = access,
        resubmit_at = application_request::RESUBMIT_AT_SQL,
        mode = application_request::ACCESS_MODE_SQL,
        has_space = tenant_context::portal_has_space(),
        client = launch::CLIENT_SQL,
    );
    let statement = Statement::from_sql_and_values(DbBackend::Postgres, sql, params);
    let (mut rows, metadata, has_next) = if page.is_some() {
        let result = db.query_all_raw(statement).await?;
        let first = result
            .first()
            .ok_or_else(|| sea_orm::DbErr::Custom("Missing portal directory metadata".into()))?;
        let metadata: PageMetadata = first.try_get("", "menu")?;
        let rows = if first.try_get::<Option<Uuid>>("", "id")?.is_none() {
            vec![]
        } else {
            result
                .iter()
                .take(LIMIT)
                .map(|row| AppRow::from_query_result(row, ""))
                .collect::<Result<Vec<_>, _>>()?
        };
        (rows, Some(metadata), result.len() > LIMIT)
    } else {
        (
            AppRow::find_by_statement(statement).all(db).await?,
            None,
            false,
        )
    };
    for row in &mut rows {
        if row.self_service_open && !row.organization_only {
            row.admission_error = application_request::check_email_domain(&row.domains, user).err();
            row.self_service_open = row.admission_error.is_none();
        }
        if row.status.as_deref() != Some("active") {
            row.homepage_url = None;
            continue;
        }
        // Only the legacy launcher needs the full URL.
        let home = row.homepage_url.as_deref().and_then(super::app::homepage);
        if page.is_some() || id.is_some() || home.is_none() {
            row.homepage_url = None;
        }
        let target = if row.uses_client {
            row.login_uri
                .as_deref()
                .filter(|v| super::client::valid_login_uri(v))
                .and_then(|v| url::Url::parse(v).ok())
        } else {
            home
        };
        row.entry_host = target.and_then(|u| u.host_str().map(str::to_owned));
    }
    Ok(Directory {
        rows,
        metadata,
        has_next,
    })
}

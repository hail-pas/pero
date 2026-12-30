//! The catalogue only previews admission. Opening and preference changes recheck live grants.
use crate::{
    db::entity::users,
    service::{
        ManagementError as Error, admission::application_request, organizations::tenant_context,
    },
};
use sea_orm::{ConnectionTrait, DatabaseConnection, FromQueryResult, TransactionTrait};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
mod launch;
pub(crate) mod management;
pub(crate) use launch::{open, preference, start};

#[derive(Default, Deserialize)]
pub(crate) struct Query {
    app: Option<Uuid>,
    invitation: Option<Uuid>,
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
    #[serde(skip)]
    homepage_url: Option<String>,
    status: Option<String>,
    organization_admission: bool,
    organization_only: bool,
    paused: bool,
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
    enforce_mfa: bool,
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
    #[sea_orm(skip)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    guidance: Vec<launch::Guidance>,
    #[sea_orm(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    invited: Option<launch::Invited>,
}
#[derive(Serialize)]
pub(crate) struct Catalogue {
    #[serde(flatten)]
    metadata: PageMetadata,
    rows: Vec<AppRow>,
    selected_app: Option<AppRow>,
    reminder_id: Option<Uuid>,
    page: u32,
    has_next: bool,
}

#[derive(Deserialize, Serialize, sea_orm::FromJsonQueryResult)]
struct PageMetadata {
    #[serde(with = "time::serde::rfc3339")]
    observed_at: OffsetDateTime,
    categories: Vec<management::Category>,
}

const LIMIT: usize = 24;
pub(crate) async fn catalogue(
    db: &DatabaseConnection,
    user: &users::Model,
    query: Query,
) -> Result<Catalogue, Error> {
    if query.q.chars().count() > 100
        || query.page == Some(0)
        || (query.reminder.is_some() || query.invitation.is_some()) && query.app.is_none()
        || query.invitation.is_some() && query.reminder.is_some()
    {
        return Err(Error::Invalid("invalid_request"));
    }
    let Some(app) = query.app else {
        return directory(db, user, &query).await;
    };

    // A detail link resolves the page, reminder, access and spaces in one snapshot.
    let txn = db.begin().await?;
    txn.execute_unprepared("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?;
    let mut catalogue = directory(&txn, user, &query).await?;
    if let Some(reminder) = query.reminder {
        if !application_request::current_reminder(&txn, user.id, app, reminder).await? {
            txn.commit().await?;
            return Ok(catalogue);
        }
        catalogue.reminder_id = Some(reminder);
    }
    let detail = statement(user, &Query::default(), Some(app))?;
    if let Some(mut row) = AppRow::find_by_statement(detail).one(&txn).await? {
        row.prepare(user);
        if row.status.as_deref() != Some("disabled") {
            row.guidance = launch::guidance(&txn, user.id, app, None).await?;
            if let Some(invitation) = query.invitation {
                row.invited = launch::invited(&txn, user.id, app, invitation).await?;
            }
        }
        if row.status.as_deref() == Some("active") {
            row.spaces = tenant_context::choices(&txn, user.id, app).await?;
            row.default_tenant_id = row
                .default_tenant_id
                .filter(|id| row.spaces.iter().any(|s| s.id == *id));
            row.space_reselection_required = row.remembered && row.default_tenant_id.is_none();
        }
        catalogue.selected_app = Some(row);
    }
    txn.commit().await?;
    Ok(catalogue)
}

async fn directory(
    db: &impl ConnectionTrait,
    user: &users::Model,
    query: &Query,
) -> Result<Catalogue, Error> {
    let result = db.query_all_raw(statement(user, query, None)?).await?;
    let first = result
        .first()
        .ok_or_else(|| sea_orm::DbErr::Custom("Missing portal directory metadata".into()))?;
    let metadata = first.try_get("", "menu")?;
    let mut rows = Vec::with_capacity(result.len().min(LIMIT));
    if first.try_get::<Option<Uuid>>("", "id")?.is_some() {
        for record in result.iter().take(LIMIT) {
            let mut row = AppRow::from_query_result(record, "")?;
            row.prepare(user);
            rows.push(row);
        }
    }
    Ok(Catalogue {
        metadata,
        rows,
        selected_app: None,
        reminder_id: None,
        page: query.page.unwrap_or(1),
        has_next: result.len() > LIMIT,
    })
}

fn statement(
    user: &users::Model,
    query: &Query,
    id: Option<Uuid>,
) -> Result<sea_orm::Statement, Error> {
    // Each query shape has only its own predicates, so a generic plan can
    // seek by primary key for details or walk the ordered directory index.
    let mut params = vec![user.id.into()];
    let mut bind = |value: sea_orm::Value| {
        params.push(value);
        format!("${}", params.len())
    };
    let mut predicates = String::new();
    if let Some(app) = id {
        predicates = format!("AND a.id={}", bind(app.into()));
    }
    let search = query.q.trim();
    if !search.is_empty() {
        predicates.push_str(&format!(
            " AND strpos(lower(concat_ws(' ',a.name,a.code,a.description)),lower({}))>0",
            bind(search.into())
        ));
    }
    match query.category.as_str() {
        "" => {}
        "none" => predicates.push_str(" AND c.id IS NULL"),
        raw => {
            let category = Uuid::parse_str(raw).map_err(|_| Error::Invalid("invalid_request"))?;
            predicates.push_str(&format!(" AND c.id={}", bind(category.into())));
        }
    }
    let filter = match query.tab {
        Tab::All => "TRUE",
        Tab::Active => "active",
        Tab::Available => {
            let domain = crate::service::accounts::contact::ContactChannel::Email
                .verified_value(user)
                .and_then(crate::service::admission::enrollment::email_domain);
            &format!(
                "(status IS NULL OR organization_admission)
               AND self_service_open AND NOT organization_only
               AND (cardinality(domains)=0 OR {}::text=ANY(domains))",
                bind(domain.into())
            )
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
    // Limit the all-apps tab before joining grants and requests. Other tabs
    // must qualify the candidates first. A detail already has a unique key.
    let (directory_limit, filtered_limit) = if id.is_some() {
        (String::new(), String::new())
    } else {
        let offset = i64::from(query.page.unwrap_or(1) - 1) * LIMIT as i64;
        let limit = format!("LIMIT {} OFFSET {}", LIMIT + 1, bind(offset.into()));
        if matches!(query.tab, Tab::All) {
            (format!("ORDER BY a.name,a.id {limit}"), String::new())
        } else {
            (String::new(), limit)
        }
    };
    // Directory cards use only effective deadlines and the organization fallback.
    let access = if id.is_none() {
        "CASE WHEN grant_row.user_id IS NOT NULL THEN jsonb_build_object(
             'until',grant_row.explicit_until,'direct_until',grant_row.direct_expires_at,
             'organization',grant_row.organization_eligible) END"
    } else {
        "pero_access_summary(grant_row,false)"
    };
    // The left join supplies metadata even for an empty page. Only the first row
    // carries it, so a large category menu isn't copied into every card.
    let projection = if id.is_none() {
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
        include_str!("catalogue.sql"),
        predicates = predicates,
        detail = id.is_some(),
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
    Ok(crate::db::pg(sql, params))
}

impl AppRow {
    fn prepare(&mut self, user: &users::Model) {
        if self.self_service_open && !self.organization_only {
            self.admission_error =
                application_request::check_email_domain(&self.domains, user).err();
            self.self_service_open = self.admission_error.is_none();
        }
        if self.status.as_deref() != Some("active") {
            return;
        }
        let target = if self.uses_client {
            self.login_uri
                .as_deref()
                .filter(|v| super::client::valid_login_uri(v))
                .and_then(|v| url::Url::parse(v).ok())
        } else {
            self.homepage_url.as_deref().and_then(super::app::homepage)
        };
        self.entry_host = target.and_then(|u| u.host_str().map(str::to_owned));
    }
}

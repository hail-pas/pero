use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use sea_orm::{DbBackend, FromQueryResult, Statement};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::guard::{AdminContext, AdminPage};
use crate::{
    service::{
        delivery::{Event, Filter, Queue, Summary},
        resync,
    },
    state::app::AppState,
    web::util,
};

#[derive(Default, Deserialize)]
pub struct ListQuery {
    page: Option<u64>,
    include_history: Option<bool>,
    #[serde(default)]
    status: String,
}
#[derive(Serialize, FromQueryResult)]
struct DeliveryRow {
    id: Uuid,
    kind: String,
    channel: String,
    recipient: String,
    status: String,
    attempts: i32,
    last_error: Option<String>,
    http_status: Option<i32>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: time::OffsetDateTime,
    can_retry: bool,
}
#[derive(FromQueryResult)]
struct Count {
    total: i64,
}
#[derive(Serialize)]
struct NotificationListView {
    layout: super::dto::DashboardLayout,
    csrf_token: String,
    rows: Vec<DeliveryRow>,
    logout_rows: Vec<Event>,
    sync_rows: Vec<Event>,
    delivery_governance: bool,
    page: u64,
    total_pages: u64,
    enabled: bool,
    summary: Summary,
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Query(query): Query<ListQuery>,
) -> Response {
    if !matches!(
        query.status.as_str(),
        "" | "queued" | "retrying" | "delivered" | "expired" | "cancelled"
    ) {
        return pero_api_axum::json_error("invalid_request");
    }
    let super_admin = admin.access.super_admin;
    let can_retry = admin
        .access
        .can_global(crate::service::permissions::Permission::NotificationsRetry);
    let AdminPage {
        layout,
        csrf_token,
        jar,
    } = AdminPage::new(&state, jar, admin);
    let page = crate::config::page_number(query.page);
    let size = crate::config::DASHBOARD_PAGE_SIZE;
    let result = async {
        let summary=crate::service::notify::summary(&state.db).await?;
        let count = Count::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT count(*) AS total FROM notification_deliveries WHERE ($1='' OR status=$1)",[query.status.clone().into()])).one(&state.db).await?.expect("aggregate row");
        let rows = DeliveryRow::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT d.*,COALESCE(o.attempts>0 AND o.expires_at>now() AND o.next_attempt_at>now() AND (o.leased_until IS NULL OR o.leased_until<=now()),false) AS can_retry FROM notification_deliveries d LEFT JOIN notification_outbox o ON o.id=d.id WHERE ($1='' OR d.status=$1) ORDER BY d.created_at DESC,d.id DESC LIMIT $2 OFFSET $3",
            [query.status.into(),(size as i64).into(),((page-1)*size).into()])).all(&state.db).await?;
        Ok::<_,sea_orm::DbErr>((summary,count.total,rows))
    }.await;
    // Older dashboards consume these rows directly. The paged dashboard opts out.
    let (logout_rows, sync_rows) = if super_admin && query.include_history.unwrap_or(true) {
        match tokio::try_join!(
            Queue::Logout.recent(&state.db),
            Queue::Sync.recent(&state.db)
        ) {
            Ok(rows) => rows,
            Err(error) => return util::management_response(Err(error)),
        }
    } else {
        (Vec::new(), Vec::new())
    };
    match result {
        Ok((summary, total, mut rows)) => {
            for row in &mut rows {
                row.can_retry &= can_retry;
            }
            util::view_response(
                "NotificationListView",
                NotificationListView {
                    layout,
                    csrf_token,
                    rows,
                    logout_rows,
                    sync_rows,
                    delivery_governance: super_admin,
                    page,
                    total_pages: (total as u64).div_ceil(size),
                    enabled: (state.config.notification.available("email")
                        || state.config.notification.available("phone")),
                    summary,
                },
                jar,
            )
        }
        Err(error) => util::dependency_error(error),
    }
}

pub async fn retry(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    util::management_response(crate::service::notify::retry(&state, &admin.actor(&state), id).await)
}

pub async fn retry_logout(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    util::management_response(
        Queue::Logout
            .retry(&state.db, &admin.actor(&state), id)
            .await,
    )
}

pub async fn retry_account_sync(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    util::management_response(Queue::Sync.retry(&state.db, &admin.actor(&state), id).await)
}

fn json<T: Serialize>(result: Result<T, crate::service::ManagementError>) -> Response {
    use axum::response::IntoResponse;
    match result {
        Ok(value) => axum::Json(value).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}

pub async fn logouts(State(state): State<AppState>, Query(filter): Query<Filter>) -> Response {
    json(Queue::Logout.page(&state.db, filter).await)
}

pub async fn syncs(State(state): State<AppState>, Query(filter): Query<Filter>) -> Response {
    json(Queue::Sync.page(&state.db, filter).await)
}

#[derive(Deserialize)]
pub struct PreviewQuery {
    client: String,
    #[serde(default)]
    progress: bool,
}

pub async fn preview(State(state): State<AppState>, Query(query): Query<PreviewQuery>) -> Response {
    json(resync::preview(&state.db, query.client, query.progress).await)
}

#[derive(Deserialize)]
pub struct ResyncForm {
    csrf_token: String,
    request_id: Uuid,
    revision: i64,
}

pub async fn resync(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(client): Path<Uuid>,
    Form(form): Form<ResyncForm>,
) -> Response {
    if let Some(response) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &state) {
        return response;
    }
    let result = resync::request(
        &state.db,
        &admin.actor(&state),
        client,
        form.request_id,
        form.revision,
    )
    .await;
    let mut response = util::management_response(result);
    if response.status().is_success() {
        response
            .extensions_mut()
            .insert(super::audit::ResolvedTarget(format!(
                "/dashboard/clients/{client}/resync/{}",
                form.request_id
            )));
    }
    response
}

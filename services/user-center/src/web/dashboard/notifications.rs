use crate::{
    service::{
        administration::permissions,
        messaging::{
            delivery::{Filter, Queue, Summary},
            notify, resync,
        },
    },
    state::app::AppState,
    web::{navigation::UserLayout, util},
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use axum_extra::extract::CookieJar;
use sea_orm::FromQueryResult;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::guard::AdminContext;

#[derive(Default, Deserialize)]
pub struct ListQuery {
    page: Option<u64>,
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
    layout: UserLayout,
    csrf_token: String,
    rows: Vec<DeliveryRow>,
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
    // Use fixed predicates so that both the count and the ordered page can
    // use the status index even when PostgreSQL reuses a generic plan.
    let filter = match query.status.as_str() {
        "" => "",
        "queued" => "WHERE d.status='queued'",
        "retrying" => "WHERE d.status='retrying'",
        "delivered" => "WHERE d.status='delivered'",
        "expired" => "WHERE d.status='expired'",
        "cancelled" => "WHERE d.status='cancelled'",
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    let can_retry = admin
        .access
        .can_global(permissions::Permission::NotificationsRetry);
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let page = crate::config::page_number(query.page);
    let size = crate::config::DASHBOARD_PAGE_SIZE;
    let count = Count::find_by_statement(crate::db::pg(
        format!("SELECT count(*) AS total FROM notification_deliveries d {filter}"),
        [],
    ));
    let rows = DeliveryRow::find_by_statement(crate::db::pg(
        format!(
            "SELECT d.*,COALESCE(o.attempts>0 AND o.expires_at>now() AND o.next_attempt_at>now()
                    AND (o.leased_until IS NULL OR o.leased_until<=now()),false) AS can_retry
                 FROM notification_deliveries d LEFT JOIN notification_outbox o ON o.id=d.id
                 {filter} ORDER BY d.created_at DESC,d.id DESC LIMIT $1 OFFSET $2"
        ),
        [(size as i64).into(), (((page - 1) * size) as i64).into()],
    ));
    let (summary, total, mut rows) = match tokio::try_join!(
        notify::summary(&state.db),
        count.one(&state.db),
        rows.all(&state.db)
    ) {
        Ok((summary, count, rows)) => (summary, count.expect("aggregate row").total, rows),
        Err(error) => return util::dependency_error(error),
    };
    for row in &mut rows {
        row.can_retry &= can_retry;
    }
    util::view_response(
        "NotificationListView",
        NotificationListView {
            layout,
            csrf_token,
            rows,
            page,
            total_pages: (total as u64).div_ceil(size),
            enabled: (state.config.notification.available("email")
                || state.config.notification.available("phone")),
            summary,
        },
        jar,
    )
}

pub async fn retry(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(notify::retry(&state, &admin.actor(&state), id).await)
}

pub async fn retry_logout(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        Queue::Logout
            .retry(&state.db, &admin.actor(&state), id, None)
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
    util::require_csrf!(state, jar, form);
    util::management_response(
        Queue::Sync
            .retry(&state.db, &admin.actor(&state), id, None)
            .await,
    )
}

fn json<T: Serialize>(result: Result<T, crate::service::ManagementError>) -> Response {
    use axum::response::IntoResponse;
    match result {
        Ok(value) => axum::Json(value).into_response(),
        Err(error) => util::management_response(Err(error)),
    }
}

pub(crate) async fn by_app(
    admin: AdminContext,
    State(state): State<AppState>,
    Path((app, queue)): Path<(Uuid, Queue)>,
    Query(filter): Query<Filter>,
) -> Response {
    let can_retry = admin
        .access
        .can_app(app, permissions::Permission::DeliveriesRetry);
    json(
        queue
            .page(&state.db, filter, Some(app))
            .await
            .map(|page| page.for_operator(can_retry)),
    )
}

pub(crate) async fn retry_for_app(
    admin: AdminContext,
    State(state): State<AppState>,
    jar: CookieJar,
    Path((app, queue, event)): Path<(Uuid, Queue, Uuid)>,
    Form(form): Form<util::CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        queue
            .retry(&state.db, &admin.actor(&state), event, Some(app))
            .await,
    )
}

pub async fn logouts(State(state): State<AppState>, Query(filter): Query<Filter>) -> Response {
    json(Queue::Logout.page(&state.db, filter, None).await)
}

pub async fn syncs(State(state): State<AppState>, Query(filter): Query<Filter>) -> Response {
    json(Queue::Sync.page(&state.db, filter, None).await)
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
    util::require_csrf!(state, jar, form);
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

use crate::{
    db::{entity::users, enums::UserStatus},
    service::{
        ManagementError,
        administration::permissions::{Access, Permission},
        admission::approvals,
    },
    state::app::AppState,
    web::{navigation::UserLayout, util},
};
use axum::extract::State;
use axum_extra::extract::cookie::CookieJar;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, FromQueryResult, PaginatorTrait, QueryFilter,
    Statement,
};
use serde::Serialize;
use time::{Date, Duration, OffsetDateTime, PrimitiveDateTime, Time};
use uuid::Uuid;

use super::guard::AdminContext;

#[derive(FromQueryResult, Serialize)]
struct Applications {
    total: i64,
    active: i64,
}

#[derive(FromQueryResult, Serialize)]
struct SignInDay {
    #[serde(serialize_with = "serialize_day")]
    day: Date,
    success: i64,
    failure: i64,
}

fn serialize_day<S: serde::Serializer>(day: &Date, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(day)
}

#[derive(FromQueryResult, Serialize)]
struct SignIn {
    id: Uuid,
    username: String,
    provider_name: String,
    event_type: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

#[derive(Serialize)]
struct Activity {
    days: Vec<SignInDay>,
    recent: Vec<SignIn>,
}

#[derive(Serialize)]
struct Overview {
    layout: UserLayout,
    csrf_token: String,
    applications: Option<Applications>,
    active_users: Option<u64>,
    activity: Option<Activity>,
    credential_alerts: Vec<CredentialAlert>,
    #[serde(flatten)]
    queue: approvals::ApprovalQueue,
}

#[derive(FromQueryResult, Serialize)]
struct CredentialAlert {
    app_id: Uuid,
    name: String,
    identifier: String,
    expired: bool,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

async fn credential_alerts<C: ConnectionTrait>(
    db: &C,
    access: &Access,
) -> Result<Vec<CredentialAlert>, ManagementError> {
    let ids = access.app_ids(Permission::ClientsRead);
    if !access.super_admin && ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(CredentialAlert::find_by_statement(crate::db::pg(
        "SELECT c.app_id,a.name,c.identifier,c.secret_expires_at AS expires_at,
                c.secret_expires_at<=statement_timestamp() AS expired
         FROM oauth_clients c JOIN apps a ON a.id=c.app_id
         WHERE c.status='active' AND c.secret_expires_at<=statement_timestamp()+interval '14 days'
            AND ($1 OR (NOT a.system AND c.app_id=ANY($2::uuid[])))
         ORDER BY c.secret_expires_at,c.id LIMIT 10",
        [access.super_admin.into(), ids.into()],
    ))
    .all(db)
    .await?)
}

async fn applications<C: ConnectionTrait>(
    db: &C,
    access: &Access,
) -> Result<Option<Applications>, ManagementError> {
    let ids = access.app_ids(Permission::AppsRead);
    if !access.super_admin && ids.is_empty() {
        return Ok(None);
    }
    Applications::find_by_statement(crate::db::pg(
        "SELECT count(*) AS total, count(*) FILTER (WHERE status = 'active') AS active
         FROM apps WHERE NOT system AND ($1 OR id = ANY($2::uuid[]))",
        [access.super_admin.into(), ids.into()],
    ))
    .one(db)
    .await
    .map_err(Into::into)
}

async fn active_users<C: ConnectionTrait>(
    db: &C,
    access: &Access,
) -> Result<Option<u64>, ManagementError> {
    if !access.can_global(Permission::UsersRead) {
        return Ok(None);
    }
    crate::db::helper::admin::visible_users(access)
        .filter(users::Column::Status.eq(UserStatus::Active))
        .count(db)
        .await
        .map(Some)
        .map_err(Into::into)
}

async fn activity<C: ConnectionTrait>(
    db: &C,
    access: &Access,
) -> Result<Option<Activity>, ManagementError> {
    if !access.can_global(Permission::EventsRead) {
        return Ok(None);
    }
    let today = OffsetDateTime::now_utc().date();
    let first = today - Duration::days(29);
    let aggregates = SignInDay::find_by_statement(crate::db::pg(
        "SELECT (created_at AT TIME ZONE 'UTC')::date AS day,
                count(*) FILTER (WHERE event_type = 'login_success') AS success,
                count(*) FILTER (WHERE event_type = 'login_failure') AS failure
         FROM login_events
         WHERE created_at >= $1 AND event_type IN ('login_success', 'login_failure')
         GROUP BY day
         ORDER BY day",
        [PrimitiveDateTime::new(first, Time::MIDNIGHT)
            .assume_utc()
            .into()],
    ));
    let latest = SignIn::find_by_statement(Statement::from_string(
        DbBackend::Postgres,
        "SELECT e.id, coalesce(u.username::text, '') AS username,
                coalesce(p.name, '') AS provider_name, e.event_type::text AS event_type,
                e.created_at
         FROM (
            SELECT id, user_id, provider_id, event_type, created_at
            FROM login_events WHERE event_type IN ('login_success', 'login_failure')
            ORDER BY created_at DESC, id DESC LIMIT 5
         ) e
         LEFT JOIN users u ON u.id = e.user_id
         LEFT JOIN identity_providers p ON p.id = e.provider_id
         ORDER BY e.created_at DESC, e.id DESC",
    ));
    let (counts, recent) = tokio::try_join!(aggregates.all(db), latest.all(db))?;
    let mut counts = counts.into_iter().peekable();
    let days = (0..30)
        .map(|offset| {
            let day = first + Duration::days(offset);
            if counts.peek().is_some_and(|count| count.day == day) {
                counts.next().expect("peeked daily count")
            } else {
                SignInDay {
                    day,
                    success: 0,
                    failure: 0,
                }
            }
        })
        .collect();
    Ok(Some(Activity { days, recent }))
}

pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> util::PageResult {
    let db = &state.db;
    let (applications, active_users, activity, credential_alerts, queue) = tokio::try_join!(
        applications(db, &admin.access),
        active_users(db, &admin.access),
        activity(db, &admin.access),
        credential_alerts(db, &admin.access),
        approvals::queue(db, &admin.access, admin.user.id),
    )?;
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    Ok(util::view_response(
        "DashboardOverviewView",
        Overview {
            layout,
            csrf_token,
            applications,
            active_users,
            activity,
            credential_alerts,
            queue,
        },
        jar,
    ))
}

//! Admission evidence, never a credential or a grant. All reads share the operator's snapshot.
use super::{
    ManagementError as Error, access, application_request,
    permissions::{self, Access, Permission as P},
    tenant_context,
};
use crate::{
    db::{
        entity::{apps, sso_sessions, user_app_access, users},
        enums::{CommonStatus, UserStatus},
    },
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction as Tx, DbBackend, DbErr, EntityTrait,
    FromQueryResult, QueryFilter, QuerySelect, Statement, TransactionTrait, sea_query::Expr,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Search {
    App,
    User,
    Tenant,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Query {
    app_id: Option<Uuid>,
    user_id: Option<Uuid>,
    tenant_id: Option<Uuid>,
    search: Option<Search>,
    q: String,
    after: Option<Uuid>,
    group_page: u32,
}

#[derive(Serialize, FromQueryResult)]
struct Choice {
    id: Uuid,
    label: String,
    system: bool,
}

#[derive(Default, Serialize)]
pub(crate) struct Page {
    app: Option<Choice>,
    user: Option<Choice>,
    tenant: Option<Choice>,
    options: Vec<Choice>,
    more: bool,
    result: Option<Report>,
}

#[derive(Serialize, Deserialize, sea_orm::FromJsonQueryResult)]
struct GroupPage {
    groups: Vec<Group>,
}

#[derive(Serialize, Deserialize)]
struct Group {
    name: Option<String>,
    enabled: bool,
    live: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    deadline: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    member_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    binding_until: Option<OffsetDateTime>,
}

#[derive(Serialize, FromQueryResult)]
struct Space {
    id: Uuid,
    kind: String,
    name: String,
    status: String,
    role: Option<String>,
    membership: Option<String>,
    granted: bool,
    request: Option<String>,
    #[serde(skip)]
    eligible: bool,
    #[serde(skip)]
    active: bool,
    #[serde(skip)]
    candidate: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Allowed,
    Conditional,
    Apply,
    Denied,
    MemberOnly,
}

#[derive(Serialize)]
struct Report {
    #[serde(with = "time::serde::rfc3339")]
    checked_at: OffsetDateTime,
    decision: Decision,
    session: &'static str,
    app_active: bool,
    origin: String,
    blocked: bool,
    direct: Option<String>,
    direct_active: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    direct_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    explicit_until: Option<OffsetDateTime>,
    groups: Vec<Group>,
    more_groups: bool,
    group_page: u32,
    #[serde(flatten)]
    full: Option<Full>,
}

#[derive(Serialize)]
struct Full {
    account_active: bool,
    tenant_mode: String,
    organization_access: String,
    organization_auto_access: bool,
    space: Option<Space>,
    eligible: bool,
    active: bool,
    organization_fallback: bool,
    first_login: Option<&'static str>,
    mfa_required: bool,
    withdrawn: bool,
    policy: String,
    paused: bool,
    email_condition: Option<&'static str>,
    request: Option<String>,
    can_apply: bool,
}

fn hidden() -> Error {
    Error::Invalid("not_found")
}

pub(crate) async fn inspect(
    state: &AppState,
    session: &SsoSession,
    query: Query,
) -> Result<(Access, Page), Error> {
    let tx = state.db.begin().await?;
    tx.execute_unprepared("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?;
    let operator = crate::db::helper::session::primary_query(
        OffsetDateTime::now_utc(), state.config.sso.session_idle_ttl_seconds,
    )
    .filter(sso_sessions::Column::Id.eq(session.id))
    .filter(sso_sessions::Column::UserId.eq(session.user_id))
    .filter(sso_sessions::Column::MfaVerifiedAt.is_not_null())
    .filter(Expr::cust(
        "EXISTS(SELECT 1 FROM users u JOIN user_mfa m ON m.user_id=u.id
         WHERE u.id=sso_sessions.user_id AND u.status='active' AND u.deleted_at IS NULL AND m.enabled)",
    ))
    .select_only()
    .column(sso_sessions::Column::Id)
    .into_tuple::<Uuid>()
    .one(&tx)
    .await?;
    if operator.is_none() {
        return Err(Error::Invalid("forbidden"));
    }
    let operator = permissions::load(&tx, session.user_id).await?;
    if !operator.has_app_permission(P::AppsMembersRead) {
        return Err(Error::Invalid("forbidden"));
    }
    let page = load(&tx, &operator, query).await?;
    tx.commit().await?;
    Ok((operator, page))
}

const CHOICE_LIMIT: usize = 20;
const GROUP_LIMIT: usize = 50;

async fn search_choices(
    tx: &Tx,
    operator: &Access,
    app: Option<&apps::Model>,
    search: Search,
    query: &str,
    after: Option<Uuid>,
) -> Result<Vec<Choice>, Error> {
    if query.chars().count() > 128 {
        return Err(Error::Invalid("invalid_request"));
    }
    let query = query.trim();
    let mut args: Vec<sea_orm::Value> = vec![
        after.into(),
        query.into(),
        Uuid::parse_str(query).ok().into(),
    ];
    // Establish the permitted set before matching or paginating. A scoped
    // operator searches the selected app's memberships, not all users.
    let source = match search {
        Search::App if operator.super_admin => {
            "SELECT id, name || ' · ' || code AS label, system FROM apps"
        }
        Search::App => {
            args.push(operator.app_ids(P::AppsMembersRead).into());
            "SELECT id, name || ' · ' || code AS label, system FROM apps WHERE NOT system AND id=ANY($4)"
        }
        Search::User if operator.super_admin => {
            "SELECT id, concat_ws(' · ',nullif(nickname,''),username) AS label, false AS system
             FROM users WHERE deleted_at IS NULL"
        }
        Search::User => {
            args.push(app.ok_or_else(hidden)?.id.into());
            "SELECT u.id, concat_ws(' · ',nullif(u.nickname,''),u.username) AS label, false AS system
             FROM user_app_access a JOIN users u ON u.id=a.user_id
             WHERE a.app_id=$4 AND u.deleted_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM admin_roles WHERE user_id=u.id)"
        }
        Search::Tenant if operator.super_admin && app.is_some_and(|a| !a.system) => {
            "SELECT id, concat_ws(' · ',name,slug,id) AS label, false AS system
             FROM tenants WHERE kind='organization'"
        }
        Search::Tenant => return Err(hidden()),
    };
    let sql = format!(
        "SELECT * FROM ({source}) candidates WHERE ($1::uuid IS NULL OR id>$1)
         AND ($2::text='' OR strpos(lower(label),lower($2))>0 OR id=$3)
         ORDER BY id LIMIT {}",
        CHOICE_LIMIT + 1,
    );
    Ok(Choice::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        sql,
        args,
    ))
    .all(tx)
    .await?)
}

async fn load(tx: &Tx, operator: &Access, q: Query) -> Result<Page, Error> {
    let mut page = Page::default();
    let app = if let Some(id) = q.app_id {
        if !operator.can_app(id, P::AppsMembersRead) {
            return Err(hidden());
        }
        let a = apps::Entity::find_by_id(id)
            .one(tx)
            .await?
            .filter(|a| operator.super_admin || !a.system)
            .ok_or_else(hidden)?;
        page.app = Some(Choice {
            id,
            label: format!("{} · {}", a.name, a.code),
            system: a.system,
        });
        Some(a)
    } else {
        None
    };
    if q.tenant_id.is_some()
        && (!operator.super_admin || app.as_ref().is_none_or(|a| a.system) || q.user_id.is_none())
    {
        return Err(hidden());
    }
    if let Some(search) = q.search {
        page.options = search_choices(tx, operator, app.as_ref(), search, &q.q, q.after).await?;
        page.more = page.options.len() > CHOICE_LIMIT;
        page.options.truncate(CHOICE_LIMIT);
        return Ok(page);
    }
    let Some(id) = q.user_id else { return Ok(page) };
    permissions::protect_user(tx, operator, id).await?;
    if !operator.super_admin && app.is_none() && !operator.can_global(P::UsersRead) {
        return Err(hidden());
    }
    let grant = if let Some(a) = &app {
        let row = user_app_access::Entity::find_by_id((id, a.id))
            .one(tx)
            .await?;
        if row.is_none() && !operator.super_admin {
            return Err(hidden());
        }
        row
    } else {
        None
    };
    let user = users::Entity::find_by_id(id)
        .one(tx)
        .await?
        .filter(|u| u.deleted_at.is_none())
        .ok_or_else(hidden)?;
    page.user = Some(Choice {
        id,
        label: match user.nickname.as_deref() {
            Some(n) if !n.is_empty() => format!("{n} · {}", user.username),
            _ => user.username.clone(),
        },
        system: false,
    });
    if let Some(app) = app {
        let report = diagnose(tx, &user, &app, grant.as_ref(), operator.super_admin, &q).await?;
        if let Some(space) = report
            .full
            .as_ref()
            .and_then(|r| r.space.as_ref())
            .filter(|s| s.kind == "organization")
        {
            page.tenant = Some(Choice {
                id: space.id,
                label: format!("{} · {}", space.name, space.id),
                system: false,
            });
        }
        page.result = Some(report);
    }
    Ok(page)
}

async fn diagnose(
    tx: &Tx,
    user: &users::Model,
    app: &apps::Model,
    raw: Option<&user_app_access::Model>,
    full: bool,
    q: &Query,
) -> Result<Report, Error> {
    let group_page = q.group_page.max(1);
    let sql = format!(
        include_str!("access_diagnostics.sql"),
        admission = tenant_context::admission_preview_sql(),
        super_admin = access::SUPER_ADMIN_ACCESS_SQL,
        first_login = access::FIRST_LOGIN_POLICY_SQL,
        resubmit_at = application_request::RESUBMIT_AT_SQL,
    );
    let evidence = tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [
                user.id.into(),
                app.id.into(),
                full.into(),
                ((GROUP_LIMIT + 1) as i64).into(),
                (i64::from(group_page - 1) * GROUP_LIMIT as i64).into(),
                q.tenant_id.into(),
                app.system.into(),
            ],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("Missing admission evidence".into()))?;
    let GroupPage { mut groups } = evidence.try_get("", "sources")?;
    let more_groups = groups.len() > GROUP_LIMIT;
    groups.truncate(GROUP_LIMIT);
    let effective_direct: Option<String> = evidence.try_get("", "direct_source")?;
    let direct_active = effective_direct.is_some();
    let (direct, direct_until, explicit_until) = if full {
        (
            raw.and_then(|r| r.direct_source.clone()),
            raw.and_then(|r| r.direct_expires_at),
            raw.and_then(|r| r.explicit_until),
        )
    } else {
        (
            effective_direct,
            evidence.try_get("", "direct_expires_at")?,
            evidence.try_get("", "explicit_until")?,
        )
    };
    let mut report = Report {
        checked_at: evidence.try_get("", "checked_at")?,
        decision: Decision::MemberOnly,
        session: "unknown",
        app_active: app.status == CommonStatus::Active,
        origin: evidence.try_get("", "origin")?,
        blocked: raw.is_some_and(access::blocked),
        direct,
        direct_until,
        direct_active,
        explicit_until,
        groups,
        more_groups,
        group_page,
        full: None,
    };
    if !full {
        return Ok(report);
    }
    let space = if app.system {
        None
    } else {
        if evidence.try_get::<Option<Uuid>>("", "id")?.is_none() {
            return Err(hidden());
        }
        Some(Space::from_query_result(&evidence, "")?)
    };
    let account_active = user.status == UserStatus::Active;
    let (active, eligible, organization_fallback) = if let Some(s) = &space {
        (
            s.active,
            s.eligible,
            s.active
                && s.kind == "organization"
                && app.organization_auto_access
                && raw.is_some_and(|r| r.organization_activated),
        )
    } else {
        (
            account_active && report.app_active && evidence.try_get::<bool>("", "grant_active")?,
            account_active && report.app_active,
            false,
        )
    };
    let policy = application_request::policy(tx, app.id)
        .await
        .map_err(|e| match e {
            Error::Invalid("enrollment_unavailable") => {
                Error::Dependency(DbErr::Custom("missing admission policy".into()))
            }
            other => other,
        })?;
    let email_condition = application_request::check_email_domain(&policy.domains, user).err();
    let first_login = if active || !eligible || report.blocked || app.system {
        None
    } else if evidence.try_get::<bool>("", "admin_candidate")? {
        Some("super_admin")
    } else if email_condition.is_none() && evidence.try_get::<bool>("", "personal_candidate")? {
        Some("personal")
    } else if space.as_ref().is_some_and(|s| s.candidate) {
        Some("organization")
    } else {
        None
    };
    let request = evidence.try_get("", "personal_request")?;
    let resubmit = evidence.try_get::<bool>("", "resubmit")?;
    let can_apply = eligible
        && !active
        && !report.blocked
        && !app.system
        && !policy.paused
        && email_condition.is_none()
        && (policy.mode == "open" || (policy.mode == "approval" && resubmit))
        && app.tenant_mode != "organization";
    let org_request = account_active
        && report.app_active
        && !report.blocked
        && app.tenant_mode != "personal"
        && app.organization_access == "restricted"
        && space.as_ref().is_some_and(|s| {
            s.kind == "organization"
                && s.status == "active"
                && s.membership.as_deref() == Some("active")
                && s.role.as_deref() == Some("owner")
                && !s.granted
                && s.request.as_deref() != Some("pending")
        });
    let mfa_required =
        app.system || first_login == Some("super_admin") || raw.is_some_and(|r| r.require_mfa);
    report.decision = if active && !mfa_required {
        Decision::Allowed
    } else if active || first_login.is_some() {
        Decision::Conditional
    } else if can_apply || org_request {
        Decision::Apply
    } else {
        Decision::Denied
    };
    // Withdrawal and admin prohibition use the same veto. Only attribute it when the
    // successful self-service audit belongs to the very transaction that set the veto.
    let withdrawn = report.blocked && tx.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT 1 FROM audit_events e JOIN user_app_access a ON a.user_id=e.actor_id AND a.updated_at=e.created_at
         WHERE e.actor_id=$1 AND a.app_id=$2 AND e.action='membership_withdrawn' AND e.target=a.app_id::text AND e.outcome='success'",
        [user.id.into(), app.id.into()],
    )).await?.is_some();
    report.full = Some(Full {
        account_active,
        tenant_mode: app.tenant_mode.clone(),
        organization_access: app.organization_access.clone(),
        organization_auto_access: app.organization_auto_access,
        space,
        eligible,
        active,
        organization_fallback,
        first_login,
        mfa_required,
        withdrawn,
        policy: policy.mode,
        paused: policy.paused,
        email_condition,
        request,
        can_apply,
    });
    Ok(report)
}

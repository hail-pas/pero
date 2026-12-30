use crate::{
    db::entity::{
        apps, identity_providers, login_events, oauth_clients, sso_sessions, user_consents, users,
    },
    service::{accounts::account_security, authentication::social, oauth2::app_session},
    state::{app::AppState, session::SsoSession},
    web::{
        dashboard::guard::AdminContext,
        navigation::UserLayout,
        session::BrowserAccount,
        util::{self, CsrfOnly},
    },
};
use axum::{
    extract::{FromRequestParts, Path, Query, State},
    http::request::Parts,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect, sea_query::Expr,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub struct AccountContext {
    pub session: SsoSession,
    pub user: users::Model,
}

impl FromRequestParts<AppState> for AccountContext {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let account = BrowserAccount::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        // Scheduled portal refreshes still require the same live browser session.
        let passive = parts.method == axum::http::Method::GET
            && parts.uri.path() == "/account/applications"
            && parts
                .headers
                .get("x-pero-portal-refresh")
                .is_some_and(|value| value == "1");
        let (session, user) = account
            .primary(state, !passive)
            .await
            .map_err(IntoResponse::into_response)?
            .ok_or_else(|| {
                let target = crate::web::security_gate::account_return_to(
                    &parts.method,
                    &parts.uri,
                    &parts.headers,
                );
                super::mfa::redirect_to("/account/login", &target).into_response()
            })?;
        Ok(Self { session, user })
    }
}

#[derive(Default, Deserialize)]
pub struct ListQuery {
    pub page: Option<u64>,
    #[serde(default)]
    pub event_type: String,
    pub user_id: Option<Uuid>,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub q: String,
    pub ip: Option<ipnetwork::IpNetwork>,
    pub provider_id: Option<Uuid>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<time::OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub to: Option<time::OffsetDateTime>,
}

#[derive(Serialize)]
pub struct AccountListView<T: Serialize> {
    pub layout: UserLayout,
    pub csrf_token: String,
    pub rows: Vec<T>,
    pub page: u64,
    pub total_pages: u64,
}

async fn render<T: Serialize>(
    state: &AppState,
    jar: CookieJar,
    user: &users::Model,
    view: &'static str,
    rows: Vec<T>,
    pagination: (u64, u64),
) -> util::PageResult {
    let (page, total_pages) = pagination;
    let layout = UserLayout::from_user(&state.db, user).await?;
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        view,
        AccountListView {
            layout,
            csrf_token,
            rows,
            page,
            total_pages,
        },
        jar,
    ))
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub struct SessionRow {
    pub id: Uuid,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub current: bool,
    pub authentication_pending: bool,
    #[sea_orm(skip)]
    pub app_sessions: Vec<app_session::DeviceRow>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
}

pub(crate) async fn session_rows(
    state: &AppState,
    user: Uuid,
    current: Uuid,
    page: u64,
) -> Result<(Vec<SessionRow>, u64), sea_orm::DbErr> {
    use sso_sessions::Column as C;
    let query = crate::db::helper::session::listed_for_user(
        user,
        state.config.sso.session_idle_ttl_seconds,
    )
    .select_only()
    .columns([
        C::Id,
        C::UserAgent,
        C::CreatedAt,
        C::LastSeenAt,
        C::ExpiresAt,
    ])
    .expr_as(Expr::cust("sso_sessions.ip::text"), "ip")
    .expr_as(C::Id.eq(current), "current")
    .expr_as(
        Expr::cust("recovery_pending OR (mfa_required AND mfa_verified_at IS NULL)"),
        "authentication_pending",
    )
    .into_model::<SessionRow>();
    let (mut rows, total) = crate::db::page(&state.db, query, page).await?;
    let ids = rows.iter().map(|s| s.id).collect();
    let devices = app_session::devices(&state.db, user, ids).await?;
    let mut grouped = std::collections::HashMap::<Uuid, Vec<_>>::new();
    for device in devices {
        grouped
            .entry(device.sso_session_id)
            .or_default()
            .push(device);
    }
    for row in &mut rows {
        row.app_sessions = grouped.remove(&row.id).unwrap_or_default();
    }
    Ok((rows, total))
}

pub async fn sessions(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    let page = crate::config::page_number(query.page);
    let (rows, total_pages) =
        session_rows(&state, account.user.id, account.session.id, page).await?;
    render(
        &state,
        jar,
        &account.user,
        "SessionListView",
        rows,
        (page, total_pages),
    )
    .await
}

#[derive(Deserialize)]
pub struct RevokeSessionsForm {
    pub csrf_token: String,
    pub scope: String,
    pub session_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
}

pub async fn revoke_sessions(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    axum::Form(form): axum::Form<RevokeSessionsForm>,
) -> Response {
    util::require_csrf!(state, jar, form);
    if matches!(form.scope.as_str(), "app" | "app_others") {
        let (device, app) = if form.scope == "app" {
            (form.session_id, None)
        } else {
            (None, form.app_id)
        };
        return util::management_response(
            account_security::revoke_account_app_sessions(
                &state.db,
                &account.session,
                &state.config.sso,
                device,
                app,
            )
            .await,
        );
    }
    let (selection, logout) = match form.scope.as_str() {
        "one" => match form.session_id {
            Some(id) => (
                Condition::all().add(sso_sessions::Column::Id.eq(id)),
                id == account.session.id,
            ),
            None => return pero_api_axum::json_error("not_found"),
        },
        "others" => (
            Condition::all().add(sso_sessions::Column::Id.ne(account.session.id)),
            false,
        ),
        "all" => (Condition::all(), true),
        _ => return pero_api_axum::json_error("invalid_request"),
    };
    let result = account_security::revoke_account_sessions(
        &state.db,
        &account.session,
        &state.config.sso,
        selection,
    )
    .await;
    match result {
        Err(error) => util::management_response(Err(error)),
        Ok(0) if form.scope == "one" => {
            util::management_response(Err(crate::service::ManagementError::Invalid("not_found")))
        }
        Ok(_) if logout => {
            let cookies = state.cookie_factory();
            (
                jar.add(cookies.clear_cookie(cookies.session_cookie_name())),
                Redirect::to("/account/login"),
            )
                .into_response()
        }
        Ok(_) => pero_api_axum::json_ok(),
    }
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub struct ActivityRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub username: String,
    pub provider_name: String,
    pub event_type: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
}

pub async fn activity(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    activity_page(&state, jar, &account.user, Some(account.user.id), query).await
}
pub async fn admin_activity(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    activity_page(&state, jar, &admin.user, query.user_id, query).await
}
async fn activity_page(
    state: &AppState,
    jar: CookieJar,
    viewer: &users::Model,
    user_id: Option<Uuid>,
    query: ListQuery,
) -> util::PageResult {
    let page = crate::config::page_number(query.page);
    if query.from.zip(query.to).is_some_and(|(from, to)| from > to) {
        return Err(crate::service::ManagementError::Invalid("invalid_request"));
    }
    let mut select = login_events::Entity::find()
        .left_join(users::Entity)
        .left_join(identity_providers::Entity);
    if let Some(ip) = query.ip {
        select = select.filter(login_events::Column::Ip.eq(ip));
    }
    if let Some(id) = query.provider_id {
        select = select.filter(login_events::Column::ProviderId.eq(id));
    }
    if let Some(from) = query.from {
        select = select.filter(login_events::Column::CreatedAt.gte(from));
    }
    if let Some(to) = query.to {
        select = select.filter(login_events::Column::CreatedAt.lte(to));
    }
    if !query.q.is_empty() {
        select = select.filter(users::Column::Username.contains(&query.q));
    }
    if let Some(id) = user_id {
        select = select.filter(login_events::Column::UserId.eq(id));
    }
    if !query.event_type.is_empty() {
        let event = match crate::db::enums::LoginEventType::try_from_str(&query.event_type) {
            Ok(event) => event,
            Err(_) => return Err(crate::service::ManagementError::Invalid("invalid_request")),
        };
        select = select.filter(login_events::Column::EventType.eq(event));
    }
    let provider_name = "coalesce(identity_providers.name, CASE
        WHEN login_events.detail->>'method'='passkey' THEN 'Passkey' ELSE '' END)";
    let query = select
        .select_only()
        .columns([
            login_events::Column::Id,
            login_events::Column::UserId,
            login_events::Column::UserAgent,
            login_events::Column::CreatedAt,
        ])
        .expr_as(Expr::cust("coalesce(users.username::text,'')"), "username")
        .expr_as(Expr::cust(provider_name), "provider_name")
        .expr_as(Expr::cust("login_events.event_type::text"), "event_type")
        .expr_as(Expr::cust("login_events.ip::text"), "ip")
        .order_by_desc(login_events::Column::CreatedAt)
        .order_by_desc(login_events::Column::Id)
        .into_model::<ActivityRow>();
    let (rows, total) = crate::db::page(&state.db, query, page).await?;
    render(state, jar, viewer, "ActivityListView", rows, (page, total)).await
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub struct AuthorizationRow {
    pub client_id: Uuid,
    pub client_name: String,
    pub app_id: Uuid,
    pub app_name: String,
    pub scopes: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub granted_at: time::OffsetDateTime,
}
pub async fn authorizations(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    use sea_orm::{JoinType, RelationTrait};
    let page = crate::config::page_number(query.page);
    let query = user_consents::Entity::find()
        .filter(user_consents::Column::UserId.eq(account.user.id))
        .inner_join(oauth_clients::Entity)
        .join(JoinType::InnerJoin, oauth_clients::Relation::Apps.def())
        .select_only()
        .columns([
            user_consents::Column::ClientId,
            user_consents::Column::Scopes,
            user_consents::Column::GrantedAt,
        ])
        .expr_as(
            Expr::cust("coalesce(oauth_clients.name,oauth_clients.identifier)"),
            "client_name",
        )
        .column(oauth_clients::Column::AppId)
        .column_as(apps::Column::Name, "app_name")
        .order_by_desc(user_consents::Column::GrantedAt)
        .order_by_asc(user_consents::Column::ClientId)
        .into_model::<AuthorizationRow>();
    let (rows, total) = crate::db::page(&state.db, query, page).await?;
    render(
        &state,
        jar,
        &account.user,
        "AuthorizationListView",
        rows,
        (page, total),
    )
    .await
}

pub async fn revoke_authorization(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    axum::Form(form): axum::Form<CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        account_security::revoke_authorization(&state.db, &account.session, &state.config.sso, id)
            .await,
    )
}

#[derive(Serialize)]
pub struct IdentityRow {
    pub id: Uuid,
    pub provider_name: String,
    pub provider_icon: &'static str,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<time::OffsetDateTime>,
}
#[derive(Serialize)]
struct IdentityListView {
    layout: UserLayout,
    csrf_token: String,
    rows: Vec<IdentityRow>,
    providers: Vec<super::super::sso::dto::SocialProvider>,
    has_password: bool,
    error: String,
}
pub async fn identities(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Query(query): Query<ListQuery>,
) -> util::PageResult {
    use crate::service::authentication::provider;
    let options = provider::login_options(&state.db, Some(account.user.id)).await?;
    let has_password = options.iter().any(|p| p.has_password);
    let mut rows = Vec::new();
    let mut providers = Vec::new();
    for p in options {
        if let Some(id) = p.identity_id {
            rows.push(IdentityRow {
                id,
                provider_name: p.name,
                provider_icon: provider::normalize_icon(&p.icon),
                enabled: p.enabled,
                last_login_at: p.last_login_at,
            });
        } else if p.enabled && p.kind != crate::db::enums::IdentityProviderKind::Local {
            providers.push(p.into());
        }
    }
    let layout = UserLayout::from_user(&state.db, &account.user).await?;
    let (jar, csrf_token) = state.web_security().ensure_csrf(jar);
    Ok(util::view_response(
        "IdentityListView",
        IdentityListView {
            layout,
            csrf_token,
            rows,
            providers,
            has_password,
            error: query.error,
        },
        jar,
    ))
}
pub async fn unlink(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(id): Path<Uuid>,
    axum::Form(form): axum::Form<CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    match account_security::unlink_identity(&state.db, &account.session, &state.config.sso, id)
        .await
    {
        Ok(()) if account.session.identity_id == Some(id) => {
            let cookies = state.cookie_factory();
            (
                jar.add(cookies.clear_cookie(cookies.session_cookie_name())),
                Redirect::to("/account/login"),
            )
                .into_response()
        }
        result => util::management_response(result),
    }
}
pub async fn link(
    State(state): State<AppState>,
    jar: CookieJar,
    account: AccountContext,
    Path(provider): Path<String>,
    axum::Form(form): axum::Form<CsrfOnly>,
) -> Response {
    util::require_csrf!(state, jar, form);
    let svc = state.social_service();
    let provider = match svc.find_provider_by_code(&provider).await {
        Ok(p) => p,
        Err(social::SocialLoginError::ProviderNotFound) => {
            return pero_api_axum::json_error("unknown_provider");
        }
        Err(_) => return util::dependency_error("Identity provider lookup failed"),
    };
    let prepared = match svc
        .prepare_login_state(
            &provider,
            "/account/identities",
            social::LoginFlow::AccountLink {
                user_id: account.user.id,
                session_id: account.session.id,
            },
        )
        .await
    {
        Ok(p) => p,
        Err(social::SocialLoginError::ProviderMisconfigured) => {
            return pero_api_axum::json_error("provider_misconfigured");
        }
        Err(_) => return util::dependency_error("Account linking state unavailable"),
    };
    let cookies = state.cookie_factory();
    let cookie = cookies.build_short_lived_cookie(
        &cookies.social_state_cookie_name(),
        &prepared.state_hash,
        prepared.ttl_seconds,
    );
    (jar.add(cookie), Redirect::to(&prepared.authorize_url)).into_response()
}

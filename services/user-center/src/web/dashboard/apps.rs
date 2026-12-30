use crate::{
    service::{
        administration::permissions::Permission as P,
        applications::{
            app::{self, AppUpdate},
            portal::management,
        },
    },
    state::app::AppState,
    web::{
        dashboard::{
            dto::{AppDetailView, AppFormData, AppFormView, AppListView},
            guard::AdminContext,
        },
        util::{self, ManagementForm, view_response},
    },
};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub page: Option<u64>,
    #[serde(default)]
    pub pending: bool,
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
    admin: AdminContext,
) -> util::PageResult {
    let pending_for = query.pending.then_some(admin.user.id);
    let access = &admin.access;

    let page_num = crate::config::page_number(query.page);
    let q = query.q.unwrap_or_default();
    let status_filter = query.status.unwrap_or_default();
    let (apps_list, total_pages) = crate::db::helper::admin::list_apps(
        &state.db,
        page_num,
        &q,
        &status_filter,
        access,
        pending_for,
    )
    .await?;

    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let tpl = AppListView {
        layout,
        csrf_token,
        apps: apps_list.into_iter().map(Into::into).collect(),
        page: page_num,
        total_pages,
        q,
        status_filter,
    };
    Ok(view_response("AppListView", tpl, jar))
}

pub async fn new_form(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> util::PageResult {
    let (layout, csrf_token, jar) = admin.page(&state, jar);

    let tpl = AppFormView {
        layout,
        csrf_token,
        mode: "create".to_owned(),
        categories: management::categories(&state.db, false).await?,
        app_id: String::new(),
        form: AppFormData {
            max_sessions: 1,
            tenant_mode: "personal".to_owned(),
            organization_access: "open".to_owned(),
            ..Default::default()
        },
        error: String::new(),
    };
    Ok(view_response("AppFormView", tpl, jar))
}

pub(super) async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    ManagementForm(form): ManagementForm<AppFormData>,
) -> Response {
    util::require_csrf!(state, jar, form);

    let input = app_input(&form);
    util::management_response(
        app::create(&state.db, &admin.actor(&state), form.code.trim(), input).await,
    )
}

pub async fn detail(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> util::PageResult {
    let access = &admin.access;
    let Some(app) = crate::db::helper::admin::find_app_by_id(&state.db, id).await? else {
        return Ok(Redirect::to("/dashboard/apps").into_response());
    };

    let clients = if !access.can_app(id, P::ClientsRead) {
        Vec::new()
    } else {
        crate::db::helper::admin::list_clients_by_app(&state.db, id).await?
    };
    let invitation_domains = if access.super_admin
        && !app.system
        && app.status == crate::db::enums::CommonStatus::Active
        && app.tenant_mode != "organization"
    {
        match crate::service::admission::enrollment::policy(&state.db, Some(id)).await {
            Ok(policy) => policy.invitations_open().then_some(policy.domains),
            Err(crate::service::ManagementError::Invalid("enrollment_unavailable")) => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };

    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let tpl = AppDetailView {
        layout,
        csrf_token,
        app: app.into(),
        clients: clients.into_iter().map(Into::into).collect(),
        invitation_domains,
        error: String::new(),
    };
    Ok(view_response("AppDetailView", tpl, jar))
}

pub async fn edit_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> util::PageResult {
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let Some(app) = crate::db::helper::admin::find_app_by_id(&state.db, id).await? else {
        return Ok(Redirect::to("/dashboard/apps").into_response());
    };
    if app.system {
        return Ok(Redirect::to(&format!("/dashboard/apps/{}", app.id)).into_response());
    }

    let (settings, categories) = tokio::try_join!(
        management::settings(&state.db, id, false),
        management::categories(&state.db, false),
    )?;
    let tpl = AppFormView {
        layout,
        csrf_token,
        mode: "edit".to_owned(),
        categories,
        app_id: app.id.to_string(),
        form: AppFormData {
            csrf_token: String::new(),
            code: app.code,
            name: app.name,
            category_id: settings.category_id.map(|id| id.to_string()),
            portal_revision: settings.revision,
            description: app.description.unwrap_or_default(),
            homepage_url: app.homepage_url.unwrap_or_default(),
            logo_url: app.logo_url.unwrap_or_default(),
            tenant_mode: app.tenant_mode,
            organization_access: app.organization_access,
            organization_auto_access: app.organization_auto_access,
            max_sessions: app.max_sessions,
        },
        error: String::new(),
    };
    Ok(view_response("AppFormView", tpl, jar))
}

pub(super) async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    ManagementForm(form): ManagementForm<AppFormData>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        app::update(
            &state.db,
            &admin.actor(&state),
            id,
            app_input(&form),
            state.config.sso.session_idle_ttl_seconds,
        )
        .await,
    )
}

fn app_input(form: &AppFormData) -> AppUpdate {
    AppUpdate {
        name: form.name.trim().to_owned(),
        category_id: form.category_id.clone(),
        portal_revision: form.portal_revision,
        description: util::empty_or_opt(&form.description),
        homepage_url: util::empty_or_opt(&form.homepage_url),
        logo_url: util::empty_or_opt(&form.logo_url),
        tenant_mode: form.tenant_mode.clone(),
        organization_access: form.organization_access.clone(),
        organization_auto_access: form.organization_auto_access,
        max_sessions: form.max_sessions,
    }
}

pub async fn mfa(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<super::dto::SetEnabled>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(app::set_mfa(&state.db, &admin.actor(&state), id, form.enabled).await)
}

pub async fn set_enabled(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<super::dto::SetEnabled>,
) -> Response {
    util::require_csrf!(state, jar, form);
    util::management_response(
        app::set_enabled(&state.db, &admin.actor(&state), id, form.enabled).await,
    )
}

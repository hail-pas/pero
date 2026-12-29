mod access_diagnostics;
pub mod admins;
mod approvals;
pub mod apps;
pub mod audit;
pub mod clients;
pub mod dto;
pub mod enrollment;
mod groups;
pub mod guard;
pub mod integration;
pub mod keys;
pub mod members;
mod monitor;
pub mod notifications;
mod overview;
mod portal;
pub mod providers;
pub mod sessions;
pub mod tenants;
pub mod users;

use axum::Router;
use axum::middleware;

use axum::routing::{get, post};

use crate::state::app::AppState;
use guard::require_admin_middleware;

const RESYNC_PREVIEW_PATH: &str = "/dashboard/account-sync-resync";

pub fn routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/dashboard/groups", get(groups::list).post(groups::save))
        .route(
            "/dashboard/groups/{id}",
            get(groups::detail).post(groups::save),
        )
        .route("/dashboard/groups/{id}/candidates", get(groups::candidates))
        .route(
            "/dashboard/logout-deliveries/{id}/retry",
            post(notifications::retry_logout),
        )
        .route(
            "/dashboard/clients/{id}/backchannel-logout",
            post(clients::logout_settings),
        )
        .route(
            "/dashboard/registration",
            get(enrollment::get).post(enrollment::save),
        )
        .route("/dashboard/invitations", post(enrollment::invite))
        .route("/dashboard/enrollments/{id}", post(enrollment::manage))
        .route(
            "/dashboard/access-diagnostics",
            get(access_diagnostics::get),
        )
        .route("/dashboard/admins/users", get(admins::search_users))
        .route("/dashboard/admins/permission-catalog", get(admins::catalog))
        .route(
            "/dashboard/admins/{id}/permissions",
            post(admins::permissions),
        )
        .route("/dashboard/admins", get(admins::list).post(admins::update))
        .route("/dashboard/tenants", get(tenants::list))
        .route("/dashboard/tenants/{id}", get(tenants::detail))
        .route(
            "/dashboard/tenants/{id}/member-limit",
            post(tenants::member_limit),
        )
        .route(
            "/dashboard/tenants/{id}/apps/{app}",
            post(tenants::app_grant),
        )
        .route(
            "/dashboard/tenants/{id}/owner/{user}",
            post(tenants::promote_owner),
        )
        .route("/dashboard/tenants/{id}/status", post(tenants::set_status))
        .route(
            "/dashboard/tenants/{id}/applications/{app}",
            post(tenants::review_application),
        )
        .route("/dashboard/audit", get(audit::list))
        .route("/dashboard/audit/{id}", get(audit::detail))
        .route("/dashboard/notifications", get(notifications::list))
        .route("/dashboard/logout-deliveries", get(notifications::logouts))
        .route(
            "/dashboard/account-sync-deliveries",
            get(notifications::syncs),
        )
        .route(
            "/dashboard/account-sync-resync",
            get(notifications::preview),
        )
        .route(
            "/dashboard/clients/{id}/resync",
            post(notifications::resync),
        )
        .route(
            "/dashboard/notifications/{id}/retry",
            post(notifications::retry),
        )
        .route(
            "/dashboard/events",
            get(crate::web::account::security::admin_activity),
        )
        .route("/dashboard", get(overview::get))
        .route("/dashboard/monitor", get(monitor::get))
        .route("/dashboard/approvals", get(approvals::list))
        .route("/dashboard/pending-approvals", get(approvals::summary))
        .route("/dashboard/apps", get(apps::list))
        .route(
            "/dashboard/apps/new",
            get(apps::new_form).post(apps::create),
        )
        .route("/dashboard/apps/{id}", get(apps::detail))
        .route(
            "/dashboard/apps/{id}/portal",
            get(portal::settings).post(portal::save),
        )
        .route(
            "/dashboard/portal/categories",
            get(portal::categories).post(portal::category),
        )
        .route(
            "/dashboard/apps/{id}/integration",
            get(integration::get).post(integration::post),
        )
        .route(
            "/dashboard/apps/{id}/members",
            get(members::list).post(members::change),
        )
        .route(
            "/dashboard/apps/{id}/edit",
            get(apps::edit_form).post(apps::update),
        )
        .route("/dashboard/apps/{id}/set-enabled", post(apps::set_enabled))
        .route(
            "/dashboard/clients/{id}/account-sync",
            post(clients::account_sync_settings),
        )
        .route(
            "/dashboard/account-sync-deliveries/{id}/retry",
            post(notifications::retry_account_sync),
        )
        .route("/dashboard/clients/new", post(clients::create))
        .route("/dashboard/clients/{id}/edit", post(clients::update))
        .route(
            "/dashboard/clients/{id}/rotate-secret",
            post(clients::rotate_secret),
        )
        .route(
            "/dashboard/clients/{id}/retire-secret",
            post(clients::retire_secret),
        )
        .route(
            "/dashboard/clients/{id}/reset-secret",
            post(clients::reset_secret),
        )
        .route(
            "/dashboard/clients/{id}/set-enabled",
            post(clients::set_enabled),
        )
        .route("/dashboard/users", get(users::list))
        .route(
            "/dashboard/users/new",
            get(users::new_form).post(users::create),
        )
        .route("/dashboard/users/{id}", get(users::detail))
        .route(
            "/dashboard/users/{id}/tenant-policy",
            post(users::tenant_policy),
        )
        .route(
            "/dashboard/users/{id}/security",
            get(sessions::get).post(sessions::post),
        )
        .route(
            "/dashboard/users/{id}/edit",
            get(users::edit_form).post(users::update),
        )
        .route("/dashboard/users/{id}/set-status", post(users::set_status))
        .route(
            "/dashboard/users/{id}/reset-password",
            post(users::reset_password),
        )
        .route("/dashboard/users/{id}/grant-app", post(users::grant_app))
        .route("/dashboard/users/{id}/revoke-app", post(users::revoke_app))
        .route("/dashboard/providers", get(providers::list))
        .route(
            "/dashboard/providers/new",
            get(providers::new_form).post(providers::create),
        )
        .route("/dashboard/providers/{id}", get(providers::detail))
        .route(
            "/dashboard/providers/{id}/edit",
            get(providers::edit_form).post(providers::update),
        )
        .route(
            "/dashboard/providers/{id}/set-enabled",
            post(providers::set_enabled),
        )
        .route("/dashboard/providers/{id}/keys/new", post(keys::create))
        .route(
            "/dashboard/providers/{id}/keys/{kid}/activate",
            post(keys::activate),
        )
        .route(
            "/dashboard/providers/{id}/keys/{kid}/schedule",
            post(keys::schedule),
        )
        .route(
            "/dashboard/providers/{id}/keys/{kid}/revoke",
            post(keys::revoke),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard::require_permission,
        ))
        .layer(middleware::from_fn_with_state(
            state,
            require_admin_middleware,
        ))
}

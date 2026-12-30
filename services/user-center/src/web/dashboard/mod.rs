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
    use crate::service::administration::permissions::Permission as P;
    use guard::Policy::*;

    // Each method carries its policy. The permission check runs inside the audit middleware.
    let mut router = Router::new();
    #[rustfmt::skip]
    let routes = [
        ("/dashboard", Dashboard, get(overview::get)),
        ("/dashboard/access-diagnostics", MemberDiagnostics, get(access_diagnostics::get)),
        ("/dashboard/account-sync-deliveries", Super, get(notifications::syncs)),
        ("/dashboard/account-sync-deliveries/{id}/retry", Super, post(notifications::retry_account_sync)),
        (RESYNC_PREVIEW_PATH, Super, get(notifications::preview)),
        ("/dashboard/admins", Super, get(admins::list).post(admins::update)),
        ("/dashboard/admins/permission-catalog", Super, get(admins::catalog)),
        ("/dashboard/admins/users", Super, get(admins::search_users)),
        ("/dashboard/admins/{id}/permissions", Super, post(admins::permissions)),
        ("/dashboard/approvals", Dashboard, get(approvals::list)),
        ("/dashboard/apps", Dashboard, get(apps::list)),
        ("/dashboard/apps/new", Super, get(apps::new_form).post(apps::create)),
        ("/dashboard/apps/{id}", App(P::AppsRead), get(apps::detail)),
        ("/dashboard/apps/{id}/deliveries/{queue}", App(P::DeliveriesRead), get(notifications::by_app)),
        ("/dashboard/apps/{id}/deliveries/{queue}/{event}/retry", App(P::DeliveriesRetry), post(notifications::retry_for_app)),
        ("/dashboard/apps/{id}/edit", App(P::AppsManage), get(apps::edit_form).post(apps::update)),
        ("/dashboard/apps/{id}/integration", App(P::ClientsDiagnose), get(integration::get).post(integration::post)),
        ("/dashboard/apps/{id}/members", App(P::AppsMembersRead), get(members::list)),
        ("/dashboard/apps/{id}/members", App(P::AppsMembersManage), post(members::change)),
        ("/dashboard/apps/{id}/mfa", Super, post(apps::mfa)),
        ("/dashboard/apps/{id}/portal", App(P::AppsManage), get(portal::settings).post(portal::save)),
        ("/dashboard/apps/{id}/set-enabled", App(P::AppsManage), post(apps::set_enabled)),
        ("/dashboard/audit", Global(P::AuditRead), get(audit::list)),
        ("/dashboard/audit/{id}", Global(P::AuditRead), get(audit::detail)),
        ("/dashboard/clients/new", SubmittedApp, post(clients::create)),
        ("/dashboard/clients/{id}/account-sync", Super, post(clients::account_sync_settings)),
        ("/dashboard/clients/{id}/backchannel-logout", Client(P::ClientsManage), post(clients::logout_settings)),
        ("/dashboard/clients/{id}/credentials", Client(P::ClientsSecretRotate), post(clients::credential_policy)),
        ("/dashboard/clients/{id}/edit", Client(P::ClientsManage), post(clients::update)),
        ("/dashboard/clients/{id}/reset-secret", Client(P::ClientsSecretRotate), post(clients::reset_secret)),
        ("/dashboard/clients/{id}/resync", Super, post(notifications::resync)),
        ("/dashboard/clients/{id}/retire-secret", Client(P::ClientsSecretRotate), post(clients::retire_secret)),
        ("/dashboard/clients/{id}/rotate-secret", Client(P::ClientsSecretRotate), post(clients::rotate_secret)),
        ("/dashboard/clients/{id}/set-enabled", Client(P::ClientsManage), post(clients::set_enabled)),
        ("/dashboard/enrollments/{id}", Super, post(enrollment::manage)),
        ("/dashboard/events", Global(P::EventsRead), get(crate::web::account::security::admin_activity)),
        ("/dashboard/groups", Super, get(groups::list).post(groups::save)),
        ("/dashboard/groups/{id}", Super, get(groups::detail).post(groups::save)),
        ("/dashboard/groups/{id}/candidates", Super, get(groups::candidates)),
        ("/dashboard/invitations", Super, post(enrollment::invite)),
        ("/dashboard/logout-deliveries", Super, get(notifications::logouts)),
        ("/dashboard/logout-deliveries/{id}/retry", Super, post(notifications::retry_logout)),
        ("/dashboard/monitor", Monitor, get(monitor::get)),
        ("/dashboard/notifications", Global(P::NotificationsRead), get(notifications::list)),
        ("/dashboard/notifications/{id}/retry", Global(P::NotificationsRetry), post(notifications::retry)),
        (approvals::SUMMARY_PATH, Dashboard, get(approvals::summary)),
        ("/dashboard/portal/categories", Super, get(portal::categories).post(portal::category)),
        ("/dashboard/providers", Global(P::ProvidersRead), get(providers::list)),
        ("/dashboard/providers/new", Super, get(providers::new_form).post(providers::create)),
        ("/dashboard/providers/{id}", Global(P::ProvidersRead), get(providers::detail)),
        ("/dashboard/providers/{id}/edit", Super, get(providers::edit_form).post(providers::update)),
        ("/dashboard/providers/{id}/keys/new", Super, post(keys::create)),
        ("/dashboard/providers/{id}/keys/{kid}/activate", Super, post(keys::activate)),
        ("/dashboard/providers/{id}/keys/{kid}/revoke", Super, post(keys::revoke)),
        ("/dashboard/providers/{id}/keys/{kid}/schedule", Super, post(keys::schedule)),
        ("/dashboard/providers/{id}/set-enabled", Super, post(providers::set_enabled)),
        ("/dashboard/registration", Super, get(enrollment::get).post(enrollment::save)),
        ("/dashboard/tenants", Super, get(tenants::list)),
        ("/dashboard/tenants/{id}", Super, get(tenants::detail)),
        ("/dashboard/tenants/{id}/applications/{app}", Super, post(tenants::review_application)),
        ("/dashboard/tenants/{id}/apps/{app}", Super, post(tenants::app_grant)),
        ("/dashboard/tenants/{id}/member-limit", Super, post(tenants::member_limit)),
        ("/dashboard/tenants/{id}/owner/{user}", Super, post(tenants::promote_owner)),
        ("/dashboard/tenants/{id}/status", Super, post(tenants::set_status)),
        ("/dashboard/users", Global(P::UsersRead), get(users::list)),
        ("/dashboard/users/new", Global(P::UsersCreate), get(users::new_form).post(users::create)),
        ("/dashboard/users/{id}", Global(P::UsersRead), get(users::detail)),
        ("/dashboard/users/{id}/edit", UserEdit, get(users::edit_form).post(users::update)),
        ("/dashboard/users/{id}/grant-app", SubmittedApp, post(users::grant_app)),
        ("/dashboard/users/{id}/lifecycle", Super, get(users::lifecycle).post(users::change_access)),
        ("/dashboard/users/{id}/reset-password", Global(P::UsersPasswordReset), post(users::reset_password)),
        ("/dashboard/users/{id}/revoke-app", SubmittedApp, post(users::revoke_app)),
        ("/dashboard/users/{id}/security", Super, get(sessions::get).post(sessions::post)),
        ("/dashboard/users/{id}/set-status", Global(P::UsersStatusUpdate), post(users::set_status)),
        ("/dashboard/users/{id}/tenant-policy", Super, post(users::tenant_policy)),
    ];
    for (path, policy, methods) in routes {
        let check = middleware::from_fn_with_state(
            (state.clone(), policy, path),
            guard::require_permission,
        );
        router = router.route(path, methods.route_layer(check));
    }
    router.layer(middleware::from_fn_with_state(
        state,
        require_admin_middleware,
    ))
}

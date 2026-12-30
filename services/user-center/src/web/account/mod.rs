use crate::{
    service::accounts::contact::ContactChannel::{Email, Phone},
    state::app::AppState,
};
pub mod admission;
pub mod change_password;
pub mod contact;
pub mod dto;
pub mod inbox;
pub mod login;
pub mod logout;
pub mod mfa;
pub mod profile;
pub mod security;
pub mod tenant;

use axum::routing::{get, post};
use axum::{Extension, Router};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/account/passkeys",
            post(super::sso::passkey::manage)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/account/messages", get(inbox::list).post(inbox::update))
        .route("/account/messages/summary", get(inbox::unread_count))
        .route(
            "/account/applications/{id}/preferences",
            post(admission::preferences),
        )
        .route("/account/tenants", get(tenant::list).post(tenant::create))
        .route("/account/tenants/{id}", get(tenant::detail))
        .route("/account/tenants/{id}/edit", post(tenant::rename))
        .route("/account/tenants/{id}/members", get(tenant::members))
        .route("/account/tenants/{id}/members/{user}", post(tenant::member))
        .route("/account/tenants/{id}/leave", post(tenant::leave))
        .route("/account/tenants/{id}/status", post(tenant::set_status))
        .route("/account/tenants/{id}/delete", post(tenant::delete))
        .route(
            "/account/tenants/{id}/applications/{app}",
            post(tenant::application),
        )
        .route(
            "/account/tenants/{id}/invitees",
            post(tenant::search_invitees),
        )
        .route(
            "/account/tenants/{id}/invitations",
            get(tenant::invitations).post(tenant::invite),
        )
        .route(
            "/account/tenants/{id}/invitations/{invitation}",
            post(tenant::revoke_invite),
        )
        .route(
            "/account/tenants/{id}/email-invitations",
            post(tenant::email_invite),
        )
        .route(
            "/account/tenants/{id}/email-invitations/{invitation}",
            post(tenant::email_change),
        )
        .route("/account/requests", get(admission::requests))
        .route("/account/invitations/{id}/accept", post(tenant::accept))
        .route("/account/applications", get(admission::get))
        .route(
            "/account/enrollments/{id}",
            post(admission::progress_action),
        )
        .route("/account/applications/{id}", post(admission::app))
        .route("/account/applications/{id}/mfa", post(admission::mfa))
        .route("/account/applications/{id}/open", post(admission::open))
        .route("/account/applications/{id}/start", post(admission::start))
        .route("/account/close", post(admission::close))
        .route("/account/security", get(mfa::get).post(mfa::post))
        .route(
            "/account/reauth/passkey/start",
            post(mfa::passkey_start).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/account/reauth/passkey/finish",
            post(mfa::passkey_finish).layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/account/reauth/{provider}", post(mfa::oidc))
        .route("/account/reauth", get(mfa::get).post(mfa::post))
        .route("/sso/mfa", get(mfa::get).post(mfa::post))
        .route("/account/sessions", get(security::sessions))
        .route("/account/sessions/revoke", post(security::revoke_sessions))
        .route("/account/activity", get(security::activity))
        .route("/account/authorizations", get(security::authorizations))
        .route(
            "/account/authorizations/{id}/revoke",
            post(security::revoke_authorization),
        )
        .route("/account/identities", get(security::identities))
        .route("/account/identities/{id}/unlink", post(security::unlink))
        .route("/account/identities/{provider}/link", post(security::link))
        .route("/account/login", get(login::get).post(login::post))
        .route("/account/profile", get(profile::get).post(profile::post))
        .route(
            "/account/change-password",
            get(change_password::get).post(change_password::post),
        )
        .route("/account/logout", post(logout::logout))
        .route(
            "/account/profile/send-verify-email",
            post(contact::send_verify).layer(Extension(Email)),
        )
        .route(
            "/account/profile/send-verify-phone",
            post(contact::send_verify).layer(Extension(Phone)),
        )
        .route(
            "/account/profile/change-email",
            post(contact::change).layer(Extension(Email)),
        )
        .route(
            "/account/profile/change-phone",
            post(contact::change).layer(Extension(Phone)),
        )
        .route(
            "/account/profile/verify-contact",
            get(contact::verify_contact_get).post(contact::verify_contact),
        )
        .route(
            "/account/profile/cancel-contact",
            post(contact::cancel_contact),
        )
}

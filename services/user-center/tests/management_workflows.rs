#[path = "support/client_diagnostics.rs"]
mod client_diagnostics;
#[path = "support/credential_revocation.rs"]
mod credential_revocation;
#[path = "support/database.rs"]
mod database;
#[path = "support/diagnostics.rs"]
mod diagnostics;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/operations.rs"]
mod operations;
#[path = "support/portal.rs"]
mod portal;
#[path = "support/portal_inbox_workflows.rs"]
mod portal_inbox_workflows;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use axum_extra::extract::{CookieJar, cookie::Cookie};
use sea_orm::{ConnectionTrait, DbBackend, EntityTrait, Statement};
use serde_json::{Value, json};
use tower::ServiceExt;
use user_center::{config::AppConfig, state::app::AppState};
use uuid::Uuid;

#[path = "support/access_diagnostics.rs"]
mod access_diagnostics;
#[path = "support/delivery_governance.rs"]
mod delivery_governance;
#[path = "support/inbox.rs"]
mod inbox;
#[path = "support/tenant_admission.rs"]
mod tenant_admission;
// Keep integration workloads below the credential worker limit.
static TEST_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn contact_updates_and_login_use_the_same_canonical_values() {
    use user_center::service::{
        accounts::password::PasswordIdentityService,
        authentication::{login::LoginService, social::SocialUserInfo},
    };

    let f = Fixture::new().await;
    let (cookies, csrf) = f.admin_login().await;
    let app = f.router();
    let canonical = "+447400123456";
    let email = "Member@bücher.example";
    let email_login = "MEMBER@BÜCHER.EXAMPLE";
    let invalid = [
        " +447400123456",
        "+44 7400 123456",
        "+4407400123456",
        "+442079460958",
        "+80012345678",
        "+12005550123",
    ];
    let path = format!("/dashboard/users/{}/edit", f.user);
    for phone in invalid {
        let (status, response, _) = call(
            &app,
            &cookies,
            &path,
            Some(&[("csrf_token", &csrf), ("phone", phone)]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }
    let long_email = format!("{}@{}.example", "a".repeat(64), ["ü"; 25].join("."));
    for address in [
        long_email.as_str(),
        "member@[::1]",
        "member..other@example.test",
    ] {
        let (status, response, _) = call(
            &app,
            &cookies,
            &path,
            Some(&[("csrf_token", &csrf), ("email", address)]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"], "email_invalid");
    }

    let (status, response, _) = call(
        &app,
        &cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("phone", canonical),
            ("email", email),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");

    let db = &f.state.db;
    let user = user_center::db::entity::users::Entity::find_by_id(f.user)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.phone.as_deref(), Some(canonical));
    assert_eq!(user.email.as_deref(), Some("member@xn--bcher-kva.example"));

    let provider = user_center::db::helper::identity_provider::find_local_provider(db)
        .await
        .unwrap();
    let password = "WorkflowPassword!123";
    PasswordIdentityService::create(
        db,
        f.user,
        provider.id,
        user.username,
        password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let login = LoginService::new(db, &f.state.cache);
    // Keep repeated login tests out of the shared unknown-IP rate limit.
    let source = std::net::IpAddr::V6(std::net::Ipv6Addr::from(f.user.as_u128().rotate_left(64)));
    for identifier in invalid.into_iter().chain([canonical]) {
        let result = login
            .password_login(
                &f.state.session_service(),
                Some(source.into()),
                "phone",
                identifier,
                password,
                Some(f.user),
            )
            .await;
        assert_eq!(result.is_ok(), identifier == canonical);
    }
    let result = login
        .password_login(
            &f.state.session_service(),
            Some(source.into()),
            "email",
            email_login,
            password,
            Some(f.user),
        )
        .await;
    assert!(
        result.is_ok(),
        "login should accept the Unicode email domain"
    );
    let upstream = SocialUserInfo {
        authenticated_at: None,
        sub: "external-subject".into(),
        email: Some(email_login.into()),
        email_verified: true,
        name: None,
        avatar_url: None,
        profile_extra: json!({}),
    };
    assert!(matches!(
        f.state.social_service().find_social_link_user(&upstream).await,
        Ok(Some(user)) if user.id == f.user
    ));
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let response = post_form(
        &app,
        &cookies,
        "/account/profile/change-email",
        &[("csrf_token", &csrf), ("value", email_login)],
    )
    .await;
    assert_eq!(response["error"], "same_email");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn contact_mutations_revalidate_the_authenticated_session() {
    use user_center::service::accounts::contact::{
        ContactChannel, ContactError, ContactVerificationService,
    };

    let f = Fixture::new().await;
    let (cookies, csrf, id, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let contacts = ContactVerificationService::new(&f.state);
    let (code, nonce) = contacts
        .create_contact_request(
            &session,
            ContactChannel::Email,
            Some("verified-new@example.test".into()),
            None,
        )
        .await
        .ok()
        .unwrap();
    let stored = contacts
        .load_pending_request(f.user, &nonce)
        .await
        .ok()
        .unwrap()
        .unwrap();
    assert_ne!(
        stored.verification_code_hash,
        pero_utils::crypto::sha256_hex(&code)
    );
    f.sql(
        "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE id=$1",
        vec![id.into()],
    )
    .await;
    let app = f.router();
    let verification_path = format!("/account/profile/verify-contact?nonce={nonce}");
    let form = [
        ("csrf_token", csrf.as_str()),
        ("nonce", &nonce),
        ("code", &code),
    ];
    let verification_requests = [
        (verification_path.as_str(), None),
        ("/account/profile/verify-contact", Some(form.as_slice())),
    ];
    for challenge in ["/account/reauth", "/sso/mfa"] {
        if challenge == "/sso/mfa" {
            f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![f.user.into()]).await;
            f.sql(
                "UPDATE sso_sessions SET mfa_required=true WHERE id=$1",
                vec![id.into()],
            )
            .await;
        }
        for (path, form) in verification_requests {
            let (_, response, _) = call(&app, &cookies, path, form).await;
            let redirect = url::Url::parse(&format!(
                "http://pero.local{}",
                response["redirect"].as_str().unwrap()
            ))
            .unwrap();
            assert_eq!(redirect.path(), challenge);
            assert!(
                redirect
                    .query_pairs()
                    .any(|(key, value)| key == "redirect" && value == verification_path)
            );
        }
    }
    let attempts = pero_cache_redis::rate_limit_key::rl_verify_attempt
        .key(&f.user.to_string(), &nonce)
        .unwrap();
    assert_eq!(f.state.cache.get::<u64>(attempts).await.unwrap(), None);
    f.sql(
        "UPDATE sso_sessions SET mfa_required=false WHERE id=$1",
        vec![id.into()],
    )
    .await;
    f.sql("DELETE FROM user_mfa WHERE user_id=$1", vec![f.user.into()])
        .await;
    assert!(matches!(
        contacts
            .create_contact_request(
                &session,
                ContactChannel::Phone,
                Some("+15557654321".into()),
                None
            )
            .await,
        Err(ContactError::ReauthenticationRequired)
    ));
    f.sql(
        "UPDATE users SET phone='+15557654321' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let (phone_code, phone_nonce) = contacts
        .create_contact_request(&session, ContactChannel::Phone, None, None)
        .await
        .ok()
        .unwrap();
    assert!(
        contacts
            .verify_contact(&session, &phone_nonce, &phone_code)
            .await
            .is_ok()
    );
    // Model a request that passed HTTP authentication before another request revoked it.
    f.state
        .session_service()
        .revoke_login_state(session.id, "user_revoked")
        .await
        .unwrap();
    assert!(matches!(
        contacts.verify_contact(&session, &nonce, &code).await,
        Err(ContactError::Unauthorized)
    ));
    assert!(matches!(
        contacts.cancel_contact(&session, &nonce).await,
        Err(ContactError::Unauthorized)
    ));
    assert!(matches!(
        contacts
            .create_contact_request(
                &session,
                ContactChannel::Phone,
                Some("+15557654321".into()),
                Some("https://issuer.example.test"),
            )
            .await,
        Err(ContactError::Unauthorized)
    ));
    let row = f.row("SELECT email::text,(SELECT count(*) FROM contact_change_requests WHERE user_id=$1) AS requests,(SELECT count(*) FROM notification_outbox WHERE kind='verify_contact') AS queued FROM users WHERE id=$1",
        [f.user.into()]).await;
    assert_eq!(
        row.try_get::<String>("", "email").unwrap(),
        "member@example.test"
    );
    assert_eq!(row.try_get::<i64>("", "requests").unwrap(), 2);
    assert_eq!(row.try_get::<i64>("", "queued").unwrap(), 0);
    let (_, _, _, raw) = f.login(f.user).await;
    let fresh = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    assert!(contacts.verify_contact(&fresh, &nonce, &code).await.is_ok());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn delegated_user_invitations_follow_current_permissions() {
    use user_center::service::admission::enrollment::{
        self, InvitationDelivery::*, InvitationTarget::*,
    };

    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![actor.session.user_id.into()],
    )
    .await;
    f.sql("INSERT INTO admin_permissions(user_id,permission) VALUES($1,'users.read'),($1,'users.create')", vec![actor.session.user_id.into()]).await;

    // UsersCreate permits email delivery for platform invitations only.
    let address = format!("delegated-{}@example.test", Uuid::now_v7().simple());
    for (address, target, exception, reason, delivery) in [
        (address.as_str(), App(f.app), false, "", Email),
        (address.as_str(), Group(Uuid::now_v7()), false, "", Email),
        (address.as_str(), Platform, true, "exception", Email),
        (address.as_str(), Platform, false, "", Manual),
        ("", Platform, false, "", AccountLink),
    ] {
        assert!(matches!(
            enrollment::invite(
                &f.state, address, target, &actor, exception, reason, delivery
            )
            .await,
            Err(user_center::service::ManagementError::Invalid("forbidden"))
        ));
    }
    for complete in [true, false] {
        let address = format!("delegated-{}@example.test", Uuid::now_v7().simple());
        if complete {
            let mut without_delivery = f.state.clone();
            std::sync::Arc::make_mut(&mut without_delivery.config).notification =
                Default::default();
            for _ in 0..3 {
                assert!(matches!(
                    enrollment::invite(
                        &without_delivery,
                        &address,
                        Platform,
                        &actor,
                        false,
                        "",
                        Email
                    )
                    .await,
                    Err(user_center::service::ManagementError::Invalid(
                        "notification_disabled"
                    ))
                ));
            }
            assert!(matches!(
                enrollment::start_from_request(&without_delivery, &address, false, None, None)
                    .await,
                Err(user_center::service::ManagementError::Invalid(
                    "notification_disabled"
                ))
            ));
            f.sql("UPDATE registration_policies SET mode='closed'", vec![])
                .await;
            assert!(matches!(
                enrollment::start_from_request(&f.state, &address, false, None, None).await,
                Err(user_center::service::ManagementError::Invalid(
                    "registration_closed"
                ))
            ));
            f.sql(
                "UPDATE registration_policies SET mode='self_service'",
                vec![],
            )
            .await;
            for _ in 0..3 {
                enrollment::start_from_request(&f.state, &address, false, None, None)
                    .await
                    .unwrap();
            }
            assert!(matches!(
                enrollment::start_from_request(&f.state, &address, false, None, None).await,
                Err(user_center::service::ManagementError::Invalid(
                    "rate_limited"
                ))
            ));
        }
        enrollment::invite(&f.state, &address, Platform, &actor, false, "", Email)
            .await
            .unwrap();
        if complete {
            for _ in 0..3 {
                assert!(matches!(
                    enrollment::invite(&f.state, &address, Platform, &actor, false, "", Email)
                        .await,
                    Err(user_center::service::ManagementError::Invalid(
                        "enrollment_invitation_exists"
                    ))
                ));
            }
        }
        let row = f.row("SELECT pgp_sym_decrypt(n.payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox n JOIN enrollments e ON e.id=n.enrollment_id WHERE e.invitation AND e.email=$1",
            [address.clone().into()]).await;
        let payload: Value =
            serde_json::from_str(&row.try_get::<String>("", "payload").unwrap()).unwrap();
        let token =
            database::link_token(&url::Url::parse(payload["link"].as_str().unwrap()).unwrap())
                .to_owned();
        enrollment::verify(&f.state, &token).await.unwrap();
        if complete {
            enrollment::finalize(
                &f.state,
                &token,
                enrollment::FinalizeInput {
                    username: "delegated_invitee",
                    password: "ValidPass123!",
                    ..Default::default()
                },
                None,
                None,
            )
            .await
            .unwrap();
        } else {
            f.sql(
                "DELETE FROM admin_permissions WHERE user_id=$1 AND permission='users.create'",
                vec![actor.session.user_id.into()],
            )
            .await;
            assert!(
                enrollment::finalize(
                    &f.state,
                    &token,
                    enrollment::FinalizeInput {
                        username: "revoked_invitee",
                        password: "ValidPass123!",
                        ..Default::default()
                    },
                    None,
                    None
                )
                .await
                .is_err()
            );
        }
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn administrator_authorization_does_not_block_own_token_issuance() {
    use sea_orm::TransactionTrait;
    use user_center::service::{administration::permissions, admission::access::lock_grant_access};

    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![actor.session.user_id.into(), f.app.into()],
    )
    .await;
    let management = f.state.db.begin().await.unwrap();
    permissions::authorize(&management, &actor).await.unwrap();
    let issuance = f.state.db.begin().await.unwrap();
    // Issuance takes app/access locks before reading the user. An exclusive
    // actor lock would block it here while a management mutation waits for app/access.
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        lock_grant_access(&issuance, actor.session.user_id, f.app),
    )
    .await;
    management.rollback().await.unwrap();
    issuance.rollback().await.unwrap();
    f.cleanup().await;
    assert!(
        result
            .expect("actor authorization blocked token issuance")
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_invitation_targets_an_existing_account_and_accepts_once() {
    use user_center::service::organizations::tenant;

    let f = Fixture::new().await;
    let organization = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Invite Org','invite-org')",
        vec![organization.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![organization.into(), f.user.into()],
    )
    .await;
    let (_, _, session_id, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let account = tenant::Actor::Account(&session, &f.state.config.sso);
    f.sql(
        "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE id=$1",
        vec![session_id.into()],
    )
    .await;
    assert!(matches!(
        tenant::rename(&f.state.db, account, organization, "Denied").await,
        Err(user_center::service::ManagementError::Invalid(
            "reauth_required"
        ))
    ));
    f.state
        .session_service()
        .revoke_login_state(session_id, "user_revoked")
        .await
        .unwrap();
    assert!(matches!(
        tenant::rename(&f.state.db, account, organization, "Denied").await,
        Err(user_center::service::ManagementError::Invalid(
            "unauthorized"
        ))
    ));
    assert_eq!(
        tenant::get(&f.state.db, f.user, organization)
            .await
            .unwrap()
            .name,
        "Invite Org"
    );
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://client.example.test/login',
         scopes=ARRAY['openid','tenant.manage']::text[] WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    f.sql(
        "UPDATE apps SET tenant_mode='both' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let email = format!("invite-{}@example.test", organization.simple());
    let session = database::account_session(&f.state, f.user).await;
    let account = tenant::Actor::Account(&session, &f.state.config.sso);
    let recipient = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username,email,email_verified_at,phone,phone_verified_at)
         VALUES($1,'invitee',$2,now(),'+8613800000000',now())",
        vec![recipient.into(), email.clone().into()],
    )
    .await;
    let token = f
        .token_for_workspace(
            session.id,
            &f.client.to_string(),
            Some(organization),
            "tenant.manage",
        )
        .await;
    let router = f.router();
    let invite = async |body: Value| {
        router
            .clone()
            .oneshot(
                Request::post(format!("/api/tenants/{organization}/invitations"))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    };
    assert_eq!(
        invite(json!({"username":"invitee","role":"admin"})).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        invite(json!({"user_id":recipient,"role":"admin"})).await,
        StatusCode::OK
    );
    let invitation = f.row("SELECT n.id, pgp_sym_decrypt(n.payload_enc,current_setting('app.encrypt_key')) AS payload
         FROM tenant_invitations i JOIN notification_outbox n ON n.id=i.notification_id WHERE i.tenant_id=$1",
        [organization.into()]).await;
    let notification: Uuid = invitation.try_get("", "id").unwrap();
    let payload: Value =
        serde_json::from_str(&invitation.try_get::<String>("", "payload").unwrap()).unwrap();
    assert_eq!(payload["to"], email);
    let link = url::Url::parse(payload["link"].as_str().unwrap()).unwrap();
    let token = database::link_token(&link).to_owned();
    let (_, opened, headers) = call(&router, "", &link[url::Position::BeforePath..], None).await;
    assert_eq!(opened["redirect"], "/sso/register");
    let invitation_cookie = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .find(|value| value.starts_with("pero_tenant_invitation="))
        .unwrap();
    let view = get_json(&router, invitation_cookie, "/sso/register").await;
    assert!(view["data"]["tenant_role"].is_null());
    let (cookies, csrf, _, _) = f.login(recipient).await;
    let view = get_json(
        &router,
        &format!("{cookies}; {invitation_cookie}"),
        "/sso/register",
    )
    .await;
    assert_eq!(view["data"]["tenant_role"], "admin");
    assert!(view["data"]["expires_at"].is_string());
    assert!(
        tenant::finalize_invitation(&f.state, &token, &session)
            .await
            .is_err()
    );
    f.sql(
        "UPDATE users SET email=NULL,email_verified_at=NULL WHERE id=$1",
        vec![recipient.into()],
    )
    .await;
    // A queued link must not be sent to the old address. An already delivered
    // link still requires the original account, regardless of its new contacts.
    let delivery = f
        .row(
            "SELECT status FROM notification_deliveries WHERE id=$1",
            [notification.into()],
        )
        .await;
    assert_eq!(
        delivery.try_get::<String>("", "status").unwrap(),
        "cancelled"
    );
    let member = database::account_session(&f.state, recipient).await;
    let result = tenant::finalize_invitation(&f.state, &token, &member)
        .await
        .unwrap();
    assert_eq!(result.user_id, recipient);
    assert_eq!(result.client_id, Some(f.client));
    assert_eq!(result.tenant_id, Some(organization));
    assert!(result.identity.is_none());
    let browser = format!("{cookies}; {invitation_cookie}");
    let resume = async |action: &str| {
        let view = get_json(&router, &browser, "/sso/register").await;
        post_form(
            &router,
            &browser,
            "/sso/register",
            &[
                ("csrf_token", &csrf),
                ("action", action),
                ("flow", view["data"]["flow"].as_str().unwrap()),
            ],
        )
        .await
    };
    assert_eq!(
        resume("continue").await["redirect"],
        format!("https://client.example.test/login?tenant_id={organization}")
    );
    assert_eq!(resume("reset").await["redirect"], "/account/applications");
    assert_eq!(
        tenant::get(&f.state.db, recipient, organization)
            .await
            .unwrap()
            .role,
        "admin"
    );
    let org_admin = tenant::Actor::Account(&member, &f.state.config.sso);
    assert!(matches!(
        tenant::invite(&f.state, org_admin, organization, f.admin, "admin").await,
        Err(user_center::service::ManagementError::Invalid("forbidden"))
    ));
    assert!(
        f.state
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT 1 FROM notification_outbox WHERE id=$1",
                [notification.into()],
            ))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tenant::finalize_invitation(&f.state, &token, &member)
            .await
            .is_err()
    );
    assert!(matches!(
        tenant::invite(&f.state, account, organization, recipient, "member").await,
        Err(user_center::service::ManagementError::Invalid(
            "tenant_already_member"
        ))
    ));
    tenant::update_member(&f.state.db, account, organization, recipient, "remove")
        .await
        .unwrap();
    assert_eq!(
        resume("continue").await["redirect"],
        "/account/applications"
    );
    let history = get_json(&router, &browser, "/sso/register").await;
    assert_eq!(history["data"]["tenant_name"], "");
    assert!(history["data"]["app"].is_null());
    tenant::invite(&f.state, account, organization, recipient, "member")
        .await
        .unwrap();
    let delivery = f.row("SELECT d.channel FROM tenant_invitations i JOIN notification_deliveries d ON d.id=i.notification_id
         WHERE i.invitee_id=$1 AND i.status='pending'",
        [recipient.into()]).await;
    assert_eq!(delivery.try_get::<String>("", "channel").unwrap(), "phone");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn tenant_invitation_without_delivery_is_accepted_from_the_inbox() {
    let mut f = Fixture::new().await;
    std::sync::Arc::make_mut(&mut f.state.config).notification = Default::default();
    let tenant = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','No mail','no-mail')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![tenant.into(), f.admin.into()],
    )
    .await;
    f.sql(
        "UPDATE users SET email=NULL,email_verified_at=NULL WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let (owner, csrf, _, _) = f.login(f.admin).await;
    let (member, member_csrf, _, _) = f.login(f.user).await;
    let router = f.router();
    let search = format!("/account/tenants/{tenant}/invitees");
    let found = post_form(
        &router,
        &owner,
        &search,
        &[("csrf_token", &csrf), ("q", "WORK")],
    )
    .await;
    assert_eq!(
        found["data"]["users"],
        json!([{"id":f.user,"username":"workflow_user"}])
    );
    let denied = post_form(
        &router,
        &member,
        &search,
        &[("csrf_token", &member_csrf), ("q", "WORK")],
    )
    .await;
    assert_eq!(denied["error"], "not_found");
    // The selected account keeps its invitation even if its old name is reused.
    f.sql(
        "UPDATE users SET username='renamed_user' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let disabled = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username,status) VALUES($1,'workflow_user','active'),($2,'unavailable','disabled')",
        vec![Uuid::now_v7().into(), disabled.into()],
    )
    .await;
    let send = async |id: Uuid| {
        post_form(
            &router,
            &owner,
            &format!("/account/tenants/{tenant}/invitations"),
            &[
                ("csrf_token", &csrf),
                ("user_id", &id.to_string()),
                ("role", "member"),
            ],
        )
        .await
    };
    for id in [Uuid::now_v7(), disabled] {
        assert_eq!(send(id).await["error"], "tenant_invitee_unavailable");
    }
    let sent = send(f.user).await;
    assert_eq!(sent["code"], 0, "{sent}");
    let page = get_json(&router, &member, "/account/requests").await;
    let id = page["data"]["invitations"][0]["id"].as_str().unwrap();
    let queued = f
        .row(
            "SELECT notification_id IS NOT NULL OR token_hash IS NOT NULL AS queued
         FROM tenant_invitations WHERE invitee_id=$1",
            [f.user.into()],
        )
        .await;
    assert!(!queued.try_get::<bool>("", "queued").unwrap());
    let path = format!("/account/invitations/{id}/accept");
    let denied = post_form(&router, &owner, &path, &[("csrf_token", &csrf)]).await;
    assert_eq!(denied["error"], "invalid_invitation");
    // Expiry falls between the start of the locking query and acquiring the row.
    use sea_orm::TransactionTrait;
    let change = f.state.db.begin().await.unwrap();
    let invitation = Uuid::parse_str(id).unwrap();
    let blocker = database::row(
        &change,
        "SELECT pg_backend_pid() AS pid FROM tenant_invitations WHERE id=$1 FOR UPDATE",
        [invitation.into()],
    )
    .await
    .try_get("", "pid")
    .unwrap();
    let fields = [("csrf_token", member_csrf.as_str())];
    let (expired, ()) = tokio::join!(post_form(&router, &member, &path, &fields), async {
        database::wait_for_lock(&f.state.db, blocker).await;
        database::sql(
            &change,
            "UPDATE tenant_invitations SET expires_at=clock_timestamp() WHERE id=$1",
            [invitation.into()],
        )
        .await;
        change.commit().await.unwrap();
    });
    assert_eq!(expired["error"], "invalid_invitation", "{expired}");
    assert_eq!(send(f.user).await["code"], 0);
    let page = get_json(&router, &member, "/account/requests").await;
    assert_eq!(page["data"]["invitations"][1]["status"], "expired");
    let id = page["data"]["invitations"][0]["id"].as_str().unwrap();
    let path = format!("/account/invitations/{id}/accept");
    let accepted = post_form(&router, &member, &path, &[("csrf_token", &member_csrf)]).await;
    assert_eq!(accepted["code"], 0, "{accepted}");
    let repeated = post_form(&router, &member, &path, &[("csrf_token", &member_csrf)]).await;
    assert_eq!(repeated["error"], "invalid_invitation");
    let page = get_json(&router, &member, "/account/requests").await;
    assert_eq!(page["data"]["invitations"][0]["status"], "accepted");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn delegated_member_roster_retains_rows_beyond_the_first_page() {
    use user_center::service::{
        ManagementError,
        oauth2::token_status,
        organizations::{tenant, tenant_context},
    };

    let f = Fixture::new().await;
    let organization = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Roster Org','roster-org')",
        vec![organization.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![organization.into(), f.user.into()],
    )
    .await;
    f.sql(
        "WITH added AS (INSERT INTO users(username) SELECT 'roster_member_'||n FROM generate_series(1,20) n RETURNING id) INSERT INTO tenant_members(tenant_id,user_id,role) SELECT $1,id,'member' FROM added",
        vec![organization.into()],
    )
    .await;
    f.sql(
        "UPDATE apps SET tenant_mode='both' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "UPDATE oauth_clients SET scopes=ARRAY['openid','tenant.manage']::text[] WHERE id=$1",
        vec![f.client.into()],
    )
    .await;

    let (_, _, sid, _) = f.login(f.user).await;
    let token = f
        .token_for_workspace(
            sid,
            &f.client.to_string(),
            Some(organization),
            "tenant.manage",
        )
        .await;
    let app = f.router();
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/api/tenants/{organization}/members"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    let roster: Value = serde_json::from_slice(&body).unwrap();
    let rows = roster["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 20);
    assert_eq!(roster["total"], 21);
    assert_eq!(roster["total_pages"], 2);
    assert_eq!(rows[0]["user_id"], f.user.to_string());

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/api/tenants/{organization}/members?member_page=2"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let page: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["page"], 2);
    let last = page["rows"].as_array().unwrap();
    assert_eq!(last.len(), 1);
    assert!(!rows.iter().any(|row| row["user_id"] == last[0]["user_id"]));
    let updated = app
        .oneshot(
            Request::post(format!("/api/tenants/{organization}/rename"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Renamed Org"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);

    // Simulate a request that passed HTTP authentication before its credential was revoked.
    let access = token_status::active_access(&f.state, &token)
        .await
        .unwrap()
        .unwrap();
    f.state
        .session_service()
        .revoke_login_state(sid, "user_revoked")
        .await
        .unwrap();
    let actor = tenant::Actor::Delegated(&access, &f.state.config.sso);
    assert!(matches!(
        tenant::rename(&f.state.db, actor, organization, "Denied").await,
        Err(ManagementError::Invalid("unauthorized"))
    ));

    let session = database::account_session(&f.state, f.user).await;
    let personal = tenant_context::choices(&f.state.db, f.user, f.app)
        .await
        .unwrap()
        .into_iter()
        .find(|workspace| workspace.kind == "personal")
        .unwrap();
    let personal_token = f
        .token_for_workspace(
            session.id,
            &f.client.to_string(),
            Some(personal.id),
            "tenant.manage",
        )
        .await;
    let personal_access = token_status::active_access(&f.state, &personal_token)
        .await
        .unwrap()
        .unwrap();
    let personal_actor = tenant::Actor::Delegated(&personal_access, &f.state.config.sso);
    assert!(matches!(
        tenant::rename(&f.state.db, personal_actor, organization, "Denied").await,
        Err(ManagementError::Invalid("forbidden"))
    ));
    let owner = tenant::Actor::Account(&session, &f.state.config.sso);
    tenant::set_status(&f.state.db, owner, organization, "disabled")
        .await
        .unwrap();
    tenant::set_status(&f.state.db, personal_actor, organization, "active")
        .await
        .unwrap();
    let space = tenant::get(&f.state.db, f.user, organization)
        .await
        .unwrap();
    assert_eq!(space.status, "active");
    assert_eq!(space.name, "Renamed Org");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn explicit_app_revocation_prevents_first_organization_auto_admission() {
    use user_center::service::{admission::access, organizations::tenant_context};

    let f = Fixture::new().await;
    let db = &f.state.db;
    let actor = database::management_actor(db).await;
    let tenant = Uuid::now_v7();
    f.sql(
        "UPDATE apps SET tenant_mode='organization',organization_access='open',organization_auto_access=true WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Workflow Org','workflow-org')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    let (_, _, _, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    assert!(
        tenant_context::auto_eligible(db, f.user, f.app)
            .await
            .unwrap()
    );
    assert!(
        access::active_app_access(db, f.user, f.app)
            .await
            .unwrap()
            .is_none()
    );

    f.sql(
        "UPDATE registration_policies SET emergency_stop=true WHERE app_id IS NULL",
        vec![],
    )
    .await;
    assert!(
        !access::ensure_oauth_app_access(db, &session, f.app, tenant, 3600)
            .await
            .unwrap()
    );
    f.sql(
        "UPDATE registration_policies SET emergency_stop=false WHERE app_id IS NULL",
        vec![],
    )
    .await;
    access::manage_grant(db, &actor, f.user, f.app, "revoke", Default::default())
        .await
        .unwrap();
    assert!(
        !access::ensure_oauth_app_access(db, &session, f.app, tenant, 3600)
            .await
            .unwrap()
    );

    assert!(access::grant_app(db, &actor, f.user, f.app).await.is_err());
    access::manage_grant(
        db,
        &actor,
        f.user,
        f.app,
        "restore",
        access::Change {
            revision: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        access::ensure_oauth_app_access(db, &session, f.app, tenant, 3600)
            .await
            .unwrap()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_auto_admission_changes_resync_account_projection() {
    let f = Fixture::new().await;
    let tenant = Uuid::now_v7();
    f.sql(
        "UPDATE apps SET tenant_mode='organization',organization_access='restricted',organization_auto_access=true WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Sync Org','sync-org')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES($1,$2)",
        vec![tenant.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,admission_origin,direct_source,organization_activated) VALUES($1,$2,'organization',NULL,true)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "UPDATE oauth_clients SET account_sync_enabled=true,account_sync_uri='https://rp.example.test/sync' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    // A member outside the application's history changes the tenant directory
    // count. Refresh it without disclosing that member's identity.
    for sql in [
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'member')",
        "UPDATE tenant_members SET status='removed' WHERE tenant_id=$1 AND user_id=$2",
    ] {
        f.sql("DELETE FROM account_sync_deliveries", vec![]).await;
        f.sql(sql, vec![tenant.into(), f.admin.into()]).await;
        let recipients = f.state.db.query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT user_id FROM account_sync_deliveries WHERE client_id=$1 AND tenant_id=$2 AND kind='tenant.membership.changed'",
            [f.client.into(), tenant.into()],
        )).await.unwrap();
        assert_eq!(recipients.len(), 1);
        assert_eq!(
            recipients[0].try_get::<Uuid>("", "user_id").unwrap(),
            f.user
        );
    }
    let (_, _, _, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    for (sql, values, active) in [
        (
            "UPDATE tenant_members SET status='removed',auth_version=auth_version+1 WHERE tenant_id=$1 AND user_id=$2",
            vec![tenant.into(), f.user.into()],
            false,
        ),
        (
            "UPDATE tenant_members SET status='active',auth_version=auth_version+1 WHERE tenant_id=$1 AND user_id=$2",
            vec![tenant.into(), f.user.into()],
            true,
        ),
        (
            "UPDATE tenants SET status='disabled',auth_version=auth_version+1 WHERE id=$1",
            vec![tenant.into()],
            false,
        ),
        (
            "UPDATE tenants SET status='active',auth_version=auth_version+1 WHERE id=$1",
            vec![tenant.into()],
            true,
        ),
        (
            "WITH removed AS (DELETE FROM tenant_app_grants WHERE tenant_id=$1 AND app_id=$2 RETURNING tenant_id) UPDATE tenants SET auth_version=auth_version+1 WHERE id IN (SELECT tenant_id FROM removed)",
            vec![tenant.into(), f.app.into()],
            false,
        ),
    ] {
        f.sql(
            "DELETE FROM account_sync_deliveries WHERE client_id=$1",
            vec![f.client.into()],
        )
        .await;
        f.sql(sql, values).await;
        let snapshot =
            user_center::service::messaging::account_sync::snapshot(&f.state.db, f.client, f.user)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(snapshot["active"], active);
        assert_eq!(
            snapshot["membership_status"],
            if active { "active" } else { "disabled" }
        );
        assert_eq!(
            user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
                .await
                .unwrap()
                .is_some(),
            active
        );
        assert_eq!(
            user_center::service::admission::access::lock_grant_access(&f.state.db, f.user, f.app)
                .await
                .unwrap()
                .is_some(),
            active
        );
        assert_eq!(
            user_center::service::admission::access::ensure_oauth_app_access(
                &f.state.db,
                &session,
                f.app,
                tenant,
                3600,
            )
            .await
            .unwrap(),
            active
        );
        let row = f.row("SELECT count(*)::bigint AS count FROM account_sync_deliveries WHERE client_id=$1 AND user_id=$2 AND kind='sync.requested' AND tenant_id IS NULL",
            [f.client.into(), f.user.into()]).await;
        assert_eq!(row.try_get::<i64>("", "count").unwrap(), 1);
    }
    // A previous activation cannot preserve credentials after the last organization loses access.
    f.sql(
        "UPDATE user_app_access SET admission_origin='explicit', direct_source='admin',
            direct_granted_at=now()-interval '1 day', direct_expires_at=now(), explicit_until=now()
         WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    let grant = user_center::db::entity::user_app_access::Entity::find_by_id((f.user, f.app))
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.token_version, 1);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn expired_delivery_jobs_leave_the_queue_without_losing_recent_history() {
    use user_center::db::helper::cleanup::{
        clean_account_sync_deliveries, clean_backchannel_deliveries,
    };

    let f = Fixture::new().await;
    for (table, extra_columns, extra_values) in [
        (
            "backchannel_logout_deliveries",
            "session_id",
            "gen_random_uuid()",
        ),
        ("account_sync_deliveries", "kind", "'sync.requested'"),
    ] {
        f.sql(
            &format!(
                "INSERT INTO {table}(client_id,user_id,endpoint,created_at,expires_at,delivered_at,leased_until,lease_id,{extra_columns})
                 SELECT $1,$2,'https://rp.example.test/events',now()-age,now()+ttl,delivered_at,
                        lease,CASE WHEN lease IS NOT NULL THEN gen_random_uuid() END,{extra_values}
                 FROM (VALUES
                    (interval '1 day',interval '-1 hour',NULL::timestamptz,NULL::timestamptz),
                    (interval '31 days',interval '-30 days',now(),NULL),
                    (interval '1 hour',interval '1 hour',NULL,NULL),
                    (interval '1 day',interval '-1 hour',now(),NULL),
                    (interval '31 days',interval '-1 hour',NULL,now()+interval '1 hour'),
                    (interval '31 days',interval '1 hour',NULL,NULL)
                 ) AS jobs(age,ttl,delivered_at,lease)"
            ),
            vec![f.client.into(), f.user.into()],
        )
        .await;
        if table == "backchannel_logout_deliveries" {
            assert_eq!(clean_backchannel_deliveries(&f.state.db).await.unwrap(), 2);
            assert_eq!(clean_backchannel_deliveries(&f.state.db).await.unwrap(), 0);
        } else {
            assert_eq!(clean_account_sync_deliveries(&f.state.db).await.unwrap(), 2);
            assert_eq!(clean_account_sync_deliveries(&f.state.db).await.unwrap(), 0);
        }
        let row = f.row(format!("SELECT count(*) AS total,
                  count(*) FILTER (WHERE expired_at IS NOT NULL AND delivered_at IS NULL) AS expired,
                  count(*) FILTER (WHERE expired_at IS NULL AND delivered_at IS NULL AND expires_at>now()) AS pending,
                  count(*) FILTER (WHERE expired_at IS NULL AND delivered_at IS NOT NULL) AS delivered,
                  count(*) FILTER (WHERE expired_at IS NULL AND leased_until>now() AND lease_id IS NOT NULL) AS leased
                 FROM {table} WHERE client_id=$1"),
            [f.client.into()]).await;
        assert_eq!(row.try_get::<i64>("", "total").unwrap(), 5);
        assert_eq!(row.try_get::<i64>("", "expired").unwrap(), 1);
        assert_eq!(row.try_get::<i64>("", "pending").unwrap(), 2);
        assert_eq!(row.try_get::<i64>("", "leased").unwrap(), 1);
        assert_eq!(row.try_get::<i64>("", "delivered").unwrap(), 1);
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn expired_security_data_is_cleaned_without_removing_current_records() {
    use user_center::db::helper::cleanup::{
        clean_audit_events, clean_expired_mfa, clean_expired_sso_sessions, clean_login_events,
    };

    let f = Fixture::new().await;
    let db = &f.state.db;
    f.sql(
        "INSERT INTO login_events(user_id,event_type,created_at)
         VALUES($1,'login_success',now()-interval '91 days'),
               ($1,'login_success',now()-interval '89 days')",
        vec![f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO audit_events(actor_id,actor_username,action,target,created_at)
         VALUES($1,'workflow_admin','test','test',now()-interval '366 days'),
               ($1,'workflow_admin','test','test',now()-interval '364 days')",
        vec![f.admin.into()],
    )
    .await;
    assert_eq!(clean_login_events(db, 0).await.unwrap(), 0);
    assert_eq!(clean_audit_events(db, 0).await.unwrap(), 0);
    assert_eq!(clean_login_events(db, 90).await.unwrap(), 1);
    assert_eq!(clean_audit_events(db, 365).await.unwrap(), 1);
    assert_eq!(clean_login_events(db, 90).await.unwrap(), 0);
    assert_eq!(clean_audit_events(db, 365).await.unwrap(), 0);

    f.sql(
        "INSERT INTO sso_sessions(token_hash,user_id,created_at,last_seen_at,expires_at)
         VALUES('absolute',$1,now()-interval '3 hours',now()-interval '10 minutes',now()-interval '5 minutes'),
               ('idle',$1,now()-interval '3 hours',now()-interval '1 hour',now()+interval '1 hour'),
               ('both',$1,now()-interval '3 hours',now()-interval '1 hour',now()-interval '5 minutes'),
               ('current',$1,now()-interval '10 minutes',now(),now()+interval '1 hour')",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(clean_expired_sso_sessions(db, 1800).await.unwrap(), 3);
    assert_eq!(clean_expired_sso_sessions(db, 1800).await.unwrap(), 0);
    let row = database::row(db, "SELECT token_hash FROM sso_sessions", []).await;
    assert_eq!(row.try_get::<String>("", "token_hash").unwrap(), "current");

    f.sql(
        "INSERT INTO user_mfa(user_id,secret_enc,pending_secret_enc,enabled,setup_expires_at,
                              assisted_recovery_hash,assisted_recovery_expires_at)
         VALUES($1,decode('01','hex'),decode('02','hex'),false,now()-interval '1 minute',NULL,NULL),
               ($2,decode('03','hex'),decode('04','hex'),true,now()-interval '1 minute',
                'expired',now()-interval '1 minute')",
        vec![f.user.into(), f.admin.into()],
    )
    .await;
    assert_eq!(clean_expired_mfa(db).await.unwrap(), 3);
    assert_eq!(clean_expired_mfa(db).await.unwrap(), 0);
    let row = database::row(
        db,
        "SELECT count(*) AS total,count(*) FILTER (WHERE enabled AND secret_enc=decode('03','hex')
             AND pending_secret_enc IS NULL AND assisted_recovery_hash IS NULL
             AND assisted_recovery_expires_at IS NULL) AS valid FROM user_mfa",
        [],
    )
    .await;
    assert_eq!(row.try_get::<i64>("", "total").unwrap(), 1);
    assert_eq!(row.try_get::<i64>("", "valid").unwrap(), 1);
    f.cleanup().await;
}

struct Fixture {
    _permit: tokio::sync::SemaphorePermit<'static>,
    database: database::DatabaseFixture,
    guard: pero_db_seaorm::DatabaseGuard,
    state: AppState,
    admin: Uuid,
    user: Uuid,
    app: Uuid,
    client: Uuid,
    secret: String,
}
impl Fixture {
    fn router(&self) -> Router {
        database::browser(&self.state, self.user)
    }

    async fn new() -> Self {
        let permit = TEST_JOBS.acquire().await.unwrap();
        let database = database::DatabaseFixture::new().await;
        let config:AppConfig=serde_json::from_value(json!({
            "database":{"url":database.url,"encrypt_key":"workflow-test-key","min_connections":1,"max_connections":8},
            "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
            "sso":{"cookie_signing_secret":"workflow-test-signing-key-long-enough","cookie_secure":false},
            "oidc":{"issuer":"https://issuer.example.test"},
            "notification":{"endpoint":"https://notifications.example.test","bearer_token":"test-gateway-secret"},
            "password_reset":{"signing_key":"workflow-test-reset-key-long-enough"}
        })).unwrap();
        let (db, guard) = user_center::db::init::init_db(&config).await.unwrap();
        let state = AppState::new(
            config.clone(),
            db,
            pero_cache_redis::RedisCacheStore::from_config(&config.redis).unwrap(),
            pero_http_client_reqwest::ReqwestHttpClient::from_config(&config.http_config).unwrap(),
        );
        let f = Self {
            _permit: permit,
            database,
            guard,
            state,
            admin: Uuid::now_v7(),
            user: Uuid::now_v7(),
            app: Uuid::now_v7(),
            client: Uuid::now_v7(),
            secret: "original-client-secret".into(),
        };
        f.sql("INSERT INTO users(id,username,email,email_verified_at) VALUES($1,'workflow_admin','admin@example.test',now()),($2,'workflow_user','member@example.test',now())",vec![f.admin.into(),f.user.into()]).await;
        f.sql(
            "INSERT INTO apps(id,code,name) VALUES($1,'workflow-app','Before')",
            vec![f.app.into()],
        )
        .await;
        f.sql("INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce) VALUES($1,$2,$3,$4,'confidential',ARRAY['https://client.example.test/callback'],ARRAY['openid']::text[],false)",vec![f.client.into(),f.app.into(),f.client.to_string().into(),format!("sha256:{}", pero_utils::crypto::sha256_hex(&f.secret)).into()]).await;
        let provider = Uuid::now_v7();
        f.sql("INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','https://issuer.example.test')",vec![provider.into()]).await;
        f.sql("INSERT INTO identity_provider_keys(provider_id,kid,public_key_pem,active) VALUES($1,'workflow-key',$2,true)",vec![provider.into(),include_str!("../../../tests/fixtures/rsa-public.pem").into()]).await;
        f.sql(
            "UPDATE registration_policies SET mode='self_service'",
            vec![],
        )
        .await;
        f
    }
    async fn sql(&self, query: &str, values: Vec<sea_orm::Value>) {
        database::sql(&self.state.db, query, values).await;
    }
    async fn row(
        &self,
        query: impl Into<String>,
        values: impl IntoIterator<Item = sea_orm::Value>,
    ) -> sea_orm::QueryResult {
        database::row(&self.state.db, query, values).await
    }
    async fn login(&self, user: Uuid) -> (String, String, Uuid, String) {
        let (raw, id) = self
            .state
            .session_service()
            .create(user, None, None, None, Some("workflow-device".into()))
            .await
            .unwrap();
        let (jar, csrf) = self
            .state
            .web_security()
            .ensure_csrf(CookieJar::new().add(Cookie::new("pero_sso", raw.clone())));
        let cookies = jar
            .iter()
            .map(|c| format!("{}={}", c.name(), c.value()))
            .collect::<Vec<_>>()
            .join("; ");
        (cookies, csrf, id, raw)
    }
    async fn admin_login(&self) -> (String, String) {
        let (cookies, csrf, sid, _) = self.login(self.admin).await;
        self.sql(
            "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin');",
            vec![self.admin.into()],
        )
        .await;
        self.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![self.admin.into()]).await;
        self.sql(
            "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
            vec![sid.into()],
        )
        .await;
        (cookies, csrf)
    }
    async fn token(&self, sid: Uuid) -> String {
        self.token_for(sid, &self.client.to_string()).await
    }
    async fn token_for(&self, sid: Uuid, client_identifier: &str) -> String {
        self.token_for_workspace(sid, client_identifier, None, "openid")
            .await
    }
    async fn token_for_workspace(
        &self,
        sid: Uuid,
        client_identifier: &str,
        workspace: Option<Uuid>,
        scopes: &str,
    ) -> String {
        let tenant = user_center::service::organizations::tenant_context::resolve(
            &self.state.db,
            self.user,
            self.app,
            workspace,
        )
        .await
        .unwrap()
        .expect("user has an eligible workspace");
        let tenant_id = tenant.tenant_id.to_string();
        let client_id = Uuid::parse_str(client_identifier).unwrap();
        let app_id = self
            .row(
                "SELECT app_id FROM oauth_clients WHERE id=$1",
                [client_id.into()],
            )
            .await
            .try_get("", "app_id")
            .unwrap();
        let rp_sid = database::client_session(
            &self.state.db,
            self.user,
            app_id,
            client_id,
            sid,
            Some(tenant.tenant_id),
        )
        .await;
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
            "../../../tests/fixtures/rsa-private.pem"
        ))
        .unwrap();
        pero_utils::oauth::jwt::sign_access_token_with_key(
            &pero_utils::oauth::jwt::AccessTokenParams {
                issued_at: time::OffsetDateTime::now_utc().unix_timestamp(),
                issuer: &self.state.config.oidc.issuer,
                user_id: &self.user.to_string(),
                client_identifier,
                scopes,
                client_version: 0,
                access_version: 0,
                tenant_id: Some(&tenant_id),
                tenant_kind: Some(tenant.tenant_kind),
                tenant_version: Some(tenant.tenant_version),
                tenant_member_version: Some(tenant.tenant_member_version),
                ttl_seconds: 3600,
                session_id: Some(&rp_sid.to_string()),
                kid: Some("workflow-key"),
            },
            &key,
        )
        .unwrap()
    }
    async fn cleanup(self) {
        self.guard.shutdown().await;
        self.database.cleanup().await;
    }
}
async fn get_json(app: &Router, cookies: &str, path: &str) -> Value {
    call(app, cookies, path, None).await.1
}

async fn post_form(app: &Router, cookies: &str, path: &str, fields: &[(&str, &str)]) -> Value {
    call(app, cookies, path, Some(fields)).await.1
}

async fn verify_mfa_and_resume(
    router: &Router,
    cookies: &str,
    csrf: &str,
    secret: &str,
    challenge: &Value,
) -> (String, axum::http::HeaderMap) {
    let form = get_json(router, cookies, challenge["redirect"].as_str().unwrap()).await;
    let resume = form["data"]["redirect"].as_str().unwrap();
    assert!(resume.starts_with("/oauth2/authorize/resume?continuation="));
    let otp = user_center::service::authentication::security::totp(secret, "workflow_user")
        .unwrap()
        .generate_current()
        .to_string();
    let (_, verified, headers) = call(
        router,
        cookies,
        "/sso/mfa",
        Some(&[
            ("csrf_token", csrf),
            ("action", "verify"),
            ("code", &otp),
            ("redirect", resume),
            (
                "mfa_challenge",
                form["data"]["mfa_verification"]["token"].as_str().unwrap(),
            ),
        ]),
    )
    .await;
    assert_eq!(verified["redirect"], resume);
    (resume.to_owned(), headers)
}

async fn call(
    app: &Router,
    cookies: &str,
    path: &str,
    fields: Option<&[(&str, &str)]>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let mut req = if fields.is_some() {
        Request::post(path)
    } else if let Some((page, token)) = path.split_once("#token=") {
        // Match the browser's handling of notification links.
        Request::get(page).header("authorization", format!("Bearer {token}"))
    } else {
        Request::get(path)
    }
    .header("accept", "application/json")
    .header("cookie", cookies);
    let body = if let Some(fields) = fields {
        req = req.header("content-type", "application/x-www-form-urlencoded");
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish()
    } else {
        String::new()
    };
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)
            .unwrap_or_else(|_| panic!("{path}: {}", String::from_utf8_lossy(&body)))
    };
    (status, value, headers)
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_links_create_users_and_grant_only_the_invited_scope() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let app_id = f.app.to_string();
    f.sql(
        "INSERT INTO registration_policies(app_id,mode,domains) VALUES($1,'invite_only',ARRAY['example.test'])",
        vec![f.app.into()],
    )
    .await;

    let app_path = format!("/dashboard/apps/{app_id}");
    let app_page = get_json(&router, &admin, &app_path).await;
    assert_eq!(
        app_page["data"]["invitation_domains"],
        json!(["example.test"])
    );

    let account = [("csrf_token", csrf.as_str()), ("delivery", "account_link")];
    let mut app_fields = account.to_vec();
    app_fields.push(("app", &app_id));
    let denied = post_form(&router, &admin, "/dashboard/invitations", &app_fields).await;
    assert_eq!(denied["error"], "email_domain_not_allowed");
    app_fields.extend([
        ("domain_exception", "true"),
        ("reason", "Temporary account"),
    ]);

    let group = Uuid::now_v7();
    f.sql(
        "WITH g AS (INSERT INTO access_groups(id,code,name,status,created_by)
           VALUES($1,'dev','Engineering','active',$2) RETURNING id)
           INSERT INTO access_group_apps(group_id,app_id,granted_by,expires_at)
           SELECT id,$3,$2,now()+interval '1 day' FROM g",
        vec![group.into(), f.admin.into(), f.app.into()],
    )
    .await;
    let group_path = format!("/dashboard/groups/{group}");
    let group_id = group.to_string();
    let mut group_fields = account.to_vec();
    group_fields.push(("group", &group_id));
    let detail = get_json(&router, &admin, &group_path).await;
    assert_eq!(detail["data"]["invitation_domains"], json!([]));
    for (fields, username) in [
        (account.as_slice(), "platform_invitee"),
        (app_fields.as_slice(), "app_invitee"),
        (group_fields.as_slice(), "group_invitee"),
    ] {
        let app_scoped = fields.iter().any(|(key, _)| *key == "app");
        let group_scoped = fields.iter().any(|(key, _)| *key == "group");
        let (_, invitation, headers) =
            call(&router, &admin, "/dashboard/invitations", Some(fields)).await;
        assert_eq!(invitation["data"]["purpose"], "invitation_activation");
        assert_eq!(headers["cache-control"], "no-store");
        let link = url::Url::parse(invitation["data"]["secret"].as_str().unwrap()).unwrap();
        let entry = &link[url::Position::BeforePath..];
        let (_, opened, headers) = call(&router, "", entry, None).await;
        assert_eq!(opened["redirect"], "/sso/register");
        let flow_cookies = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|header| header.to_str().ok()?.split(';').next())
            .collect::<Vec<_>>()
            .join("; ");
        let page = get_json(&router, &flow_cookies, "/sso/register").await;
        assert_eq!(page["data"]["account_invitation"], true);
        assert_eq!(page["data"]["group_invitation"], group_scoped);
        assert_eq!(page["data"]["status"], "ready");
        assert_eq!(page["data"]["allowed_methods"], json!(["email", "phone"]));
        let csrf = page["data"]["csrf_token"].as_str().unwrap();
        let cookie_name = f.state.web_security().csrf_cookie_name();
        let browser = format!("{flow_cookies}; {cookie_name}={csrf}");
        let mut finalize = vec![
            ("csrf_token", csrf),
            ("flow", page["data"]["flow"].as_str().unwrap()),
            ("action", "finalize"),
            ("username", username),
            ("password", "ValidPass123!"),
        ];
        let contact = app_scoped.then_some(("Invitee@EXAMPLE.TEST", "+8613800000000"));
        if let Some((email, phone)) = contact {
            let mut duplicate = finalize.clone();
            duplicate.push(("email", "MEMBER@EXAMPLE.TEST"));
            let conflict = post_form(&router, &browser, "/sso/register", &duplicate).await;
            assert_eq!(conflict["error"], "contact_taken");
            finalize.extend([("email", email), ("phone", phone)]);
        }
        let completed = post_form(&router, &browser, "/sso/register", &finalize).await;
        assert_eq!(
            completed["redirect"], "/account/applications",
            "registration failed: {}",
            completed["error"]
        );
        let user =
            user_center::db::helper::user::find_by_identifier(&f.state.db, "username", username)
                .await
                .unwrap()
                .unwrap();
        assert!(user.email.is_none() && user.phone.is_none());
        let path = format!("/dashboard/users/{}", user.id);
        let (status, detail, _) = call(&router, &admin, &path, None).await;
        assert_eq!(status, StatusCode::OK);
        let identity = &detail["data"]["identities"][0];
        assert_eq!(identity["provider_code"], "local");
        assert_eq!(identity["kind"], "password");
        let access =
            user_center::service::admission::access::active_app_access(&f.state.db, user.id, f.app)
                .await
                .unwrap();
        assert_eq!(access.is_some(), app_scoped || group_scoped);
        if group_scoped {
            let grant = access.unwrap();
            assert!(grant.direct_source.is_none() && grant.explicit_until.is_some());
            let group = get_json(&router, &admin, &group_path).await;
            assert_eq!(group["data"]["revision"], 1);
            assert_eq!(group["data"]["rows"][0]["id"], user.id.to_string());
            let list = get_json(&router, &admin, "/dashboard/registration?q=Engineering").await;
            assert_eq!(list["data"]["rows"][0]["group_name"], "Engineering");
            let (cookies, _, _, _) = f.login(user.id).await;
            let portal = get_json(&router, &cookies, "/account/requests").await;
            let row = &portal["data"]["progress"]["rows"][0];
            assert_eq!(row["group_invitation"], true);
            assert!(row["group_name"].is_null());
        }
        let replayed = post_form(&router, &browser, "/sso/register", &finalize).await;
        assert_eq!(replayed["data"]["status"], "completed");
        if let Some((_, phone)) = contact {
            let (cookies, csrf, _, _) = f.login(user.id).await;
            let portal = get_json(&router, &cookies, "/account/requests").await;
            let progress = portal["data"]["progress"]["rows"].as_array().unwrap();
            assert_eq!(progress.len(), 1);
            assert_eq!(progress[0]["reason"], "");
            let profile = get_json(&router, &cookies, "/account/profile").await;
            let profile = &profile["data"]["user"];
            for (channel, value) in [("email", "invitee@example.test"), ("phone", phone)] {
                assert_eq!(profile[format!("pending_{channel}_value")], value);
                let nonce = profile[format!("pending_{channel}_nonce")]
                    .as_str()
                    .unwrap();
                let delivery = f.row("SELECT pgp_sym_decrypt(o.payload_enc,current_setting('app.encrypt_key'))::jsonb AS payload
                     FROM notification_outbox o JOIN notification_deliveries d USING(id)
                     WHERE o.user_id=$1 AND o.kind='verify_contact' AND d.channel=$2",
                    [user.id.into(), channel.into()]).await;
                let payload = delivery.try_get::<Value>("", "payload").unwrap();
                assert_eq!(payload["to"], value);
                let code = payload["code"].as_str().unwrap();
                let verified = post_form(
                    &router,
                    &cookies,
                    "/account/profile/verify-contact",
                    &[("csrf_token", &csrf), ("nonce", nonce), ("code", code)],
                )
                .await;
                assert_eq!(verified["code"], 0);
            }
            let user = user_center::db::entity::users::Entity::find_by_id(user.id)
                .one(&f.state.db)
                .await
                .unwrap()
                .unwrap();
            assert!(user.email_verified_at.is_some() && user.phone_verified_at.is_some());
        }
    }
    let address = format!("registered-later-{}@external.test", f.app.simple());
    let invitation = post_form(
        &router,
        &admin,
        "/dashboard/invitations",
        &[
            ("csrf_token", &csrf),
            ("delivery", "manual"),
            ("app", &app_id),
            ("email", &address),
            ("domain_exception", "true"),
            ("reason", "Temporary account"),
        ],
    )
    .await;
    for _ in 0..3 {
        user_center::service::admission::enrollment::start_from_request(
            &f.state, &address, false, None, None,
        )
        .await
        .unwrap();
    }
    let registered_later = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username,email,email_verified_at)
         VALUES($1,'registered_later',$2,now())",
        vec![registered_later.into(), address.into()],
    )
    .await;
    let link = url::Url::parse(invitation["data"]["secret"].as_str().unwrap()).unwrap();
    let token = database::link_token(&link).to_owned();
    let invitation_id = user_center::service::admission::enrollment::verify(&f.state, &token)
        .await
        .unwrap();
    let (account_cookies, account_csrf, _, _) = f.login(registered_later).await;
    let portal = get_json(&router, &account_cookies, "/account/requests").await;
    let rows = portal["data"]["progress"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row["invitation"] == false));
    let (status, continuation, _) = call(
        &router,
        &account_cookies,
        &format!("/account/enrollments/{invitation_id}"),
        Some(&[("csrf_token", &account_csrf), ("action", "continue")]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(continuation["error"], "enrollment_unavailable");
    let entry = &link[url::Position::BeforePath..];
    let (_, _, headers) = call(&router, "", entry, None).await;
    let cookies = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok()?.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let blocked = get_json(&router, &cookies, "/sso/register").await;
    assert_eq!(blocked["data"]["mode"], "closed");
    assert_eq!(blocked["data"]["error"], "enrollment_existing_app_invitee");
    assert_eq!(blocked["data"]["reason"], "");

    f.sql(
        "UPDATE registration_policies SET emergency_stop=true WHERE app_id IS NULL",
        vec![],
    )
    .await;
    for path in [app_path.as_str(), "/dashboard/users/new", &group_path] {
        let page = get_json(&router, &admin, path).await;
        assert_eq!(page["data"].get("invitation_domains"), Some(&Value::Null));
    }
    let policy_page = get_json(
        &router,
        &admin,
        &format!("/dashboard/registration?app={app_id}"),
    )
    .await;
    assert_eq!(policy_page["data"]["can_invite"], false);
    assert_eq!(policy_page["data"]["app_name"], "Before");
    assert!(
        policy_page["data"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["reason"] == "Temporary account")
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn expired_application_registration_returns_to_initiating_client() {
    let f = Fixture::new().await;
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://client.example.test/login' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    let router = f.router();
    let unavailable = get_json(&router, "", "/sso/register?entry=application").await;
    assert_eq!(unavailable["data"]["mode"], "closed");
    assert_eq!(unavailable["data"]["error"], "enrollment_request_expired");
    let uri = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid&prompt=create",
        f.client
    );
    let (status, redirect, headers) = call(&router, "", &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(redirect["redirect"], "/sso/register");
    let context = headers
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .find(|value| value.starts_with("pero_enrollment_request=") && !value.contains("Max-Age=0"))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    // The browser still has the registration context, but its OAuth nonce is gone.
    let (status, redirect, _) = call(&router, context, "/sso/register", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        redirect["redirect"],
        "https://client.example.test/login?enrollment_status=expired"
    );

    let (session, csrf, _, _) = f.login(f.user).await;
    let with_session = |headers: &axum::http::HeaderMap| {
        headers
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .filter(|value| !value.contains("Max-Age=0"))
            .filter_map(|value| value.split(';').next())
            .fold(session.clone(), |cookies, pair| {
                format!("{cookies}; {pair}")
            })
    };
    let first = with_session(&headers);
    let page = get_json(&router, &first, "/sso/register").await;
    let resume = post_form(
        &router,
        &first,
        "/sso/register",
        &[
            ("csrf_token", &csrf),
            ("action", "use_account"),
            ("flow", page["data"]["flow"].as_str().unwrap()),
        ],
    )
    .await;
    let target = resume["redirect"].as_str().unwrap();
    assert!(target.starts_with("/oauth2/authorize/resume?continuation="));

    let (_, _, second_headers) = call(&router, "", &uri, None).await;
    let nonce_from = |headers: &axum::http::HeaderMap| {
        let nonce_name = f.state.cookie_factory().nonce_cookie_name();
        headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok()?.split(';').next())
            .find(|pair| {
                pair.split_once('=')
                    .is_some_and(|(name, _)| name == nonce_name)
            })
            .unwrap()
            .to_owned()
    };
    let first_nonce = nonce_from(&headers);
    let second_nonce = nonce_from(&second_headers);
    let login = get_json(&router, &first_nonce, "/sso/login").await;
    let registration_url = login["data"]["registration_url"].as_str().unwrap();
    let entry = get_json(&router, &first_nonce, registration_url).await;
    assert_eq!(entry["redirect"], "/sso/register");
    let expired = get_json(&router, "", registration_url).await;
    assert_eq!(
        expired["redirect"],
        "https://client.example.test/login?enrollment_status=expired"
    );
    let stale = get_json(&router, &second_nonce, registration_url).await;
    assert_eq!(stale["data"]["error"], "enrollment_flow_changed");

    f.sql(
        "INSERT INTO identity_providers(code,name,kind,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,issuer,jwks_uri,scopes,settings)
         VALUES ('registration-oauth2','OAuth2','oauth2','https://idp.example.test/authorize','https://idp.example.test/token','https://idp.example.test/userinfo','pero',NULL,NULL,ARRAY[]::text[],'{\"allow_registration\":true}'),
                ('registration-oidc','OIDC','oidc','https://idp.example.test/authorize','https://idp.example.test/token','https://idp.example.test/userinfo','pero','https://idp.example.test','https://idp.example.test/jwks',ARRAY['openid'],'{\"allow_registration\":true}')",
        vec![],
    )
    .await;
    let provider_keys = |view: &Value| {
        view["data"]["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|provider| provider["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let (_, redirect, headers) = call(
        &router,
        "",
        &uri.replace("prompt=create", "prompt=login&max_age=60"),
        None,
    )
    .await;
    let fresh_nonce = nonce_from(&headers);
    let login = get_json(
        &router,
        &fresh_nonce,
        redirect["redirect"].as_str().unwrap(),
    )
    .await;
    let (_, entry, headers) = call(
        &router,
        &fresh_nonce,
        login["data"]["registration_url"].as_str().unwrap(),
        None,
    )
    .await;
    let registration_context = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter(|value| !value.contains("Max-Age=0"))
        .filter_map(|value| value.split(';').next())
        .find(|value| value.starts_with("pero_enrollment_request="))
        .unwrap();
    let fresh_browser = format!("{fresh_nonce}; {registration_context}");
    let enrollment = get_json(&router, &fresh_browser, entry["redirect"].as_str().unwrap()).await;
    assert_eq!(provider_keys(&enrollment), ["registration-oidc"]);
    let flow = enrollment["data"]["flow"].as_str().unwrap();
    let existing = get_json(
        &router,
        &fresh_browser,
        &format!("/sso/register/login?redirect=%2Fsso%2Fregister&flow={flow}"),
    )
    .await;
    assert_eq!(provider_keys(&existing), ["registration-oidc"]);
    let social = get_json(
        &router,
        &fresh_browser,
        &format!("/sso/social/registration-oidc/login?redirect=%2Fsso%2Fregister&flow={flow}"),
    )
    .await;
    let upstream = url::Url::parse(social["redirect"].as_str().unwrap())
        .unwrap_or_else(|_| panic!("Expected the OIDC authorization URL, got {social}"));
    assert!(
        upstream
            .query_pairs()
            .any(|(key, value)| key == "max_age" && value == "0")
    );

    let second = with_session(&second_headers);
    let fallback = get_json(&router, &second, target).await;
    assert_eq!(fallback["redirect"], "https://client.example.test/login");
    let stale_flow = page["data"]["flow"].as_str().unwrap();
    let account_login = format!("/sso/register/login?redirect=%2Fsso%2Fregister&flow={stale_flow}");
    let unsigned_browser = format!("{context}; {first_nonce}");
    let login = get_json(&router, &unsigned_browser, &account_login).await;
    assert_eq!(login["data"]["flow"], stale_flow);
    let stale_login = get_json(&router, &second, &account_login).await;
    assert_eq!(
        stale_login["redirect"],
        "/sso/register?error=enrollment_flow_changed"
    );
    let social = get_json(&router, &second, &format!("/sso/social/old-provider/login?redirect=%2Fsso%2Fregister&existing=true&flow={stale_flow}")).await;
    assert_eq!(
        social["redirect"],
        "/sso/register?error=enrollment_flow_changed"
    );
    let page = get_json(&router, &second, "/sso/register").await;
    assert_eq!(page["data"]["app"], f.app.to_string());
    assert!(
        provider_keys(&page)
            .iter()
            .any(|key| key == "registration-oauth2")
    );
    for path in [
        "/sso/register?entry=enrollment#token=invalid",
        "/sso/register?entry=invitation#token=invalid",
    ] {
        let unchanged = get_json(&router, &second, path).await;
        assert_eq!(unchanged["data"]["app"], f.app.to_string());
        assert_eq!(unchanged["data"]["flow"], page["data"]["flow"]);
    }

    let (_, _, headers) = call(&router, "", &format!("{uri}&state=completed"), None).await;
    let token = pero_utils::crypto::generate_token();
    f.sql(
        "INSERT INTO enrollments(id,app_id,client_id,auth_request_id,email,token_hash,status,verified_at,completed_user_id,expires_at)
         SELECT $1,app_id,client_id,id,'member@example.test',$2,'completed',now(),$3,now()+interval '1 hour'
         FROM authorization_requests WHERE client_id=$4 AND client_state='completed'",
        vec![Uuid::now_v7().into(), pero_utils::crypto::sha256_hex(&token).into(), f.user.into(), f.client.into()],
    )
    .await;
    let browser = format!("{}; pero_enrollment={token}", with_session(&headers));
    let completed = get_json(&router, &browser, "/sso/register").await;
    let continued = post_form(
        &router,
        &browser,
        "/sso/register",
        &[
            ("csrf_token", &csrf),
            ("action", "continue"),
            ("flow", completed["data"]["flow"].as_str().unwrap()),
        ],
    )
    .await;
    let continuation = continued["redirect"].as_str().unwrap();
    let (other, _, _, _) = f.login(f.admin).await;
    let nonce = nonce_from(&headers);
    let wrong_account = get_json(&router, &format!("{other}; {nonce}"), continuation).await;
    assert_eq!(
        wrong_account["redirect"],
        "https://client.example.test/login"
    );
    let resumed = get_json(&router, &browser, continuation).await;
    assert!(
        resumed["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/oauth2/authorize/access?token=")
    );

    f.sql(
        "UPDATE oauth_clients SET require_pkce=true WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    let fallback = get_json(&router, &first, target).await;
    assert_eq!(fallback["redirect"], "https://client.example.test/login");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn open_app_access_checks_verified_domains_after_oauth_request_expires() {
    let f = Fixture::new().await;
    f.sql(
        "UPDATE users SET email=NULL,email_verified_at=NULL WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    f.sql(
        "UPDATE registration_policies SET approval_required=false,domains=ARRAY['example.test'] WHERE app_id IS NULL",
        vec![],
    )
    .await;
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://client.example.test/login' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let router = f.router();
    let authorize = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    let denied = get_json(&router, &cookies, &authorize).await;
    let recovery = denied["redirect"].as_str().unwrap();
    let view = get_json(&router, &cookies, recovery).await;
    assert_eq!(view["data"]["can_request"], false);
    assert_eq!(view["data"]["opens_immediately"], true);
    assert_eq!(view["data"]["admission_error"], "verified_email_required");
    let (new_cookies, new_csrf, _, _) = f.login(f.user).await;
    let expired = post_form(
        &router,
        &new_cookies,
        "/oauth2/authorize/access",
        &[
            ("csrf_token", &new_csrf),
            ("token", view["data"]["token"].as_str().unwrap()),
            ("action", "join"),
        ],
    )
    .await;
    assert_eq!(expired["data"]["expired"], true);
    assert_eq!(
        expired["data"]["login_url"],
        "https://client.example.test/login"
    );
    f.sql(
        "DELETE FROM authorization_requests WHERE client_id=$1",
        vec![f.client.into()],
    )
    .await;
    let expired = get_json(&router, &cookies, recovery).await;
    assert_eq!(expired["data"]["expired"], true);
    assert_eq!(
        expired["data"]["login_url"],
        "https://client.example.test/login"
    );

    let portal = format!("/account/applications/{}", f.app);
    let catalogue = get_json(&router, &cookies, "/account/applications").await;
    let application = &catalogue["data"]["rows"][0];
    assert_eq!(application["self_service_open"], false);
    assert_eq!(application["admission_error"], "verified_email_required");
    let left = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "leave")],
    )
    .await;
    assert_eq!(left["code"], 0);
    for (email, verified, error) in [
        ("member@example.test", false, "verified_email_required"),
        ("member@sub.example.test", true, "email_domain_not_allowed"),
    ] {
        f.sql(
            "UPDATE users SET email=$2,email_verified_at=CASE WHEN $3 THEN now() END WHERE id=$1",
            vec![f.user.into(), email.into(), verified.into()],
        )
        .await;
        let (status, blocked, _) = call(
            &router,
            &cookies,
            &portal,
            Some(&[("csrf_token", &csrf), ("action", "join")]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(blocked["error"], error);
    }
    f.sql(
        "UPDATE users SET email='member@EXAMPLE.TEST',email_verified_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let joined = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "join")],
    )
    .await;
    assert_eq!(joined["code"], 0);
    let resumed = get_json(&router, &cookies, &authorize).await;
    assert_eq!(resumed["redirect"], "/sso/consent");
    let row = f
        .row(
            "SELECT (SELECT count(*) FROM notification_outbox) AS notifications,
                    (SELECT count(*) FROM application_access_requests) AS requests",
            [],
        )
        .await;
    assert_eq!(row.try_get::<i64>("", "notifications").unwrap(), 0);
    assert_eq!(row.try_get::<i64>("", "requests").unwrap(), 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_only_apps_reject_self_service_enrollment_from_the_portal() {
    use user_center::service::{ManagementError, admission::enrollment, applications::app};

    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    enrollment::invite(
        &f.state,
        &format!("pending-{}@example.test", f.app),
        enrollment::InvitationTarget::App(f.app),
        &actor,
        false,
        "",
        enrollment::InvitationDelivery::Email,
    )
    .await
    .unwrap();
    app::update(
        &f.state.db,
        &actor,
        f.app,
        app::AppUpdate {
            name: "Before".into(),
            category_id: None,
            portal_revision: 0,
            description: None,
            homepage_url: None,
            logo_url: None,
            tenant_mode: "organization".into(),
            organization_access: "open".into(),
            organization_auto_access: false,
            max_sessions: 1,
        },
        3600,
    )
    .await
    .unwrap();
    let cancelled = f
        .state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM enrollments e JOIN notification_deliveries d ON d.enrollment_id=e.id
         WHERE e.app_id=$1 AND e.status='revoked' AND d.status='cancelled'",
            [f.app.into()],
        ))
        .await
        .unwrap();
    assert!(cancelled.is_some());
    let token = pero_utils::crypto::generate_token();
    f.sql(
        "INSERT INTO enrollments(id,app_id,email,token_hash,status,verified_at,expires_at) VALUES($1,$2,'member@example.test',$3,'ready',now(),now()+interval '1 day')",
        vec![Uuid::now_v7().into(), f.app.into(), pero_utils::crypto::sha256_hex(&token).into()],
    )
    .await;
    let (cookies, csrf, _, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let router = f.router();
    assert!(matches!(
        enrollment::invite(
            &f.state,
            "new-applicant@example.test",
            enrollment::InvitationTarget::App(f.app),
            &actor,
            false,
            "",
            enrollment::InvitationDelivery::Manual,
        )
        .await,
        Err(ManagementError::Invalid("enrollment_unavailable"))
    ));
    let (admin_cookies, _) = f.admin_login().await;
    let (status, view, _) = call(
        &router,
        &admin_cookies,
        &format!("/dashboard/registration?app={}", f.app),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["data"]["can_invite"], false);
    assert_eq!(view["data"]["app_name"], "Before");
    assert_eq!(view["data"]["inherited"], true);
    let (status, joined, _) = call(
        &router,
        &cookies,
        &format!("/account/applications/{}", f.app),
        Some(&[("csrf_token", &csrf), ("action", "join")]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(joined["error"], "registration_closed");
    assert!(matches!(
        enrollment::finalize(
            &f.state,
            &token,
            enrollment::FinalizeInput::default(),
            Some(&session),
            None
        )
        .await,
        Err(ManagementError::Invalid("enrollment_unavailable"))
    ));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn platform_account_approval_applies_with_or_without_an_application_origin() {
    use user_center::service::admission::enrollment;

    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    let platform_token = pero_utils::crypto::generate_token();
    let app_token = pero_utils::crypto::generate_token();
    for (app, token) in [(None, &platform_token), (Some(f.app), &app_token)] {
        f.sql(
            "INSERT INTO enrollments(id,app_id,email,token_hash,status,verified_at,expires_at) VALUES($1,$2,'applicant@example.test',$3,'ready',now(),now()+interval '1 day')",
            vec![Uuid::now_v7().into(), app.into(), pero_utils::crypto::sha256_hex(token).into()],
        )
        .await;
    }

    let mut platform = enrollment::policy(&f.state.db, None).await.unwrap();
    platform.approval_required = true;
    enrollment::save_policy(&f.state, &actor, platform, false)
        .await
        .unwrap();
    assert_eq!(
        enrollment::lookup(&f.state.db, &platform_token)
            .await
            .unwrap()
            .status,
        "pending_approval"
    );
    assert_eq!(
        enrollment::lookup(&f.state.db, &app_token)
            .await
            .unwrap()
            .status,
        "pending_approval"
    );

    let mut app = enrollment::policy(&f.state.db, Some(f.app)).await.unwrap();
    app.app_id = Some(f.app);
    app.approval_required = false;
    enrollment::save_policy(&f.state, &actor, app, false)
        .await
        .unwrap();
    assert_eq!(
        enrollment::lookup(&f.state.db, &app_token)
            .await
            .unwrap()
            .status,
        "pending_approval"
    );
    assert_eq!(
        enrollment::lookup(&f.state.db, &platform_token)
            .await
            .unwrap()
            .status,
        "pending_approval"
    );

    let mut stale = enrollment::policy(&f.state.db, Some(f.app)).await.unwrap();
    enrollment::save_policy(&f.state, &actor, stale.clone(), true)
        .await
        .unwrap();
    let mut inherited = enrollment::policy(&f.state.db, Some(f.app)).await.unwrap();
    inherited.app_id = Some(f.app);
    inherited.domains = vec!["example.test".into()];
    enrollment::save_policy(&f.state, &actor, inherited, false)
        .await
        .unwrap();
    stale.domains.clear();
    assert!(matches!(
        enrollment::save_policy(&f.state, &actor, stale, false).await,
        Err(user_center::service::ManagementError::Invalid(
            "policy_conflict"
        ))
    ));
    let current = enrollment::policy(&f.state.db, Some(f.app)).await.unwrap();
    assert_eq!(current.domains, ["example.test"]);
    enrollment::save_policy(&f.state, &actor, current, true)
        .await
        .unwrap();
    assert_eq!(
        enrollment::lookup(&f.state.db, &app_token)
            .await
            .unwrap()
            .status,
        "pending_approval"
    );

    let existing_token = pero_utils::crypto::generate_token();
    f.sql(
        "INSERT INTO enrollments(id,app_id,client_id,email,token_hash,status,verified_at,expires_at)
         VALUES($1,$2,$3,'member@example.test',$4,'pending_approval',now(),now()+interval '1 day')",
        vec![Uuid::now_v7().into(), f.app.into(), f.client.into(), pero_utils::crypto::sha256_hex(&existing_token).into()],
    )
    .await;
    let (_, _, _, raw) = f.login(f.user).await;
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let result = enrollment::finalize(
        &f.state,
        &existing_token,
        enrollment::FinalizeInput::default(),
        Some(&session),
        None,
    )
    .await
    .unwrap();
    assert_eq!(result.user_id, f.user);
    assert!(result.identity.is_none());
    assert!(
        user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
            .await
            .unwrap()
            .is_none()
    );

    let mut platform = enrollment::policy(&f.state.db, None).await.unwrap();
    platform.approval_required = false;
    enrollment::save_policy(&f.state, &actor, platform, false)
        .await
        .unwrap();
    for token in [&platform_token, &app_token] {
        let row = enrollment::lookup(&f.state.db, token).await.unwrap();
        assert_eq!(row.status, "ready");
        assert!(row.approved_by.is_none());
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn oauth_and_portal_share_domain_checks_and_review() {
    let f = Fixture::new().await;
    let (admin, admin_csrf) = f.admin_login().await;
    let (cookies, csrf, sid, _) = f.login(f.user).await;
    let router = f.router();
    f.sql(
        "UPDATE users SET email=NULL,email_verified_at=NULL WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let app = f.app.to_string();
    let saved = post_form(
        &router,
        &admin,
        "/dashboard/registration",
        &[
            ("csrf_token", &admin_csrf),
            ("app", &app),
            ("mode", "self_service"),
            ("domains", "example.test"),
            ("approval_required", "true"),
            ("version", "1"),
        ],
    )
    .await;
    assert_eq!(saved["code"], 0);
    let authorize = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    let denied = get_json(&router, &cookies, &authorize).await;
    let access = denied["redirect"].as_str().unwrap();
    let view = get_json(&router, &cookies, access).await;
    assert_eq!(view["data"]["can_request"], false);
    let recovery = view["data"]["token"].as_str().unwrap();
    let oauth = "/oauth2/authorize/access";
    let join = [
        ("csrf_token", csrf.as_str()),
        ("action", "join"),
        ("token", recovery),
    ];
    let blocked = post_form(&router, &cookies, oauth, &join).await;
    assert_eq!(blocked["error"], "verified_email_required");
    f.sql(
        "UPDATE users SET email='member@example.test',email_verified_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let view = get_json(&router, &cookies, access).await;
    assert_eq!(view["data"]["can_request"], true);
    let catalogue = get_json(&router, &cookies, "/account/applications").await;
    let application = &catalogue["data"]["rows"][0];
    assert_eq!(application["self_service_open"], true);
    assert_eq!(application["opens_immediately"], false);
    let portal = format!("/account/applications/{app}");
    let members = format!("/dashboard/apps/{app}/members");
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    f.sql(
        "INSERT INTO user_mfa(user_id,secret_enc,enabled)
         VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",
        vec![f.user.into(), secret.into()],
    )
    .await;
    f.sql(
        "UPDATE sso_sessions SET mfa_required=true WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    let challenge = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "join")],
    )
    .await;
    assert_eq!(
        challenge["redirect"],
        "/sso/mfa?redirect=%2Faccount%2Fapplications"
    );
    let (_, challenge, headers) = call(&router, &cookies, oauth, Some(&join)).await;
    assert!(
        challenge["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/sso/mfa?")
    );
    let nonce = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let (resume, headers) =
        verify_mfa_and_resume(&router, &cookies, &csrf, secret, &challenge).await;
    let resume = resume.as_str();
    let session_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let resumed = get_json(&router, &format!("{session_cookie}; {nonce}"), resume).await;
    let view = get_json(
        &router,
        session_cookie,
        resumed["redirect"].as_str().unwrap(),
    )
    .await;
    let recovery = view["data"]["token"].as_str().unwrap();
    let csrf = view["data"]["csrf_token"].as_str().unwrap().to_owned();
    let csrf_cookie = f.state.web_security().csrf_cookie_name();
    let cookies = format!("{session_cookie}; {csrf_cookie}={csrf}");
    assert_eq!(view["data"]["can_request"], true);
    assert!(view["data"]["application"].is_null());
    let pending = post_form(
        &router,
        &cookies,
        oauth,
        &[
            ("csrf_token", &csrf),
            ("action", "join"),
            ("token", recovery),
        ],
    )
    .await;
    assert_eq!(
        pending["data"]["application"]["status"], "pending",
        "{pending}"
    );
    let joined = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "join")],
    )
    .await;
    assert_eq!(joined["code"], 0);
    let queue = get_json(&router, &admin, &members).await;
    let requests = queue["data"]["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 1);
    let first_request = requests[0]["id"].as_str().unwrap();
    assert_eq!(pending["data"]["application"]["id"], first_request);
    let page = get_json(&router, &cookies, "/account/applications").await;
    assert!(
        page["data"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["request_id"] == first_request)
    );
    let withdrawn = post_form(
        &router,
        &cookies,
        &portal,
        &[
            ("csrf_token", &csrf),
            ("action", "withdraw"),
            ("request_id", first_request),
        ],
    )
    .await;
    assert_eq!(withdrawn["code"], 0);
    let reapply = async || {
        post_form(
            &router,
            &cookies,
            &portal,
            &[("csrf_token", &csrf), ("action", "join")],
        )
        .await
    };
    assert_eq!(reapply().await["error"], "rate_limited");
    // Expiry starts the same cooldown whether the background job has run or not.
    f.sql(
        "UPDATE application_access_requests SET status='pending',requested_until=now()",
        vec![],
    )
    .await;
    assert_eq!(reapply().await["error"], "rate_limited");
    f.sql(
        "UPDATE application_access_requests SET requested_until=now()-interval '15 seconds'",
        vec![],
    )
    .await;
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    assert_eq!(reapply().await["code"], 0);
    let stale_withdrawal = post_form(
        &router,
        &cookies,
        oauth,
        &[
            ("csrf_token", &csrf),
            ("action", "withdraw"),
            ("request_id", first_request),
            ("token", recovery),
        ],
    )
    .await;
    assert_eq!(stale_withdrawal["error"], "request_not_pending");
    let stale = post_form(
        &router,
        &admin,
        &members,
        &[
            ("csrf_token", &admin_csrf),
            ("action", "approve"),
            ("request_id", first_request),
        ],
    )
    .await;
    assert_eq!(stale["error"], "request_not_pending");
    let queue = get_json(&router, &admin, &members).await;
    let request_id = queue["data"]["requests"][0]["id"].as_str().unwrap();
    let approve = [
        ("csrf_token", admin_csrf.as_str()),
        ("action", "approve"),
        ("request_id", request_id),
    ];
    f.sql(
        "UPDATE users SET email='member@different.test' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let blocked = post_form(&router, &admin, &members, &approve).await;
    assert_eq!(blocked["error"], "email_domain_not_allowed");
    f.sql(
        "UPDATE users SET email='member@example.test',email_verified_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let approved = post_form(&router, &admin, &members, &approve).await;
    assert_eq!(approved["code"], 0);
    let member_target = format!("{members}/{}", f.user);
    let audit = get_json(
        &router,
        &admin,
        &format!("/dashboard/audit?target={member_target}&outcome=success"),
    )
    .await;
    let events = audit["data"]["rows"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target"], member_target);
    let continued = post_form(
        &router,
        &cookies,
        oauth,
        &[
            ("csrf_token", &csrf),
            ("action", "retry"),
            ("token", recovery),
        ],
    )
    .await;
    assert_eq!(continued["redirect"], "/sso/consent");
    let left = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "leave")],
    )
    .await;
    assert_eq!(left["code"], 0);
    let again = post_form(
        &router,
        &cookies,
        &portal,
        &[("csrf_token", &csrf), ("action", "join")],
    )
    .await;
    assert_eq!(again["error"], "app_access_disabled");
    let invited = post_form(
        &router,
        &admin,
        &members,
        &[
            ("csrf_token", &admin_csrf),
            ("action", "grant"),
            ("username", "workflow_user"),
        ],
    )
    .await;
    assert_eq!(invited["error"], "app_access_disabled");
    let granted = post_form(
        &router,
        &admin,
        &format!("/dashboard/users/{}/grant-app", f.user),
        &[("csrf_token", &admin_csrf), ("app_id", &app)],
    )
    .await;
    assert_eq!(granted["error"], "app_access_disabled");
    let blocked = get_json(&router, &admin, &members).await;
    let restored = post_form(
        &router,
        &admin,
        &members,
        &[
            ("csrf_token", &admin_csrf),
            ("action", "restore"),
            (
                "access_revision",
                &blocked["data"]["rows"][0]["access"]["revision"].to_string(),
            ),
            ("user_id", &f.user.to_string()),
        ],
    )
    .await;
    assert_eq!(restored["code"], 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn applicants_can_track_organization_decisions_and_received_invitations() {
    let f = Fixture::new().await;
    let tenant = Uuid::now_v7();
    let (owner, owner_csrf, _, _) = f.login(f.user).await;
    let (admin, admin_csrf) = f.admin_login().await;
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_access='restricted' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Test Org','test-org')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,expires_at,status)
         VALUES ($1,$2,'member','visible',now()+interval '1 day','pending')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    let router = f.router();
    let account_action = format!("/account/tenants/{tenant}/applications/{}", f.app);
    let admin_action = format!("/dashboard/tenants/{tenant}/applications/{}", f.app);
    let admin_grant = format!("/dashboard/tenants/{tenant}/apps/{}", f.app);

    let admin_detail = format!("/dashboard/tenants/{tenant}");
    let mut current_request = String::new();
    let mut first_request = String::new();
    for (action, app_status, tenant_status, expected) in [
        ("request", "active", "active", "pending"),
        ("request", "active", "active", "pending"),
        ("approve", "disabled", "active", "pending"),
        ("grant", "disabled", "active", "pending"),
        ("reject", "disabled", "active", "rejected"),
        ("request", "active", "active", "pending"),
        ("withdraw", "active", "disabled", "withdrawn"),
        ("request", "active", "active", "pending"),
        ("approve", "active", "active", "approved"),
    ] {
        f.sql(
            "UPDATE apps SET status=$2::common_status WHERE id=$1",
            vec![f.app.into(), app_status.into()],
        )
        .await;
        f.sql(
            "UPDATE tenants SET status=$2 WHERE id=$1",
            vec![tenant.into(), tenant_status.into()],
        )
        .await;
        let (cookies, path, csrf) = match action {
            "approve" | "reject" => (&admin, &admin_action, &admin_csrf),
            "grant" => (&admin, &admin_grant, &admin_csrf),
            _ => (&owner, &account_action, &owner_csrf),
        };
        let mut form = vec![("csrf_token", csrf.as_str()), ("action", action)];
        if matches!(action, "approve" | "reject" | "withdraw") {
            form.push(("request_id", current_request.as_str()));
        }
        let result = post_form(&router, cookies, path, &form).await;
        if matches!(action, "approve" | "grant") && app_status == "disabled" {
            assert_eq!(result["error"], "invalid_app");
        } else {
            assert_eq!(result["code"], 0, "{action} returned {result}");
        }
        if action == "request" {
            let detail = get_json(&router, &admin, &admin_detail).await;
            let app = detail["data"]["apps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|app| app["id"] == f.app.to_string())
                .unwrap();
            current_request = app["request_id"].as_str().unwrap().to_owned();
            if first_request.is_empty() {
                first_request.clone_from(&current_request);
            } else if first_request != current_request {
                for (cookies, path, csrf, stale_action) in [
                    (&admin, &admin_action, &admin_csrf, "approve"),
                    (&owner, &account_action, &owner_csrf, "withdraw"),
                ] {
                    let stale = post_form(
                        &router,
                        cookies,
                        path,
                        &[
                            ("csrf_token", csrf),
                            ("action", stale_action),
                            ("request_id", &first_request),
                        ],
                    )
                    .await;
                    assert_eq!(stale["error"], "request_not_pending");
                }
            }
        }
        let page = get_json(&router, &owner, "/account/requests").await;
        let rows = page["data"]["applications"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["tenant_id"], tenant.to_string());
        assert_eq!(rows[0]["status"], expected);
        let invites = page["data"]["invitations"].as_array().unwrap();
        assert_eq!(invites.len(), 1);
        let invite_status = if tenant_status == "disabled" {
            "blocked"
        } else {
            "pending"
        };
        assert_eq!(invites[0]["status"], invite_status);
        assert!(invites[0].get("token_hash").is_none());
    }
    assert_ne!(current_request, first_request);
    let requests = f.row("SELECT count(*) AS n FROM audit_events WHERE action='tenant.app.request' AND target=$1",
        [format!("{tenant}/{}", f.app).into()]).await;
    assert_eq!(requests.try_get::<i64>("", "n").unwrap(), 3);
    let other = get_json(&router, &admin, "/account/requests").await;
    assert_eq!(other["data"]["applications"], json!([]));
    assert_eq!(other["data"]["invitations"], json!([]));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn pending_approvals_cover_all_queues_and_respect_admin_scope() {
    let f = Fixture::new().await;
    let (admin, _) = f.admin_login().await;
    let other_app = Uuid::now_v7();
    let applicant = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name,tenant_mode,organization_access)
         VALUES($1,'org-app','Organization app','both','restricted')",
        vec![other_app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO users(id,username) VALUES($1,'applicant')",
        vec![applicant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id)
         VALUES(uuidv7(),$1,$2),(uuidv7(),$3,$2),(uuidv7(),$1,$4)",
        vec![
            applicant.into(),
            f.app.into(),
            f.admin.into(),
            other_app.into(),
        ],
    )
    .await;
    f.sql(
        "INSERT INTO enrollments(id,email,token_hash,status,expires_at) VALUES
         (uuidv7(),'pending@example.test','pending','pending_approval',now()+interval '1 day'),
         (uuidv7(),'expired@example.test','expired','pending_approval',now()-interval '1 day'),
         (uuidv7(),'unverified@example.test','unverified','pending_verification',now()+interval '1 day')",
        vec![],
    ).await;
    let tenant_count = user_center::config::DASHBOARD_PAGE_SIZE + 1;
    f.sql(
        "WITH organizations AS (
             INSERT INTO tenants(kind,name,status)
             SELECT 'organization','Organization ' || n,'disabled' FROM generate_series(1,$3) n
             RETURNING id
         ) INSERT INTO tenant_app_requests(tenant_id,app_id,requested_by,status)
           SELECT id,$1,$2,'pending' FROM organizations",
        vec![
            other_app.into(),
            applicant.into(),
            (tenant_count as i32).into(),
        ],
    )
    .await;
    let router = f.router();
    let endpoint = "/dashboard/pending-approvals";
    let summary = get_json(&router, &admin, endpoint).await;
    assert_eq!(
        summary["data"]["approvals"],
        json!({
            "registrations": 1, "apps": { (f.app.to_string()): 1, (other_app.to_string()): 1 },
            "tenants": tenant_count,
        })
    );
    let tenants = get_json(&router, &admin, "/dashboard/tenants?pending_page=2").await;
    assert_eq!(tenants["data"]["pending_total_pages"], 2);
    assert_eq!(
        tenants["data"]["pending_requests"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        tenants["data"]["pending_requests"][0]["tenant_status"],
        "disabled"
    );

    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'admin')",
        vec![f.user.into()],
    )
    .await;
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)", vec![f.user.into()]).await;
    f.sql(
        "INSERT INTO admin_app_permissions(user_id,app_id,permission) VALUES
         ($1,$2,'apps.read'),($1,$2,'apps.members.read'),($1,$2,'apps.members.manage'),
         ($1,$3,'apps.read'),($1,$3,'apps.members.read')",
        vec![f.user.into(), f.app.into(), other_app.into()],
    )
    .await;
    let (delegated, _, sid, _) = f.login(f.user).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_verified_at=now(),last_seen_at=now()-interval '1 minute' WHERE id=$1",
        vec![sid.into()],
    ).await;
    let summary = get_json(&router, &delegated, endpoint).await;
    assert_eq!(
        summary["data"]["approvals"],
        json!({
            "registrations": 0, "apps": { (f.app.to_string()): 1 }, "tenants": 0,
        })
    );
    let session = user_center::db::entity::sso_sessions::Entity::find_by_id(sid)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert!(session.last_seen_at < time::OffsetDateTime::now_utc() - time::Duration::seconds(30));

    let overview = get_json(&router, &delegated, "/dashboard").await;
    assert_eq!(overview["view"], "DashboardOverviewView");
    assert!(overview["data"]["activity"].is_null());
    assert!(overview["data"]["active_users"].is_null());
    assert_eq!(overview["data"]["approvals"], summary["data"]["approvals"]);
    let layout = &overview["data"]["layout"];
    assert_eq!(
        summary["data"]["approval_scope"],
        format!(
            "{}:false:{}",
            layout["inbox_scope"].as_str().unwrap(),
            layout["admin_access"]["revision"]
        )
    );
    assert_eq!(
        overview["data"]["approval_apps"],
        summary["data"]["approval_apps"]
    );
    assert_eq!(
        overview["data"]["approval_apps"][0]["id"],
        f.app.to_string()
    );
    let queue = get_json(&router, &delegated, "/dashboard/approvals").await;
    assert_eq!(queue["view"], "ApprovalQueueView");
    assert_eq!(queue["data"]["approvals"], overview["data"]["approvals"]);

    let filtered = get_json(&router, &delegated, "/dashboard/apps?pending=true").await;
    let apps = filtered["data"]["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["id"], f.app.to_string());

    f.sql(
        "UPDATE application_access_requests SET status='closed'",
        vec![],
    )
    .await;
    let history = async |query: &str| {
        get_json(
            &router,
            &delegated,
            &format!("/dashboard/approvals?status=history&q={query}"),
        )
        .await["data"]["review"]["items"]
            .clone()
    };
    let scoped = history("").await;
    assert_eq!(scoped.as_array().unwrap().len(), 1, "{scoped}");
    assert_eq!(scoped[0]["applicant"], "applicant");
    assert_eq!(scoped[0]["app_id"], f.app.to_string());
    assert_eq!(history("org-app").await, json!([]));
    f.sql(
        "INSERT INTO admin_app_permissions VALUES($1,$2,'apps.members.manage')",
        vec![f.user.into(), other_app.into()],
    )
    .await;
    assert_eq!(history("applicant").await.as_array().unwrap().len(), 2);
    assert_eq!(history("org-app").await[0]["app_id"], other_app.to_string());
    // Neither an expired application nor a renewal past its original term
    // counts as pending, even before the expiry worker runs.
    f.sql(
        "UPDATE application_access_requests
         SET status='pending',intent=CASE WHEN app_id=$1 THEN 'renew' ELSE 'join' END,
             renewal_base=CASE WHEN app_id=$1 THEN now()-interval '1 hour' END,
             requested_until=CASE WHEN app_id=$1 THEN now()+interval '1 day' ELSE now()-interval '1 hour' END",
        vec![f.app.into()],
    ).await;
    let empty = get_json(&router, &delegated, endpoint).await;
    assert_eq!(
        empty["data"]["approvals"],
        json!({"registrations":0,"tenants":0,"apps":{}})
    );
    assert_eq!(empty["data"]["approval_apps"], json!([]));
    let queue = get_json(&router, &delegated, "/dashboard/approvals").await;
    assert_eq!(queue["data"]["review"]["items"], json!([]));
    let platform = get_json(&router, &admin, endpoint).await;
    assert_eq!(
        platform["data"]["approvals"],
        json!({"registrations":1,"tenants":tenant_count,"apps":{}})
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn approval_progress_members_and_audit_share_existing_security() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let (owner, owner_csrf, _, _) = f.login(f.user).await;
    let router = f.router();
    f.sql("INSERT INTO enrollments(id,app_id,email,token_hash,status,expires_at,created_at) SELECT uuidv7(),$1,'other@example.test',n::text,'pending_approval',now()+interval '1 day',now()-n*interval '1 minute' FROM generate_series(1,105) n",vec![f.app.into()]).await;
    let rejected_token = pero_utils::crypto::generate_token();
    f.sql("INSERT INTO enrollments(id,email,token_hash,status,reason,expires_at) VALUES($1,'new@example.test',$2,'rejected','Needs review',now()+interval '1 day')",vec![Uuid::now_v7().into(),pero_utils::crypto::sha256_hex(&rejected_token).into()]).await;
    let rejected = user_center::service::admission::enrollment::progress_by_token(
        &f.state.db,
        &rejected_token,
    )
    .await
    .unwrap();
    assert_eq!(rejected.reason, "Needs review");
    assert!(
        user_center::service::admission::enrollment::lookup(&f.state.db, &rejected_token)
            .await
            .is_err()
    );
    let own = Uuid::now_v7();
    let foreign = Uuid::now_v7();
    f.sql(
        "INSERT INTO enrollments(id,email,token_hash,status,expires_at) VALUES
         ($1,'Member@EXAMPLE.test','owner-token','ready',now()+interval '1 day'),
         ($2,'other@example.test','other-token','ready',now()+interval '1 day')",
        vec![own.into(), foreign.into()],
    )
    .await;
    let page = get_json(
        &router,
        &admin,
        "/dashboard/registration?status=pending_approval&page=3",
    )
    .await;
    assert_eq!(page["data"]["pending_count"], 105);
    assert!(page["data"]["app_name"].is_null());
    assert!(!page["data"]["rows"].as_array().unwrap().is_empty());
    assert!(!page.to_string().contains("token_hash"));
    for (scope, expected) in [
        ("all_apps=false".to_owned(), 0),
        (format!("app={}", f.app), 105),
    ] {
        let page = get_json(&router, &admin, &format!("/dashboard/registration?{scope}")).await;
        assert_eq!(page["data"]["pending_count"], expected, "{scope}");
    }
    let progress = get_json(&router, &owner, "/account/requests").await;
    let own_scoped = get_json(
        &router,
        &owner,
        &format!("/account/requests?app={}&all_apps=true", f.app),
    )
    .await;
    assert_eq!(own_scoped["data"]["progress"], progress["data"]["progress"]);
    assert_eq!(
        progress["data"]["progress"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        progress["data"]["progress"]["rows"][0]["id"],
        own.to_string()
    );
    let (_, resumed, headers) = call(
        &router,
        &owner,
        &format!("/account/enrollments/{own}"),
        Some(&[("csrf_token", &owner_csrf), ("action", "continue")]),
    )
    .await;
    assert_eq!(resumed["redirect"], "/sso/register");
    assert!(
        headers
            .get_all("set-cookie")
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("pero_enrollment="))
    );
    let (status, denied, _) = call(
        &router,
        &owner,
        &format!("/account/enrollments/{foreign}"),
        Some(&[("csrf_token", &owner_csrf), ("action", "withdraw")]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"], "enrollment_unavailable");
    let members = format!("/dashboard/apps/{}/members", f.app);
    assert_eq!(
        post_form(
            &router,
            &admin,
            &members,
            &[
                ("csrf_token", &csrf),
                ("action", "grant"),
                ("username", "workflow_user")
            ]
        )
        .await["code"],
        0
    );
    let list = get_json(
        &router,
        &admin,
        &format!("{members}?q=workflow&status=active"),
    )
    .await;
    assert_eq!(list["data"]["rows"][0]["user_id"], f.user.to_string());
    assert_eq!(list["data"]["app_status"], "active");
    assert_eq!(
        post_form(
            &router,
            &admin,
            &members,
            &[
                ("csrf_token", &csrf),
                ("action", "revoke"),
                (
                    "access_revision",
                    &list["data"]["rows"][0]["access"]["revision"].to_string()
                ),
                ("user_id", &f.user.to_string())
            ]
        )
        .await["code"],
        0
    );
    let list = get_json(&router, &admin, &format!("{members}?status=disabled")).await;
    assert_eq!(list["data"]["rows"].as_array().unwrap().len(), 1);
    call(
        &router,
        &admin,
        &format!("/dashboard/apps/{}/edit", f.app),
        Some(&[
            ("csrf_token", &csrf),
            ("name", "After"),
            ("code", "workflow-app"),
            ("description", ""),
            ("homepage_url", ""),
            ("logo_url", ""),
            ("tenant_mode", "personal"),
            ("organization_access", "open"),
            ("organization_auto_access", "false"),
            ("max_sessions", "1"),
            ("portal_revision", "0"),
        ]),
    )
    .await;
    let events = get_json(
        &router,
        &admin,
        &format!(
            "/dashboard/audit?q=workflow_admin&target={}&outcome=success",
            f.app
        ),
    )
    .await;
    let events = events["data"]["rows"].as_array().unwrap();
    assert!(events.iter().any(|event| {
        event["action"] == "app_access_revoked"
            && event["target"] == format!("{}/{}", f.app, f.user)
    }));
    let member_target = format!("{members}/{}", f.user);
    assert_eq!(
        events
            .iter()
            .filter(|event| {
                event["action"] == "/dashboard/apps/{id}/members"
                    && event["target"] == member_target
            })
            .count(),
        2
    );
    let id = events[0]["id"].as_str().unwrap();
    let detail = get_json(&router, &admin, &format!("/dashboard/audit/{id}")).await;
    assert!(events.iter().all(|event| event.get("details").is_none()));
    assert_eq!(
        detail["data"]["event"]["details"]["name"],
        json!({"before":"Before","after":"After"})
    );
    assert!(!detail.to_string().contains("secret_hash"));
    // Only the detail endpoint reads the audit diff.
    f.sql(
        "INSERT INTO audit_events(actor_id,actor_username,action,target,details)
         SELECT $1, 'workflow_admin', 'page_test', i::text, '{\"detail\":true}'::jsonb
         FROM generate_series(1,21) i",
        vec![f.admin.into()],
    )
    .await;
    for (page, count) in [(1, 20), (2, 1), (3, 0)] {
        let url = format!("/dashboard/audit?action=page_test&page={page}");
        let list = get_json(&router, &admin, &url).await;
        let rows = list["data"]["rows"].as_array().unwrap();
        assert_eq!(list["data"]["total_pages"], 2);
        assert_eq!(rows.len(), count);
        assert!(rows.iter().all(|row| row.get("details").is_none()));
    }
    // New-login notifications are currently paused.
    let count = f
        .row(
            "SELECT count(*) AS n FROM notification_outbox WHERE kind='new_login'",
            [],
        )
        .await
        .try_get::<i64>("", "n")
        .unwrap();
    assert_eq!(count, 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn resync_progress_does_not_keep_an_unattended_admin_logged_in() {
    let f = Fixture::new().await;
    let (cookies, _) = f.admin_login().await;
    let router = f.router();
    let preview = format!("/dashboard/account-sync-resync?client={}", f.client);
    let progress = format!("{preview}&progress=true");
    let last_seen = async || {
        f.row(
            "SELECT last_seen_at FROM sso_sessions WHERE user_id=$1",
            [f.admin.into()],
        )
        .await
        .try_get::<time::OffsetDateTime>("", "last_seen_at")
        .unwrap()
    };
    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '1 minute' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    let before = last_seen().await;
    for path in [&preview, &progress] {
        let result = get_json(&router, &cookies, path).await;
        assert_eq!(result["client_id"], f.client.to_string());
        assert_eq!(last_seen().await, before);
    }
    let page = get_json(&router, &cookies, "/dashboard/notifications").await;
    assert_eq!(page["view"], "NotificationListView");
    assert!(last_seen().await > before);
    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '1 hour' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    let challenge = get_json(&router, &cookies, &progress).await;
    assert!(
        challenge["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/account/login?")
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_reads_respect_session_lifetime_and_pending_contact_changes() {
    let f = Fixture::new().await;
    let (cookie, _, session, _) = f.login(f.user).await;
    let router = f.router();
    let summary = "/account/messages/summary";
    let profile = "/account/profile";
    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '1 minute' WHERE id=$1",
        vec![session.into()],
    )
    .await;
    let last_seen = async || {
        user_center::db::entity::sso_sessions::Entity::find_by_id(session)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap()
            .last_seen_at
    };
    let before = last_seen().await;
    assert_eq!(
        call(&router, &cookie, summary, None).await.0,
        StatusCode::OK
    );
    assert_eq!(last_seen().await, before);

    f.sql(
        "INSERT INTO contact_change_requests(user_id,change_type,new_value,nonce,verification_code_hash,expires_at)
         VALUES ($1,'email','Member@Example.test','email-nonce','fixture',now()+interval '1 hour'),
                ($1,'phone','+12025550123','phone-nonce','fixture',now()+interval '1 hour')",
        vec![f.user.into()],
    ).await;
    let page = get_json(&router, &cookie, profile).await;
    assert!(last_seen().await > before);
    let user = &page["data"]["user"];
    assert_eq!(user["has_password"], false);
    assert_eq!(user["pending_email_nonce"], "email-nonce");
    assert_eq!(user["pending_email_value"], "Member@Example.test");
    assert_eq!(user["pending_phone_nonce"], "phone-nonce");
    assert_eq!(user["pending_phone_value"], "+12025550123");

    f.sql(
        "UPDATE contact_change_requests SET requested_at=now()-interval '1 hour',expires_at=now()-interval '1 minute'
         WHERE user_id=$1 AND change_type='phone'",
        vec![f.user.into()],
    ).await;
    f.sql(
        "INSERT INTO identities(user_id,provider_id,kind,subject,password_hash,password_algorithm)
         SELECT $1,id,'password','member','fixture','fixture' FROM identity_providers WHERE kind='local'",
        vec![f.user.into()],
    ).await;
    let page = get_json(&router, &cookie, profile).await;
    let user = &page["data"]["user"];
    assert_eq!(user["has_password"], true);
    assert_eq!(user["pending_email_nonce"], "email-nonce");
    assert_eq!(user["pending_phone_nonce"], "");
    assert_eq!(user["pending_phone_value"], "");

    f.sql(
        "UPDATE sso_sessions SET revoked_at=now() WHERE id=$1",
        vec![session.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookie, summary, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_json(&router, &cookie, profile).await["redirect"],
        "/account/login?redirect=%2Faccount%2Fprofile"
    );
    assert!(get_json(&router, &cookie, "/").await["data"]["layout"].is_null());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn refresh_revocation_requires_the_matching_parent_session() {
    for predecessor in [false, true] {
        check_refresh_revocation(predecessor).await;
    }
}

async fn check_refresh_revocation(predecessor: bool) {
    let f = Fixture::new().await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let (_, _, first, _) = f.login(f.user).await;
    let (_, _, second, _) = f.login(f.user).await;
    let access = f.token(first).await;
    let refresh = pero_utils::crypto::generate_token();
    let router = f.router();
    let client = f.client.to_string();
    f.sql("INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,client_session_id,tenant_id,tenant_version,tenant_member_version,scopes,expires_at)
        SELECT $1, a.user_id, a.app_id, c.client_id, $2, c.id, t.id, t.auth_version, m.auth_version, ARRAY['openid'], now()+interval '1 hour'
        FROM client_sessions c JOIN app_sessions a ON a.id=c.app_session_id
        JOIN tenants t ON t.id=c.tenant_id JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=a.user_id
        WHERE a.sso_session_id=$3",
        vec![pero_utils::crypto::sha256_hex(&refresh).into(),second.into(),first.into()]).await;
    let credentials = [
        ("client_id", client.as_str()),
        ("client_secret", f.secret.as_str()),
        ("token", refresh.as_str()),
    ];
    let inspect = "/api/oauth2/introspect";
    let revoke = "/api/oauth2/revoke";
    assert_eq!(
        post_form(&router, "", inspect, &credentials).await["active"],
        false
    );
    assert_eq!(
        call(&router, "", revoke, Some(&credentials)).await.0,
        StatusCode::OK
    );
    let mut original = credentials;
    original[2].1 = &access;
    assert_eq!(
        post_form(&router, "", inspect, &original).await["active"],
        true
    );

    // With a consistent grant, normal revocation still closes this client session.
    f.sql(
        "UPDATE refresh_tokens SET session_id=$1 WHERE session_id=$2",
        vec![first.into(), second.into()],
    )
    .await;
    assert_eq!(
        post_form(&router, "", inspect, &credentials).await["active"],
        true
    );
    if predecessor {
        // A predecessor cannot authenticate. It can still revoke its own RP
        // session, provided the workspace and membership versions match.
        f.sql(
            "UPDATE refresh_tokens SET revoked_at=now(),revoke_reason='rotation',
         tenant_member_version=tenant_member_version+1 WHERE session_id=$1",
            vec![first.into()],
        )
        .await;
        assert_eq!(
            call(&router, "", revoke, Some(&credentials)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            post_form(&router, "", inspect, &original).await["active"],
            true
        );
        f.sql(
        "UPDATE refresh_tokens SET tenant_member_version=tenant_member_version-1 WHERE session_id=$1",
        vec![first.into()],
    )
    .await;
        assert_eq!(
            post_form(&router, "", inspect, &credentials).await["active"],
            false
        );
    }
    assert_eq!(
        call(&router, "", revoke, Some(&credentials)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post_form(&router, "", inspect, &original).await["active"],
        false
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn rotation_and_revocation_are_visible_to_online_clients() {
    let f = Fixture::new().await;
    user_center::service::admission::access::grant_app(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.user,
        f.app,
    )
    .await
    .unwrap();
    let (_, _, sid, raw) = f.login(f.user).await;
    let at = f.token(sid).await;
    let router = f.router();
    let rotated = user_center::service::applications::client::rotate_secret(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.client,
        3600,
    )
    .await
    .unwrap();
    for secret in [&f.secret, &rotated] {
        let (status, v, _) = call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", secret),
                ("token", &at),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["active"], true);
    }
    user_center::service::applications::client::retire_secret(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.client,
    )
    .await
    .unwrap();
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", &f.secret),
                ("token", &at)
            ])
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/revoke",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", &rotated),
                ("token", &at)
            ])
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post_form(
            &router,
            "",
            "/api/oauth2/introspect",
            &[
                ("client_id", &f.client.to_string()),
                ("client_secret", &rotated),
                ("token", &at)
            ]
        )
        .await,
        json!({"active":false})
    );
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/revoke",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", &rotated),
                ("token", "unknown-token")
            ])
        )
        .await
        .0,
        StatusCode::OK
    );
    let client = user_center::db::entity::oauth_clients::Entity::find_by_id(f.client)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.token_version, 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn a_new_oauth_receiver_requires_new_user_consent() {
    use user_center::service::applications::client::{ClientInput, update};

    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    let (cookies, _, _, _) = f.login(f.user).await;
    let router = f.router();
    let old = "https://client.example.test/callback";
    let new = "https://second.example.test/callback";
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,'{openid}')",
        vec![f.user.into(), f.client.into()],
    )
    .await;
    let authorize = async |callback: &str| {
        let path = format!(
            "/oauth2/authorize?client_id={}&redirect_uri={callback}&response_type=code&scope=openid&prompt=none&state=test",
            f.client
        );
        get_json(&router, &cookies, &path).await["redirect"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let edit = async |callbacks: Vec<&str>, scopes: &[&str]| {
        update(
            &f.state.db,
            &actor,
            f.client,
            ClientInput {
                service_introspection_enabled: None,
                client_type: user_center::db::enums::OauthClientType::Confidential,
                name: Some("Updated name".into()),
                login_uri: None,
                redirect_uris: callbacks.into_iter().map(str::to_owned).collect(),
                post_logout_redirect_uris: vec![],
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                require_pkce: false,
                access_token_ttl: 7200,
                refresh_token_ttl: 2592000,
                id_token_ttl: 7200,
            },
        )
        .await
        .unwrap();
    };
    edit(vec![old], &["openid"]).await;
    assert!(authorize(old).await.contains("code="));
    edit(vec![old, new], &["openid", "email"]).await;
    assert!(authorize(new).await.contains("error=consent_required"));
    // Changing order preserves the same trust boundary. Withdrawing a scope
    // invalidates only the consents that included it.
    f.sql("INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$3,'{openid,email}'),($2,$3,'{openid}')",
        vec![f.user.into(),f.admin.into(),f.client.into()]).await;
    edit(vec![new, old], &["openid", "email"]).await;
    assert!(authorize(new).await.contains("code="));
    edit(vec![new, old], &["openid"]).await;
    edit(vec![new, old], &["openid", "email"]).await;
    assert!(authorize(new).await.contains("error=consent_required"));
    assert!(
        f.state
            .oauth_service()
            .check_consent(f.admin, f.client, &["openid".into()])
            .await
            .unwrap()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_selection_preserves_authorization_and_switches_the_session() {
    use sea_orm::{ColumnTrait, QueryFilter};

    let f = Fixture::new().await;
    let local = user_center::db::entity::identity_providers::Entity::find()
        .filter(user_center::db::entity::identity_providers::Column::Code.eq("local"))
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    let password = "AccountSelection123!";
    for user in [f.user, f.admin] {
        user_center::service::accounts::password::PasswordIdentityService::create(
            &f.state.db,
            user,
            local.id,
            user.to_string(),
            password,
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    }
    f.sql(
        "INSERT INTO identity_providers(code,name,kind,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,issuer,jwks_uri,scopes)
         VALUES ('switch-oauth2','OAuth2','oauth2','https://idp.example.test/authorize','https://idp.example.test/token','https://idp.example.test/userinfo','pero',NULL,NULL,ARRAY[]::text[]),
                ('switch-oidc','OIDC','oidc','https://idp.example.test/authorize','https://idp.example.test/token','https://idp.example.test/userinfo','pero','https://idp.example.test','https://idp.example.test/jwks',ARRAY['openid'])",
        vec![],
    )
    .await;
    user_center::service::admission::access::grant_app(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.user,
        f.app,
    )
    .await
    .unwrap();
    let (cookies, csrf, _, raw) = f.login(f.user).await;
    f.sql(
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![f.user.into(), f.client.into()],
    )
    .await;
    let router = f.router();
    let pkce = pero_utils::oauth::pkce::PkcePair::generate();
    let uri = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid&prompt=select_account&state=preserved&code_challenge={}&code_challenge_method=S256",
        f.client, pkce.code_challenge
    );
    let redirect = get_json(
        &router,
        &cookies,
        &uri.replace("prompt=select_account", "prompt=select_account%20login"),
    )
    .await;
    let selection = get_json(&router, &cookies, redirect["redirect"].as_str().unwrap()).await;
    let (_, next, headers) = call(
        &router,
        &cookies,
        "/sso/select-account",
        Some(&[
            ("csrf_token", &csrf),
            ("token", selection["data"]["token"].as_str().unwrap()),
            ("action", "current"),
        ]),
    )
    .await;
    let login_url = next["redirect"].as_str().unwrap();
    assert!(login_url.starts_with("/sso/login?auth_request_id="));
    let pending_cookie = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok()?.split(';').next())
        .find(|cookie| cookie.starts_with("pero_sso_nonce="))
        .unwrap();
    let login_cookies = format!("{cookies}; {pending_cookie}");
    let login = get_json(&router, &login_cookies, login_url).await;
    assert_eq!(login["view"], "LoginView");
    assert_eq!(login["data"]["providers"].as_array().unwrap().len(), 1);
    assert_eq!(login["data"]["providers"][0]["key"], "switch-oidc");
    assert!(login["data"]["registration_url"].is_null());
    let request_id = login["data"]["auth_request_id"].as_str().unwrap();

    let (_, _, headers) = call(
        &router,
        &cookies,
        &uri.replace("prompt=select_account", "prompt=login"),
        None,
    )
    .await;
    let newer_nonce = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok()?.split(';').next())
        .find(|cookie| cookie.starts_with("pero_sso_nonce="))
        .unwrap();
    let newer_cookies = format!("{cookies}; {newer_nonce}");
    let stale = get_json(&router, &newer_cookies, login_url).await;
    assert_eq!(
        stale["redirect"],
        "/sso/error?code=authorization_flow_changed"
    );
    let stale = post_form(
        &router,
        &newer_cookies,
        "/sso/login",
        &[
            ("csrf_token", &csrf),
            ("auth_request_id", request_id),
            ("identifier_type", "username"),
            ("identifier", "workflow_user"),
            ("password", password),
        ],
    )
    .await;
    assert_eq!(stale["error"], "authorization_flow_changed");
    let stale = get_json(
        &router,
        &newer_cookies,
        &format!("/sso/social/switch-oidc/login?auth_request_id={request_id}"),
    )
    .await;
    assert_eq!(
        stale["redirect"],
        "/sso/error?code=authorization_flow_changed"
    );

    let (admin_cookies, admin_csrf, _, _) = f.login(f.admin).await;
    let login = get_json(
        &router,
        &format!("{admin_cookies}; {pending_cookie}"),
        "/sso/login",
    )
    .await;
    assert_eq!(login["view"], "LoginView");
    let rejected = post_form(
        &router,
        &format!("{admin_cookies}; {pending_cookie}"),
        "/sso/login",
        &[
            ("csrf_token", &admin_csrf),
            ("auth_request_id", request_id),
            ("identifier_type", "username"),
            ("identifier", "workflow_admin"),
            ("password", password),
        ],
    )
    .await;
    assert_eq!(rejected["data"]["error"], "invalid_credentials");

    let (_, next, headers) = call(
        &router,
        &login_cookies,
        "/sso/login",
        Some(&[
            ("csrf_token", &csrf),
            ("auth_request_id", request_id),
            ("identifier_type", "username"),
            ("identifier", "workflow_user"),
            ("password", password),
        ]),
    )
    .await;
    let session_cookie = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok()?.split(';').next())
        .find(|cookie| cookie.starts_with("pero_sso="))
        .unwrap();
    let callback = get_json(
        &router,
        &format!("{session_cookie}; {pending_cookie}"),
        next["redirect"].as_str().unwrap(),
    )
    .await;
    let target = callback["redirect"].as_str().unwrap();
    assert!(target.contains("code=") && target.contains("state=preserved"));

    let (other_cookies, other_csrf, _, other_raw) = f.login(f.user).await;
    for action in ["current", "other"] {
        let redirect = get_json(&router, &cookies, &uri).await;
        let url = redirect["redirect"].as_str().unwrap();
        let selection = get_json(&router, &cookies, url).await;
        assert_eq!(selection["view"], "SelectAccountView");
        let token = selection["data"]["token"].as_str().unwrap();
        let (status, rejected, _) = call(
            &router,
            &other_cookies,
            "/sso/select-account",
            Some(&[
                ("csrf_token", &other_csrf),
                ("token", token),
                ("action", action),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(rejected["error"], "invalid_request");
        if action == "other" {
            f.sql(
                "UPDATE oauth_clients SET status='disabled' WHERE id=$1",
                vec![f.client.into()],
            )
            .await;
            let (status, rejected, _) = call(
                &router,
                &cookies,
                "/sso/select-account",
                Some(&[("csrf_token", &csrf), ("token", token), ("action", action)]),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(rejected["error"], "invalid_request");
            f.sql(
                "UPDATE oauth_clients SET status='active' WHERE id=$1",
                vec![f.client.into()],
            )
            .await;
            f.sql(
                "ALTER TABLE sso_sessions ADD CONSTRAINT test_revoke_failure CHECK (revoke_reason IS DISTINCT FROM 'account_switch')",
                vec![],
            )
            .await;
            let (status, _, _) = call(
                &router,
                &cookies,
                "/sso/select-account",
                Some(&[("csrf_token", &csrf), ("token", token), ("action", action)]),
            )
            .await;
            assert!(status.is_server_error());
            assert!(
                f.state
                    .session_service()
                    .validate(&raw)
                    .await
                    .unwrap()
                    .is_some()
            );
            f.sql(
                "ALTER TABLE sso_sessions DROP CONSTRAINT test_revoke_failure",
                vec![],
            )
            .await;
        }
        let (_, next, headers) = call(
            &router,
            &cookies,
            "/sso/select-account",
            Some(&[("csrf_token", &csrf), ("token", token), ("action", action)]),
        )
        .await;
        if action == "current" {
            let target = next["redirect"].as_str().unwrap();
            assert!(target.contains("code=") && target.contains("state=preserved"));
        } else {
            let login_url = next["redirect"].as_str().unwrap();
            assert!(login_url.starts_with("/sso/login?auth_request_id="));
            let pending_cookie = headers
                .get_all("set-cookie")
                .iter()
                .filter_map(|header| header.to_str().ok()?.split(';').next())
                .find(|cookie| cookie.starts_with("pero_sso_nonce="))
                .unwrap();
            let login = get_json(&router, pending_cookie, login_url).await;
            assert!(
                login["data"]["providers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|provider| provider["key"] == "switch-oauth2")
            );
            let login = get_json(
                &router,
                &format!("{other_cookies}; {pending_cookie}"),
                "/sso/login",
            )
            .await;
            assert_eq!(login["view"], "LoginView");
            for (provider, expected_prompt) in [
                ("switch-oauth2", None),
                ("switch-oidc", Some("select_account")),
            ] {
                let start = get_json(
                    &router,
                    pending_cookie,
                    &format!(
                        "/sso/social/{provider}/login?auth_request_id={}",
                        login["data"]["auth_request_id"].as_str().unwrap()
                    ),
                )
                .await;
                let upstream = url::Url::parse(start["redirect"].as_str().unwrap()).unwrap();
                assert_eq!(upstream.host_str(), Some("idp.example.test"));
                assert_eq!(
                    upstream
                        .query_pairs()
                        .find(|(key, _)| key == "prompt")
                        .map(|(_, value)| value.into_owned())
                        .as_deref(),
                    expected_prompt
                );
            }
            assert!(
                f.state
                    .session_service()
                    .validate(&raw)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    assert!(
        f.state
            .session_service()
            .validate(&other_raw)
            .await
            .unwrap()
            .is_some()
    );
    // An incomplete MFA/recovery session is still a browser credential and
    // must be revoked when the user chooses another account.
    for recovery in [false, true] {
        let (cookies, csrf, sid, _) = f.login(f.user).await;
        f.sql(
            "UPDATE sso_sessions SET mfa_required=true,recovery_pending=$2 WHERE id=$1",
            vec![sid.into(), recovery.into()],
        )
        .await;
        let (_, next, headers) = call(
            &router,
            &cookies,
            "/sso/select-account",
            Some(&[("csrf_token", &csrf), ("action", "other")]),
        )
        .await;
        assert!(
            next["redirect"]
                .as_str()
                .unwrap()
                .starts_with("/account/login")
        );
        assert!(headers.get_all("set-cookie").iter().any(|v| {
            let value = v.to_str().unwrap();
            value.starts_with("pero_sso=") && value.contains("Max-Age=0")
        }));
        let session = user_center::db::entity::sso_sessions::Entity::find_by_id(sid)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap();
        assert!(session.revoked_at.is_some());
        assert_eq!(session.revoke_reason.as_deref(), Some("account_switch"));
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn assisted_recovery_and_admin_session_interventions() {
    use user_center::service::{
        accounts::{account::AccountService, password::PasswordIdentityService},
        authentication::{login::LoginService, security},
    };
    let f = Fixture::new().await;
    let (admin_cookies, csrf) = f.admin_login().await;
    let router = f.router();
    // A verified social-only account can establish a local recovery credential.
    user_center::service::accounts::recovery::request(&f.state, "member@example.test")
        .await
        .unwrap();
    let row = f.row("SELECT pgp_sym_decrypt(payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox WHERE user_id=$1 AND kind='reset_password'",[f.user.into()]).await;
    let payload: Value =
        serde_json::from_str(&row.try_get::<String>("", "payload").unwrap()).unwrap();
    let link = url::Url::parse(payload["link"].as_str().unwrap()).unwrap();
    let token = database::link_token(&link);
    let account = AccountService::new(&f.state);
    assert!(
        account
            .reset_password(token, "RecoveryPassword123", "RecoveryPassword123")
            .await
            .is_ok()
    );
    assert!(
        PasswordIdentityService::find(&f.state.db, f.user)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        account
            .reset_password(token, "OtherPassword123", "OtherPassword123")
            .await
            .is_err()
    );
    let (user_cookies, _, sid, raw) = f.login(f.user).await;
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled,recovery_hashes) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true,ARRAY['old-code-hash'])",vec![f.user.into()]).await;
    let path = format!("/dashboard/users/{}/security", f.user);
    let login = LoginService::new(&f.state.db, &f.state.cache);
    for _ in 0..5 {
        login.incr_failure(f.user).await;
    }
    let view = get_json(&router, &admin_cookies, &path).await;
    assert_eq!(view["data"]["login_lock"]["locked"], true);
    assert!(
        view["data"]["login_lock"]["retry_after_seconds"]
            .as_i64()
            .unwrap()
            > 0
    );
    let (status, _, _) = call(&router, &user_cookies, &path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(
        &router,
        &admin_cookies,
        &path,
        Some(&[
            ("csrf_token", "invalid"),
            ("action", "unlock"),
            ("reason", "test"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(login.is_account_locked(f.user).await.ok().unwrap());
    let (status, _, _) = call(
        &router,
        &admin_cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "unlock"),
            ("reason", "verified owner"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!login.is_account_locked(f.user).await.ok().unwrap());
    // A session identifier from another account must not be revoked.
    let (_, _, alien, _) = f.login(f.admin).await;
    let device = Uuid::now_v7();
    f.sql(
        "INSERT INTO app_sessions(id,user_id,app_id,sso_session_id) VALUES($1,$2,$3,$4)",
        vec![device.into(), f.user.into(), f.app.into(), sid.into()],
    )
    .await;
    for (target, expected) in [
        (f.admin, StatusCode::NOT_FOUND),
        (f.user, StatusCode::OK),
        (f.user, StatusCode::NOT_FOUND),
    ] {
        let (status, _, _) = call(
            &router,
            &admin_cookies,
            &format!("/dashboard/users/{target}/security"),
            Some(&[
                ("csrf_token", &csrf),
                ("action", "revoke_app_session"),
                ("session_id", &device.to_string()),
                ("reason", "device retired"),
            ]),
        )
        .await;
        assert_eq!(status, expected);
    }
    let (status, _, _) = call(
        &router,
        &admin_cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "revoke_one"),
            ("session_id", &alien.to_string()),
            ("reason", "test"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    let (status, _, _) = call(
        &router,
        &admin_cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "revoke_one"),
            ("session_id", &sid.to_string()),
            ("reason", "suspicious device"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_none()
    );
    let (_, _, _, raw) = f.login(f.user).await;
    let (status, result, _) = call(
        &router,
        &admin_cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "recover_mfa"),
            ("reason", "ticket 123; identity verified"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let code = result["data"]["secret"].as_str().unwrap();
    assert_eq!(result["data"]["purpose"], "mfa_recovery");
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_none()
    );
    let factor = security::factor(&f.state.db, f.user)
        .await
        .unwrap()
        .unwrap();
    assert!(factor.enabled);
    assert!(factor.recovery_hashes.is_empty());
    assert_eq!(
        factor.assisted_recovery_hash.as_deref(),
        Some(pero_utils::crypto::sha256_hex(code).as_str())
    );
    let (_, _, pending, _) = f.login(f.user).await;
    let session = user_center::db::entity::sso_sessions::Entity::find_by_id(pending)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    f.sql("UPDATE user_mfa SET assisted_recovery_expires_at=now()-interval '1 second' WHERE user_id=$1",vec![f.user.into()]).await;
    use user_center::service::authentication::mfa::{Action, change};
    assert!(
        change(&f.state, &session, Action::Recover, code)
            .await
            .is_err()
    );
    f.sql("UPDATE user_mfa SET assisted_recovery_expires_at=now()+interval '15 minutes' WHERE user_id=$1",vec![f.user.into()]).await;
    let recovered = change(&f.state, &session, Action::Recover, code)
        .await
        .unwrap();
    assert!(
        f.state
            .session_service()
            .validate(recovered.token.as_ref().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let current = user_center::db::entity::sso_sessions::Entity::find_by_id(recovered.session_id)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert!(current.recovery_pending);
    assert!(
        change(&f.state, &current, Action::Recover, code)
            .await
            .is_err()
    );
    change(&f.state, &current, Action::Setup, "").await.unwrap();
    let draft = security::factor(&f.state.db, f.user)
        .await
        .unwrap()
        .unwrap();
    let otp = security::totp(draft.pending_secret.as_deref().unwrap(), "workflow_user")
        .unwrap()
        .generate_current()
        .to_string();
    let enabled = change(&f.state, &current, Action::Enable, &otp)
        .await
        .unwrap();
    assert_eq!(enabled.codes.unwrap().len(), 8);
    assert!(
        f.state
            .session_service()
            .validate(enabled.token.as_ref().unwrap())
            .await
            .unwrap()
            .is_some()
    );
    let audit = f.row("SELECT details::text AS details FROM audit_events WHERE action='admin_mfa_recovery' AND target=$1",[f.user.to_string().into()]).await;
    let details = audit.try_get::<String>("", "details").unwrap();
    assert!(details.contains("ticket 123"));
    assert!(!details.contains(code));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn guided_integration_completes_authorization_and_validates_tokens() {
    let f = Fixture::new().await;
    let (cookies, csrf) = f.admin_login().await;
    user_center::service::admission::access::grant_app(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.admin,
        f.app,
    )
    .await
    .unwrap();
    let key = user_center::db::helper::signing_key::find_active_signing_key(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    user_center::db::crypto_expr::update_signing_key_private_key(
        &f.state.db,
        include_str!("../../../tests/fixtures/rsa-private.pem"),
        key.key.id,
    )
    .await
    .unwrap();
    let callback = "https://issuer.example.test/oauth2/diagnostic/callback";
    f.sql("UPDATE oauth_clients SET redirect_uris=array_append(redirect_uris,$2),require_pkce=true WHERE id=$1",vec![f.client.into(),callback.into()]).await;
    let router = f.router();
    f.sql(
        "UPDATE oauth_clients SET scopes=ARRAY['openid','profile'] WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    f.sql("INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid','profile'])",vec![f.admin.into(),f.client.into()]).await;
    let path = format!("/dashboard/apps/{}/integration", f.app);
    let (status, view, _) = call(&router, &cookies, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["view"], "IntegrationView");
    assert!(
        view["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["passed"] == true)
    );
    // Cancellation must leave existing business consent untouched as well.
    let session = f
        .state
        .session_service()
        .validate(
            cookies
                .split("pero_sso=")
                .nth(1)
                .unwrap()
                .split(';')
                .next()
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let selected = Uuid::parse_str(
        view["data"]["diagnostic_tenants"][0]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let url = user_center::service::applications::integration::start(
        &f.state,
        &session,
        f.app,
        f.client,
        Some(selected),
    )
    .await
    .unwrap();
    let request_id = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "request")
        .unwrap()
        .1
        .into_owned();
    let request = user_center::service::applications::integration::authorization_request(
        &f.state,
        &session,
        Uuid::parse_str(&request_id).unwrap(),
    )
    .await
    .unwrap();
    f.sql(
        "UPDATE user_app_access SET status='disabled' WHERE user_id=$1 AND app_id=$2",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    let denied = get_json(
        &router,
        &cookies,
        &format!("/oauth2/diagnostic/authorize?request={request_id}"),
    )
    .await;
    let recovery = get_json(&router, &cookies, denied["redirect"].as_str().unwrap()).await;
    assert_eq!(recovery["data"]["diagnostic"], true);
    let token = recovery["data"]["token"].as_str().unwrap();
    let (status, rejected, _) = call(
        &router,
        &cookies,
        "/oauth2/authorize/access",
        Some(&[("csrf_token", &csrf), ("token", token), ("action", "other")]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected["error"], "invalid_request");
    f.sql(
        "UPDATE user_app_access SET status='active' WHERE user_id=$1 AND app_id=$2",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    let retry = post_form(
        &router,
        &cookies,
        "/oauth2/authorize/access",
        &[("csrf_token", &csrf), ("token", token), ("action", "retry")],
    )
    .await;
    assert_eq!(
        retry["redirect"],
        format!("/sso/consent?diagnostic={request_id}")
    );
    f.state
        .oauth_service()
        .deny_authorization_request(&request, &session)
        .await
        .unwrap();
    let saved = f
        .row(
            "SELECT scopes FROM user_consents WHERE user_id=$1 AND client_id=$2",
            [f.admin.into(), f.client.into()],
        )
        .await;
    assert_eq!(
        saved.try_get::<Vec<String>>("", "scopes").unwrap(),
        vec!["openid", "profile"]
    );
    let org = diagnostics::organization(&f).await;
    f.sql(
        "UPDATE apps SET tenant_mode='both' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let personal =
        user_center::service::organizations::tenant_context::choices(&f.state.db, f.admin, f.app)
            .await
            .unwrap()
            .into_iter()
            .find(|t| t.kind == "personal")
            .unwrap()
            .id;
    let existing =
        database::client_session(&f.state.db, f.admin, f.app, f.client, session.id, Some(org))
            .await;
    let context = user_center::service::organizations::tenant_context::active(
        &f.state.db,
        f.admin,
        f.app,
        org,
    )
    .await
    .unwrap()
    .unwrap();
    let business = Uuid::now_v7();
    f.sql("INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,client_session_id,scopes,expires_at,tenant_id,tenant_version,tenant_member_version) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['openid'],now()+interval '1 hour',$8,$9,$10)", vec![business.into(),pero_utils::crypto::sha256_hex(&pero_utils::crypto::generate_token()).into(),f.admin.into(),f.app.into(),f.client.into(),session.id.into(),existing.into(),org.into(),context.tenant_version.into(),context.tenant_member_version.into()]).await;
    for (public, expected) in [(false, personal), (true, org)] {
        if public {
            f.sql(
                "UPDATE oauth_clients SET type='public',secret_hash=NULL WHERE id=$1",
                vec![f.client.into()],
            )
            .await;
        }
        let client_id = f.client.to_string();
        let workspace = expected.to_string();
        let start_form = [
            ("csrf_token", csrf.as_str()),
            ("action", "start"),
            ("client_id", &client_id),
            ("tenant_id", &workspace),
        ];
        let start = post_form(&router, &cookies, &path, &start_form).await;
        let authorize = url::Url::parse(start["redirect"].as_str().unwrap()).unwrap();
        let authorize_path = format!("{}?{}", authorize.path(), authorize.query().unwrap());
        let (other_cookies, _, _, _) = f.login(f.user).await;
        let rejected = get_json(&router, &other_cookies, &authorize_path).await;
        assert_eq!(rejected["redirect"], "/dashboard/apps");
        let redirected = get_json(&router, &cookies, &authorize_path).await;
        let consent = get_json(&router, &cookies, redirected["redirect"].as_str().unwrap()).await;
        let accepted = post_form(
            &router,
            &cookies,
            "/sso/consent",
            &[
                ("csrf_token", &csrf),
                ("action", "allow"),
                (
                    "request_token",
                    consent["data"]["request_token"].as_str().unwrap(),
                ),
            ],
        )
        .await;
        let consent_row = f
            .row(
                "SELECT scopes FROM user_consents WHERE user_id=$1 AND client_id=$2",
                [f.admin.into(), f.client.into()],
            )
            .await;
        assert_eq!(
            consent_row.try_get::<Vec<String>>("", "scopes").unwrap(),
            vec!["openid", "profile"]
        );
        let target = url::Url::parse(accepted["redirect"].as_str().unwrap()).unwrap();
        let callback_path = format!("{}?{}", target.path(), target.query().unwrap());
        let logged_out = get_json(&router, "", &callback_path).await;
        assert_eq!(logged_out["redirect"], "/dashboard/apps");
        let ticket_key = |ticket: &str| {
            user_center::cache::key::integration_test
                .key(&pero_utils::crypto::sha256_hex(ticket))
                .unwrap()
        };
        let state = target
            .query_pairs()
            .find(|(name, _)| name == "state")
            .unwrap()
            .1;
        let key = ticket_key(&state);
        let mut flow = f.state.cache.get(key.clone()).await.unwrap().unwrap();
        flow.binding.expires_at = time::OffsetDateTime::now_utc().unix_timestamp() + 60;
        f.state.cache.set(key, &flow).await.unwrap();
        // A different session cannot consume this callback's state.
        let (other, _, other_sid, _) = f.login(f.admin).await;
        f.sql(
            "UPDATE sso_sessions SET mfa_verified_at=now() WHERE id=$1",
            vec![other_sid.into()],
        )
        .await;
        let (status, expired, _) = call(&router, &other, &callback_path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(expired["redirect"], "/dashboard/apps");
        let (status, callback_result, _) = call(&router, &cookies, &callback_path, None).await;
        assert_eq!(status, StatusCode::OK);
        let result_path = callback_result["redirect"].as_str().unwrap();
        let replay = get_json(&router, &cookies, &callback_path).await;
        assert_eq!(replay["redirect"], "/dashboard/apps");
        assert!(!result_path.contains("code="));
        let ready = get_json(&router, &cookies, result_path).await;
        let ticket = ready["data"]["test"].as_str().unwrap();
        assert_eq!(ready["data"]["test_ready"], true);
        assert_eq!(ready["data"]["test_tenant_id"], expected.to_string());
        let pending = user_center::service::applications::integration::flow(
            &f.state, ticket, &session, f.app,
        )
        .await
        .unwrap();
        let proof = user_center::service::oauth2::token::TokenRequest {
            grant_type: "authorization_code".into(),
            device_code: None,
            code: pending.code,
            redirect_uri: Some(callback.into()),
            code_verifier: Some(pending.verifier),
            refresh_token: None,
            scope: None,
            client_id: client_id.clone(),
            client_secret: (!public).then(|| f.secret.clone()),
        };
        let endpoint = user_center::service::oauth2::token::TokenService::new(&f.state);
        assert!(endpoint.token(&proof, &client_id).await.is_err());
        // The request can expire before its code. ON DELETE SET NULL must not
        // turn a diagnostic into a grant usable by the public token endpoint.
        f.sql(
            "DELETE FROM authorization_requests WHERE id=$1",
            vec![pending.binding.request_id.into()],
        )
        .await;
        assert!(endpoint.token(&proof, &client_id).await.is_err());
        if !public {
            let (status, _, _) = call(
                &router,
                &cookies,
                &path,
                Some(&[
                    ("csrf_token", &csrf),
                    ("action", "finish"),
                    ("client_id", &f.client.to_string()),
                    ("test", ticket),
                    ("client_secret", "wrong"),
                ]),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        // Neither ticket rotation nor a rejected client secret restarts the TTL.
        let ttl = f
            .state
            .cache
            .command(
                "TTL",
                &[pero_cache_redis::CommandArg::str(
                    ticket_key(ticket).as_str(),
                )],
            )
            .await
            .unwrap()
            .as_i64()
            .unwrap();
        assert!((1..=60).contains(&ttl));
        let mut form = vec![
            ("csrf_token", csrf.as_str()),
            ("action", "finish"),
            ("test", ticket),
        ];
        let client_id = f.client.to_string();
        form.push(("client_id", &client_id));
        if !public {
            form.push(("client_secret", &f.secret));
        }
        let (status, done, _) = call(&router, &cookies, &path, Some(&form)).await;
        assert_eq!(status, StatusCode::OK, "{done}");
        assert_eq!(done["data"]["test_success"], true);
        assert_eq!(done["data"]["test_tenant_id"], expected.to_string());
        assert!(endpoint.token(&proof, &client_id).await.is_err());
        for field in ["access_token", "refresh_token", "id_token", "client_secret"] {
            assert!(done["data"].get(field).is_none());
        }
        let (status, expired, _) = call(&router, &cookies, result_path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(expired["view"], "IntegrationView");
        assert_eq!(expired["data"]["test"], "");
        assert_eq!(expired["data"]["error"], "integration_test_expired");
    }
    // Issuance is rolled back, including temporary refresh tokens and RP sessions.
    let row = f.row("SELECT (SELECT count(*) FROM refresh_tokens) AS refresh,
                (SELECT id FROM refresh_tokens WHERE revoked_at IS NULL) AS business,
                (SELECT array_agg(id) FROM client_sessions WHERE revoked_at IS NULL) AS sessions,
                (SELECT count(*) FROM authorization_codes WHERE consumed_at IS NOT NULL AND client_session_id IS NULL) AS consumed", []).await;
    assert_eq!(row.try_get::<i64>("", "refresh").unwrap(), 1);
    assert_eq!(row.try_get::<Uuid>("", "business").unwrap(), business);
    assert_eq!(
        row.try_get::<Vec<Uuid>>("", "sessions").unwrap(),
        vec![existing]
    );
    assert_eq!(row.try_get::<i64>("", "consumed").unwrap(), 2);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn unlock_audit_failures_and_social_password_recovery() {
    use user_center::service::{
        accounts::{account::AccountService, password::PasswordIdentityService},
        authentication::login::LoginService,
    };
    let f = Fixture::new().await;
    let mut sms_only = f.state.clone();
    let config = std::sync::Arc::make_mut(&mut sms_only.config);
    config.notification.endpoint.clear();
    config.notification.sms = Some(user_center::config::SmsConfig {
        account_sid: format!("AC{}", "0".repeat(32)),
        auth_token: "test-token".into(),
        from: "+12025550100".into(),
    });
    for contact in ["member@example.test", "missing@example.test"] {
        user_center::service::accounts::recovery::request(&sms_only, contact)
            .await
            .expect("disabled email delivery must not reveal account existence");
    }
    // An unverified contact cannot request a first password.
    f.sql(
        "UPDATE users SET email_verified_at=NULL WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    user_center::service::accounts::recovery::request(&f.state, "member@example.test")
        .await
        .unwrap();
    let count = f
        .row("SELECT count(*) AS count FROM password_reset_tokens", [])
        .await;
    assert_eq!(count.try_get::<i64>("", "count").unwrap(), 0);
    f.sql(
        "UPDATE users SET email_verified_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let phone_user = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username,phone,phone_verified_at) VALUES($1,$2,'+12025550123',now())",
        vec![phone_user.into(), phone_user.to_string().into()],
    )
    .await;
    for (user, contact) in [
        (f.user, "member@example.test"),
        (phone_user, "+12025550123"),
    ] {
        assert!(
            PasswordIdentityService::find(&f.state.db, user)
                .await
                .unwrap()
                .is_none()
        );
        user_center::service::accounts::recovery::request(&f.state, contact)
            .await
            .unwrap();
        let row=f.row("SELECT pgp_sym_decrypt(payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox WHERE user_id=$1 AND kind='reset_password'",[user.into()]).await;
        let payload: Value =
            serde_json::from_str(&row.try_get::<String>("", "payload").unwrap()).unwrap();
        let link = url::Url::parse(payload["link"].as_str().unwrap()).unwrap();
        let token = database::link_token(&link);
        assert!(
            AccountService::new(&f.state)
                .reset_password(token, "RecoveryPassword123", "RecoveryPassword123")
                .await
                .is_ok()
        );
        let identity = PasswordIdentityService::find(&f.state.db, user)
            .await
            .unwrap()
            .unwrap();
        assert!(
            PasswordIdentityService::verify_password_hash(
                "RecoveryPassword123",
                identity.password_hash.as_deref()
            )
            .await
            .unwrap()
        );
        assert!(
            AccountService::new(&f.state)
                .inspect_password_reset_token(token)
                .await
                .ok()
                .unwrap()
                .is_none()
        );
    }
    let (cookies, csrf) = f.admin_login().await;
    let router = f.router();
    let login = LoginService::new(&f.state.db, &f.state.cache);
    for _ in 0..5 {
        login.incr_failure(f.user).await;
    }
    f.sql("CREATE FUNCTION reject_unlock_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='admin_sessions:unlock' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$",vec![]).await;
    f.sql("CREATE TRIGGER reject_unlock_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_unlock_audit()",vec![]).await;
    let path = format!("/dashboard/users/{}/security", f.user);
    let form = [
        ("csrf_token", csrf.as_str()),
        ("action", "unlock"),
        ("reason", "verified incident"),
    ];
    assert_eq!(
        call(&router, &cookies, &path, Some(&form)).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(login.is_account_locked(f.user).await.ok().unwrap());
    f.sql("DROP TRIGGER reject_unlock_audit ON audit_events", vec![])
        .await;
    f.sql("CREATE TRIGGER reject_unlock_audit BEFORE UPDATE ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_unlock_audit()",vec![]).await;
    assert_eq!(
        call(&router, &cookies, &path, Some(&form)).await.0,
        StatusCode::OK
    );
    assert!(!login.is_account_locked(f.user).await.ok().unwrap());
    let audit=f.row("SELECT outcome,details FROM audit_events WHERE action='admin_sessions:unlock' AND target=$1",[f.user.to_string().into()]).await;
    assert_eq!(audit.try_get::<String>("", "outcome").unwrap(), "pending");
    assert_eq!(
        audit.try_get::<Value>("", "details").unwrap()["reason"]["after"],
        "verified incident"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn public_oauth_state_is_opaque_and_cannot_mark_diagnostics() {
    use sea_orm::{ColumnTrait, QueryFilter};
    use user_center::db::entity::authorization_requests;
    let f = Fixture::new().await;
    user_center::service::admission::access::grant_app(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.user,
        f.app,
    )
    .await
    .unwrap();
    let (cookies, csrf, sid, _) = f.login(f.user).await;
    let router = f.router();
    for state in ["ordinary-state", "pero-diagnostic.client-state"] {
        let mut uri = "/oauth2/authorize".to_string();
        for (key, value) in [
            ("response_type", "code"),
            ("client_id", f.client.to_string().as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("scope", "openid"),
            ("prompt", "consent"),
            ("state", state),
            ("diagnostic_session_id", sid.to_string().as_str()),
        ] {
            pero_utils::encode::append_query_param(&mut uri, key, value);
        }
        let (_, _, headers) = call(&router, &cookies, &uri, None).await;
        let request = authorization_requests::Entity::find()
            .filter(authorization_requests::Column::ClientState.eq(state))
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap();
        assert!(request.diagnostic_session_id.is_none());
        let extra = headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap())
            .collect::<Vec<_>>()
            .join("; ");
        let consent_cookies = format!("{cookies}; {extra}");
        let consent = get_json(&router, &consent_cookies, "/sso/consent").await;
        let (status, result, _) = call(
            &router,
            &consent_cookies,
            "/sso/consent",
            Some(&[
                ("csrf_token", &csrf),
                ("action", "allow"),
                (
                    "request_token",
                    consent["data"]["request_token"].as_str().unwrap(),
                ),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let location = url::Url::parse(result["redirect"].as_str().unwrap()).unwrap();
        assert!(
            location
                .query_pairs()
                .any(|(k, v)| k == "code" && !v.is_empty())
        );
        assert!(
            location
                .query_pairs()
                .any(|(k, v)| k == "state" && v == state)
        );
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn dynamic_permissions_are_scoped_versioned_and_revoke_sessions() {
    let f = Fixture::new().await;
    let (super_cookie, super_csrf) = f.admin_login().await;
    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'admin');",
        vec![f.user.into()],
    )
    .await;
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![f.user.into()]).await;
    let second = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'permission-hidden','Hidden')",
        vec![second.into()],
    )
    .await;
    let router = f.router();
    async fn save(router: &Router, cookies: &str, id: Uuid, body: Value) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::post(format!("/dashboard/admins/{id}/permissions"))
                    .header("cookie", cookies)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }
    let (cookie, _, sid, _) = f.login(f.user).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    // Re-saving the role must preserve this session and its pending invitation.
    f.sql("INSERT INTO admin_permissions(user_id,permission) VALUES($1,'users.read'),($1,'users.create')", vec![f.user.into()]).await;
    let invitation = Uuid::now_v7();
    f.sql(
        "INSERT INTO enrollments(id,email,invitation,invited_by,token_hash,expires_at)
           VALUES($1,'pending@example.test',true,$2,$3,now()+interval '1 day')",
        vec![
            invitation.into(),
            f.user.into(),
            invitation.to_string().into(),
        ],
    )
    .await;
    let status = |id| user_center::service::admission::enrollment::progress(&f.state.db, id);
    assert_eq!(
        call(
            &router,
            &super_cookie,
            "/dashboard/admins",
            Some(&[
                ("csrf_token", &super_csrf),
                ("user_id", &f.user.to_string()),
                ("role", "admin")
            ])
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        status(invitation).await.unwrap().status,
        "pending_verification"
    );
    assert_eq!(
        get_json(&router, &cookie, "/dashboard/apps").await["data"]["apps"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        call(&router, &cookie, "/dashboard/admins", None).await.0,
        StatusCode::FORBIDDEN
    );
    let initial = user_center::service::administration::permissions::load(&f.state.db, f.user)
        .await
        .unwrap()
        .grants
        .revision;
    let mut input = json!({
        "csrf_token": super_csrf,
        "revision": initial,
        "global_permissions": ["users.read", "users.update", "audit.read"],
        "app_grants": [{
            "app_id": f.app,
            "permissions": [
                "apps.read", "clients.read", "clients.manage", "apps.members.read", "apps.members.manage"
            ]
        }]
    });
    assert_eq!(
        save(&router, &super_cookie, f.user, input.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(status(invitation).await.unwrap().status, "revoked");
    assert!(
        user_center::db::entity::sso_sessions::Entity::find_by_id(sid)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert_eq!(
        save(&router, &super_cookie, f.user, input.clone()).await.0,
        StatusCode::CONFLICT
    );
    let (cookie, csrf, sid, _) = f.login(f.user).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    let (status, body, _) = call(&router, &cookie, "/dashboard/apps", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["apps"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(&router, &cookie, &format!("/dashboard/apps/{second}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &router,
            &cookie,
            &format!("/dashboard/apps/{}/set-enabled", f.app),
            Some(&[("csrf_token", &csrf), ("enabled", "false")])
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            &cookie,
            &format!("/dashboard/users/{}", f.admin),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // HEAD uses the same object boundary, and profile access never exposes contact fields.
    let head = router
        .clone()
        .oneshot(
            Request::head(format!("/dashboard/apps/{second}"))
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::NOT_FOUND);
    let target = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username,email,phone) VALUES($1,'ordinary_target','private@example.test','+8613800123456')",
        vec![target.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,status)
         VALUES ($1,$4,'active'), ($2,$4,'disabled'), ($3,$4,'active')",
        vec![f.admin.into(), f.user.into(), target.into(), f.app.into()],
    )
    .await;
    let members = format!("/dashboard/apps/{}/members", f.app);
    for (cookies, filters, expected) in [
        (
            &super_cookie,
            "",
            vec![
                ("ordinary_target", "active"),
                ("workflow_admin", "active"),
                ("workflow_user", "disabled"),
            ],
        ),
        (
            &super_cookie,
            "?status=disabled",
            vec![("workflow_user", "disabled")],
        ),
        (&cookie, "", vec![("ordinary_target", "active")]),
        (&cookie, "?status=disabled", vec![]),
    ] {
        let (status, list, _) = call(&router, cookies, &format!("{members}{filters}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let mut rows: Vec<_> = list["data"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["username"].as_str().unwrap(),
                    row["status"].as_str().unwrap(),
                )
            })
            .collect();
        rows.sort_unstable();
        assert_eq!(rows, expected);
        assert_eq!(list["data"]["total_pages"], u64::from(!expected.is_empty()));
    }
    let (status, _, _) = call(
        &router,
        &cookie,
        &members,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "grant"),
            ("username", "workflow_admin"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, events, _) = call(
        &router,
        &cookie,
        &format!("/dashboard/audit?target={members}&outcome=failure"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = events["data"]["rows"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target"], members);
    let users = get_json(&router, &cookie, "/dashboard/users").await;
    assert_eq!(users["data"]["users"].as_array().unwrap().len(), 1);
    assert_eq!(users["data"]["users"][0]["email"], "***");
    // Searching must not turn masked contact fields into a substring oracle.
    for search in ["private", "13800123456"] {
        let path = format!("/dashboard/users?q={search}");
        let result = get_json(&router, &cookie, &path).await;
        assert!(result["data"]["users"].as_array().unwrap().is_empty());
        let result = get_json(&router, &super_cookie, &path).await;
        assert_eq!(result["data"]["users"].as_array().unwrap().len(), 1);
    }
    let result = get_json(&router, &cookie, "/dashboard/users?q=ordinary").await;
    assert_eq!(result["data"]["users"].as_array().unwrap().len(), 1);
    let edit = format!("/dashboard/users/{target}/edit");
    assert_eq!(
        call(
            &router,
            &cookie,
            &edit,
            Some(&[("csrf_token", &csrf), ("nickname", "Updated")])
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &router,
            &cookie,
            &edit,
            Some(&[("csrf_token", &csrf), ("email", "injected@example.test")])
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // Administrator edits must enforce the same contact format as self-service edits.
    for (field, invalid) in [("email", "invalid-address"), ("phone", "not-a-phone")] {
        let (status, _, _) = call(
            &router,
            &super_cookie,
            &edit,
            Some(&[("csrf_token", &super_csrf), (field, invalid)]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let unchanged = user_center::db::entity::users::Entity::find_by_id(target)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.email.as_deref(), Some("private@example.test"));
    assert_eq!(unchanged.phone.as_deref(), Some("+8613800123456"));
    let client_edit = format!("/dashboard/clients/{}/edit", f.client);
    let mut settings = vec![
        ("csrf_token", csrf.as_str()),
        ("client_type", "confidential"),
        ("name", "Updated"),
        ("redirect_uris", "https://client.example.test/callback"),
        ("post_logout_redirect_uris", ""),
        ("scopes", "openid"),
        ("grant_types", "authorization_code"),
        ("login_uri", ""),
        ("require_pkce", "false"),
        ("access_token_ttl", "7200"),
        ("refresh_token_ttl", "2592000"),
        ("id_token_ttl", "7200"),
    ];
    assert_eq!(
        call(&router, &cookie, &client_edit, Some(&settings))
            .await
            .0,
        StatusCode::OK
    );
    settings.push(("secret", "injected-secret"));
    assert_eq!(
        call(&router, &cookie, &client_edit, Some(&settings))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let audit=f.row("SELECT details FROM audit_events WHERE target=$1 AND outcome='success' AND details ? 'after_revision'",[format!("/dashboard/admins/{}/permissions",f.user).into()]).await;
    let revision = user_center::service::administration::permissions::load(&f.state.db, f.user)
        .await
        .unwrap()
        .grants
        .revision;
    let (status, listing, _) = call(&router, &super_cookie, "/dashboard/admins", None).await;
    assert_eq!(status, StatusCode::OK);
    let row = listing["data"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["user_id"] == f.user.to_string())
        .unwrap();
    assert_eq!(row["grants"]["revision"], revision);
    assert_eq!(
        row["grants"]["app_grants"][f.app.to_string()]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let path = format!("/dashboard/admins?page={}", u64::MAX);
    let (status, listing, _) = call(&router, &super_cookie, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listing["data"]["rows"], json!([]));
    assert!(revision > initial);
    assert_eq!(
        audit.try_get::<Value>("", "details").unwrap()["after_revision"],
        revision
    );
    let stale_grants = input.clone();
    input["revision"] = json!(revision);
    input["app_grants"] = json!([{ "app_id":second,"permissions":["clients.manage"]}]);
    assert_eq!(
        save(&router, &super_cookie, f.user, input.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    input["app_grants"] = json!([]);
    input["global_permissions"] = json!([]);
    let actor = database::management_actor(&f.state.db).await;
    let replacement = serde_json::from_value(input.clone()).unwrap();
    assert!(
        user_center::service::administration::permissions::replace(
            &f.state.db,
            &actor,
            f.user,
            replacement,
            Uuid::now_v7()
        )
        .await
        .is_err()
    );
    assert!(
        user_center::db::entity::sso_sessions::Entity::find_by_id(sid)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_eq!(
        save(&router, &super_cookie, f.user, input).await.0,
        StatusCode::OK
    );
    assert!(
        user_center::db::entity::sso_sessions::Entity::find_by_id(sid)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    for role in ["remove", "admin"] {
        let (status, _, _) = call(
            &router,
            &super_cookie,
            "/dashboard/admins",
            Some(&[
                ("csrf_token", &super_csrf),
                ("user_id", &f.user.to_string()),
                ("role", role),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        save(&router, &super_cookie, f.user, stale_grants).await.0,
        StatusCode::CONFLICT
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_sync_configuration_and_snapshot_require_app_authority() {
    let f = Fixture::new().await;
    let actor = database::management_actor(&f.state.db).await;
    user_center::service::admission::access::grant_app(&f.state.db, &actor, f.user, f.app)
        .await
        .unwrap();
    let router = f.router();
    let other_app = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'other-app','Other App')",
        vec![other_app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.admin.into(), other_app.into()],
    )
    .await;
    let tenant_id = async |user, app| {
        user_center::service::organizations::tenant_context::resolve(&f.state.db, user, app, None)
            .await
            .unwrap()
            .unwrap()
            .tenant_id
            .to_string()
    };
    let tenant = tenant_id(f.user, f.app).await;
    let other_tenant = tenant_id(f.admin, other_app).await;
    let sub = f.user.to_string();
    let other_sub = f.admin.to_string();
    let client_id = f.client.to_string();
    let query = async |path, filters: &[(&str, &str)]| {
        let mut fields = vec![
            ("client_id", client_id.as_str()),
            ("client_secret", f.secret.as_str()),
        ];
        fields.extend_from_slice(filters);
        call(&router, "", path, Some(&fields)).await
    };
    let (cookies, csrf) = f.admin_login().await;
    let path = format!("/dashboard/clients/{}/account-sync", f.client);
    let settings = async |cookies: &str, csrf: &str, enabled: &str, endpoint: &str| {
        call(
            &router,
            cookies,
            &path,
            Some(&[
                ("csrf_token", csrf),
                ("account_sync_enabled", enabled),
                ("account_sync_uri", endpoint),
            ]),
        )
        .await
        .0
    };
    assert_eq!(
        query("/api/accounts/sync", &[("sub", &sub)]).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        query("/api/tenants/list", &[]).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(settings(&cookies, &csrf, "true", "").await, StatusCode::OK);
    // The client has openid only. Workspace labels must not disclose profile data.
    let choices =
        user_center::service::organizations::tenant_context::choices(&f.state.db, f.user, f.app)
            .await
            .unwrap();
    assert_eq!(choices[0].name, "Personal workspace");
    for (point, list, fields, foreign_fields) in [
        (
            "/api/accounts/sync",
            "/api/accounts/sync/list",
            vec![("sub", sub.as_str())],
            vec![("sub", other_sub.as_str())],
        ),
        (
            "/api/tenants/sync",
            "/api/tenants/list",
            vec![("tenant_id", tenant.as_str())],
            vec![("tenant_id", other_tenant.as_str())],
        ),
        (
            "/api/tenants/membership/sync",
            "/api/tenants/membership/list",
            vec![("tenant_id", tenant.as_str()), ("sub", sub.as_str())],
            vec![
                ("tenant_id", other_tenant.as_str()),
                ("sub", other_sub.as_str()),
            ],
        ),
    ] {
        let (status, snapshot, _) = query(point, &fields).await;
        assert_eq!(status, StatusCode::OK, "{point}");
        assert_eq!(snapshot["active"], true, "{point}");
        assert!(!snapshot.to_string().contains("workflow_user"), "{point}");
        assert_eq!(
            query(point, &foreign_fields).await.0,
            StatusCode::NOT_FOUND,
            "{point}"
        );
        let (status, page, _) = query(list, &[]).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        assert_eq!(page, json!({"rows": [snapshot], "next": null}), "{list}");
    }
    let (status, page, _) = query("/api/tenants/list", &[("after_tenant_id", &tenant)]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page, json!({"rows": [], "next": null}));

    // Personal workspace access lapses with its owner's explicit grant,
    // even before the expiry worker runs. History is still queryable.
    f.sql(
        "UPDATE user_app_access SET explicit_until=now()-interval '1 second'
           WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    for list in ["/api/tenants/list", "/api/tenants/membership/list"] {
        let (_, page, _) = query(list, &[]).await;
        assert_eq!(page["rows"][0]["app_allowed"], true, "{page}");
        assert_eq!(page["rows"][0]["active"], false, "{page}");
    }
    f.sql(
        "UPDATE user_app_access SET explicit_until=NULL WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;

    // Query-only clients also keep scope management under super-admin control.
    let delegated = database::management_actor(&f.state.db).await;
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![delegated.session.user_id.into()],
    )
    .await;
    f.sql("INSERT INTO admin_app_permissions(user_id,app_id,permission) VALUES($1,$2,'apps.read'),($1,$2,'clients.read'),($1,$2,'clients.manage')",vec![delegated.session.user_id.into(),f.app.into()]).await;
    let current = user_center::db::entity::oauth_clients::Entity::find_by_id(f.client)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        user_center::service::applications::client::update(
            &f.state.db,
            &delegated,
            f.client,
            user_center::service::applications::client::ClientInput {
                service_introspection_enabled: None,
                client_type: current.r#type,
                name: current.name,
                login_uri: current.login_uri,
                redirect_uris: current.redirect_uris,
                post_logout_redirect_uris: current.post_logout_redirect_uris,
                scopes: vec!["openid".into(), "email".into()],
                grant_types: current.grant_types,
                require_pkce: current.require_pkce,
                access_token_ttl: current.access_token_ttl_seconds,
                refresh_token_ttl: current.refresh_token_ttl_seconds,
                id_token_ttl: current.id_token_ttl_seconds,
            },
        )
        .await,
        Err(user_center::service::ManagementError::Invalid("forbidden"))
    ));
    for (endpoint, status) in [
        ("http://127.0.0.1/sync", StatusCode::BAD_REQUEST),
        ("https://rp.example.test/sync", StatusCode::OK),
    ] {
        assert_eq!(settings(&cookies, &csrf, "true", endpoint).await, status);
    }
    let (status, snapshot, headers) = query("/api/accounts/sync", &[("sub", &sub)]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["active"], true);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(snapshot["profile"], json!({}));
    assert_eq!(
        call(
            &router,
            "",
            "/api/accounts/sync",
            Some(&[
                ("sub", &f.user.to_string()),
                ("client_id", &f.client.to_string()),
                ("client_secret", "wrong")
            ])
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (user_cookies, user_csrf, _, _) = f.login(f.user).await;
    assert_eq!(
        settings(&user_cookies, &user_csrf, "false", "").await,
        StatusCode::FORBIDDEN
    );
    let view = get_json(&router, &cookies, "/dashboard/account-sync-deliveries").await;
    let sync_rows = view["rows"].as_array().unwrap();
    assert_eq!(sync_rows.len(), 2);
    assert!(sync_rows.iter().any(|row| row["kind"] == "sync.requested"));
    assert!(
        sync_rows
            .iter()
            .any(|row| row["kind"] == "tenant.membership.changed")
    );
    // User status changes affect both account and historical tenant membership projections.
    for (status, expected_events) in [("disabled", 2), ("active", 3)] {
        f.sql(
            "UPDATE users SET status=$2::user_status WHERE id=$1",
            vec![f.user.into(), status.into()],
        )
        .await;
        let view = get_json(&router, &cookies, "/dashboard/account-sync-deliveries").await;
        let rows = view["rows"].as_array().unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row["kind"] == "tenant.membership.changed")
                .count(),
            expected_events
        );
    }
    // Credentials for a push client remain under super-admin control.
    f.sql(
        "INSERT INTO admin_app_permissions(user_id,app_id,permission) VALUES($1,$2,'clients.secret.rotate')",
        vec![delegated.session.user_id.into(), f.app.into()],
    )
    .await;
    assert!(matches!(
        user_center::service::applications::client::reset_secret(&f.state.db, &delegated, f.client)
            .await,
        Err(user_center::service::ManagementError::Invalid("forbidden"))
    ));
    assert!(matches!(
        user_center::service::applications::client::rotate_secret(
            &f.state.db,
            &delegated,
            f.client,
            60
        )
        .await,
        Err(user_center::service::ManagementError::Invalid("forbidden"))
    ));
    user_center::service::applications::client::set_enabled(
        &f.state.db,
        &delegated,
        f.client,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        query("/api/accounts/sync", &[("sub", &sub)]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(matches!(
        user_center::service::applications::client::set_enabled(
            &f.state.db,
            &delegated,
            f.client,
            true
        )
        .await,
        Err(user_center::service::ManagementError::Invalid("forbidden"))
    ));
    user_center::service::applications::client::set_enabled(&f.state.db, &actor, f.client, true)
        .await
        .unwrap();
    assert_eq!(settings(&cookies, &csrf, "false", "").await, StatusCode::OK);
    assert_eq!(
        query("/api/accounts/sync/list", &[]).await.0,
        StatusCode::FORBIDDEN
    );
    // Public browser clients have no credentials for server-side provisioning.
    f.sql(
        "UPDATE oauth_clients SET type='public',secret_hash=NULL WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(
        settings(&cookies, &csrf, "true", "").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &router,
            "",
            "/api/accounts/sync",
            Some(&[
                ("sub", &f.user.to_string()),
                ("client_id", &f.client.to_string())
            ])
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_sync_lookup_and_search_respect_projection_visibility() {
    let f = Fixture::new().await;
    let second = Uuid::now_v7();
    let disabled = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username) VALUES($1,'workflow_second'),($2,'workflow_disabled')",
        vec![second.into(), disabled.into()],
    )
    .await;
    f.sql(
        "UPDATE users SET nickname='项目成员' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,status) VALUES
         ($1,$4,'active'),($2,$4,'active'),($3,$4,'disabled')",
        vec![f.user.into(), second.into(), disabled.into(), f.app.into()],
    )
    .await;
    let (secret, secret_hash) = pero_utils::crypto::generate_client_secret();
    f.sql(
        "UPDATE oauth_clients SET account_sync_enabled=true,scopes=ARRAY['openid','profile'],secret_hash=$2 WHERE id=$1",
        vec![f.client.into(), secret_hash.into()],
    )
    .await;
    let router = f.router();
    let client_id = f.client.to_string();
    let request = async |path: &str, filters: &[(&str, &str)]| {
        let mut fields = vec![
            ("client_id", client_id.as_str()),
            ("client_secret", secret.as_str()),
        ];
        fields.extend_from_slice(filters);
        call(&router, "", path, Some(&fields)).await
    };
    let point = "/api/accounts/sync";
    let list = "/api/accounts/sync/list";
    let malformed = Request::post(list)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("active=invalid"))
        .unwrap();
    let rejected = router.clone().oneshot(malformed).await.unwrap();
    assert!(rejected.status().is_client_error());
    assert_eq!(rejected.headers()["cache-control"], "no-store");

    let sub = f.user.to_string();
    let (status, result, headers) = request(point, &[("username", " WORKFLOW_USER ")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(result, request(point, &[("sub", &sub)]).await.1);
    assert_eq!(result["profile"]["preferred_username"], "workflow_user");
    assert!(result["profile"].get("email").is_none());
    for username in ["workflow_us", "workflow_admin", "workflow_disabled"] {
        assert_eq!(
            request(point, &[("username", username)]).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(request(point, &[]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        request(point, &[("sub", &sub), ("username", "workflow_user")])
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let filters = [("search", "WORKFLOW_"), ("active", "true"), ("limit", "1")];
    let (status, first, headers) = request(list, &filters).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(first, json!({"rows": [result], "next": sub}));
    let cursor = first["next"].as_str().unwrap();
    let (_, next, _) = request(
        list,
        &[
            filters[0],
            filters[1],
            filters[2],
            ("after_user_id", cursor),
        ],
    )
    .await;
    assert_eq!(next["rows"].as_array().unwrap().len(), 1);
    assert_eq!(next["rows"][0]["sub"], second.to_string());
    assert_eq!(next["next"], Value::Null);
    assert_eq!(
        request(list, &[("search", "项目")]).await.1["rows"][0]["sub"],
        sub
    );
    for term in [
        "%",
        "workflow_admin",
        "workflow_disabled",
        "member@example.test",
    ] {
        assert_eq!(
            request(list, &[("search", term)]).await.1,
            json!({"rows": [], "next": null})
        );
    }
    let (_, inactive, _) = request(list, &[("active", "false")]).await;
    assert_eq!(inactive["rows"].as_array().unwrap().len(), 1);
    assert_eq!(inactive["rows"][0]["sub"], disabled.to_string());
    assert_eq!(inactive["rows"][0]["profile"], json!({}));
    assert_eq!(
        request(list, &[]).await.1["rows"].as_array().unwrap().len(),
        3
    );
    for filter in [("search", "  "), ("limit", "0"), ("limit", "101")] {
        assert_eq!(request(list, &[filter]).await.0, StatusCode::BAD_REQUEST);
    }

    f.sql(
        "UPDATE oauth_clients SET scopes=ARRAY['openid'] WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(
        request(point, &[("username", "workflow_user")]).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(request(list, &filters).await.0, StatusCode::FORBIDDEN);
    assert_eq!(request(point, &[("sub", &sub)]).await.0, StatusCode::OK);
    assert_eq!(request(list, &[]).await.0, StatusCode::OK);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn native_introspection_shares_live_roles_only_with_the_same_app_backend() {
    let mut f = Fixture::new().await;
    std::sync::Arc::make_mut(&mut f.state.config)
        .sso
        .mfa_max_age_seconds = 420;
    let native = Uuid::now_v7();
    let sibling = Uuid::now_v7();
    let foreign_app = Uuid::now_v7();
    let foreign_native = Uuid::now_v7();
    let mfa_client = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'foreign-native-app','Foreign')",
        vec![foreign_app.into()],
    )
    .await;
    // Only the second app requires MFA, so the original token stays active until rotation.
    for app in [f.app, foreign_app] {
        f.sql(
            "INSERT INTO user_app_access(user_id,app_id,require_mfa) VALUES($1,$2,$3)",
            vec![f.user.into(), app.into(), (app == foreign_app).into()],
        )
        .await;
    }
    for (id, app) in [(native, f.app), (foreign_native, foreign_app)] {
        f.sql("INSERT INTO oauth_clients(id,app_id,identifier,type,redirect_uris,scopes,require_pkce) VALUES($1,$2,$3,'public',ARRAY['com.example.native:/oauth2/callback'],ARRAY['openid']::text[],true)", vec![id.into(),app.into(),id.to_string().into()]).await;
    }
    f.sql("INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce) VALUES($1,$2,$3,'private-sibling-hash','confidential',ARRAY['https://sibling.example.test/callback'],ARRAY['openid']::text[],false)", vec![sibling.into(),f.app.into(),sibling.to_string().into()]).await;
    let redirect_uri = "https://client.example.test/callback";
    f.sql(
        "INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce)
         SELECT $1,$2,$3,secret_hash,type,ARRAY[$4],scopes,false FROM oauth_clients WHERE id=$5",
        vec![mfa_client.into(), foreign_app.into(), mfa_client.to_string().into(), redirect_uri.into(), f.client.into()],
    ).await;
    f.sql(
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![f.user.into(), mfa_client.into()],
    )
    .await;
    let key = user_center::db::helper::signing_key::find_active_signing_key(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    user_center::db::crypto_expr::update_signing_key_private_key(
        &f.state.db,
        include_str!("../../../tests/fixtures/rsa-private.pem"),
        key.key.id,
    )
    .await
    .unwrap();
    let totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    f.sql(
        "INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",
        vec![f.user.into(), totp_secret.into()],
    ).await;
    let (cookies, csrf, sid, raw) = f.login(f.user).await;
    let token = f.token_for(sid, &native.to_string()).await;
    let router = f.router();
    let backend = f.client.to_string();
    let mfa_client = mfa_client.to_string();
    let inspect_for = async |client: &str, token: &str| {
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", client),
                ("client_secret", &f.secret),
                ("token", token),
            ]),
        )
        .await
    };
    let inspect = async |token: &str| inspect_for(&backend, token).await;
    let (status, result, headers) = inspect(&token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["active"], true);
    assert_eq!(result["client_id"], native.to_string());
    assert_eq!(result["aud"], native.to_string());
    assert_eq!(result["sub"], f.user.to_string());
    assert_eq!(result["is_superadmin"], false);
    assert_eq!(result["mfa_verified"], false);
    assert_eq!(result.get("mfa_verified_at"), Some(&Value::Null));
    assert_eq!(result.get("mfa_valid_for_seconds"), Some(&Value::Null));
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(inspect(&f.token(sid).await).await.1["active"], true);

    // The native refresh token is still private to its original client.
    let refresh = "native-refresh-token";
    f.sql("INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5,ARRAY['openid']::text[],now()+interval '1 hour')", vec![pero_utils::crypto::sha256_hex(refresh).into(),f.user.into(),f.app.into(),native.into(),sid.into()]).await;
    assert_eq!(inspect(refresh).await.1, json!({"active":false}));

    // The live role grant is visible before the session completes MFA.
    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![f.user.into()],
    )
    .await;
    let primary_only = inspect(&token).await.1;
    assert_eq!(primary_only["active"], true);
    assert_eq!(primary_only["is_superadmin"], true);
    assert_eq!(primary_only["mfa_verified"], false);
    let (_, _, other_sid, _) = f.login(f.user).await;
    let other_token = f.token_for(other_sid, &native.to_string()).await;

    let authorize = format!(
        "/oauth2/authorize?client_id={mfa_client}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid"
    );
    let (_, challenge, headers) = call(&router, &cookies, &authorize, None).await;
    assert!(
        challenge["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/sso/mfa?")
    );
    let nonce_name = f.state.cookie_factory().nonce_cookie_name();
    let nonce = headers
        .get_all("set-cookie")
        .iter()
        .find_map(|header| {
            let cookie = Cookie::parse(header.to_str().unwrap()).unwrap();
            (cookie.name() == nonce_name).then(|| cookie.value().to_owned())
        })
        .unwrap();
    let (resume, headers) =
        verify_mfa_and_resume(&router, &cookies, &csrf, totp_secret, &challenge).await;
    let resume = resume.as_str();
    assert_eq!(inspect(&token).await.1, json!({"active":false}));
    let session_cookie = Cookie::parse(headers["set-cookie"].to_str().unwrap()).unwrap();
    let resumed_cookies = format!(
        "{}={}; {nonce_name}={nonce}",
        session_cookie.name(),
        session_cookie.value()
    );
    let authorized = get_json(&router, &resumed_cookies, resume).await;
    let callback = url::Url::parse(authorized["redirect"].as_str().unwrap()).unwrap();
    let code = callback
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1;
    let (status, tokens, _) = call(
        &router,
        "",
        "/api/oauth2/token",
        Some(&[
            ("grant_type", "authorization_code"),
            ("client_id", &mfa_client),
            ("client_secret", &f.secret),
            ("code", &code),
            ("redirect_uri", redirect_uri),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let new_token = tokens["access_token"].as_str().unwrap();
    let verified_session = f
        .state
        .session_service()
        .validate(session_cookie.value())
        .await
        .unwrap()
        .unwrap();
    let mfa_verified_at =
        user_center::db::entity::sso_sessions::Entity::find_by_id(verified_session.id)
            .one(&f.state.db)
            .await
            .unwrap()
            .unwrap()
            .mfa_verified_at
            .unwrap()
            .unix_timestamp();
    let mfa_window = f.state.config.sso.mfa_max_age_seconds;
    let after_mfa = inspect_for(&mfa_client, new_token).await.1;
    assert_eq!(after_mfa["active"], true);
    assert_eq!(after_mfa["is_superadmin"], true);
    assert_eq!(after_mfa["mfa_verified"], true);
    assert_eq!(after_mfa["mfa_verified_at"], mfa_verified_at);
    assert_eq!(after_mfa["mfa_valid_for_seconds"], mfa_window);
    let other_session = inspect(&other_token).await.1;
    assert_eq!(other_session["active"], true);
    assert_eq!(other_session["is_superadmin"], true);
    assert_eq!(other_session["mfa_verified"], false);
    assert_eq!(other_session.get("mfa_verified_at"), Some(&Value::Null));

    let stale_mfa_at =
        time::OffsetDateTime::from_unix_timestamp(mfa_verified_at - mfa_window - 1).unwrap();
    f.sql(
        "UPDATE sso_sessions SET mfa_verified_at=$2 WHERE id=$1",
        vec![verified_session.id.into(), stale_mfa_at.into()],
    )
    .await;
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    let after_demotion = inspect_for(&mfa_client, new_token).await.1;
    assert_eq!(after_demotion["active"], true);
    assert_eq!(after_demotion["is_superadmin"], false);
    assert_eq!(after_demotion["mfa_verified"], true);
    assert_eq!(
        after_demotion["mfa_verified_at"],
        stale_mfa_at.unix_timestamp()
    );
    assert_eq!(after_demotion["mfa_valid_for_seconds"], mfa_window);
    f.sql(
        "DELETE FROM admin_roles WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(
        inspect_for(&mfa_client, new_token).await.1["is_superadmin"],
        false
    );

    for client in [foreign_native, sibling] {
        assert_eq!(
            inspect(&f.token_for(verified_session.id, &client.to_string()).await)
                .await
                .1,
            json!({"active":false})
        );
    }
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[("client_id", &native.to_string()), ("token", &other_token),])
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &backend),
                ("client_secret", "wrong-secret"),
                ("token", &other_token),
            ])
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    f.state
        .session_service()
        .revoke_login_state(verified_session.id, "native-test")
        .await
        .unwrap();
    assert_eq!(
        inspect_for(&mfa_client, new_token).await.1,
        json!({"active":false})
    );
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_none()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn groups_and_temporary_access_share_one_membership() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let app = f.router();
    let post = async |url: &str, body: Value| {
        let (status, value, _) = call(
            &app,
            &admin,
            url,
            Some(&[("csrf_token", &csrf), ("change", &body.to_string())]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{url} {value}");
        value["data"].clone()
    };
    let group = post(
        "/dashboard/groups",
        json!({"action":"create","code":"eng","name":"Engineering"}),
    )
    .await;
    let url = format!("/dashboard/groups/{}", group["id"].as_str().unwrap());
    let change = async |revision: i64, action: &str, ids: Vec<Uuid>| {
        let mut body = json!({"action":action,"revision":revision,"ids":ids});
        let preview = post(&url, body.clone()).await;
        if revision < 2 {
            assert_eq!(preview["after"], json!([]), "disabled group");
        }
        body["preview_digest"] = preview["preview_digest"].clone();
        post(&url, body).await;
    };
    change(0, "add_member", vec![f.user]).await;
    change(1, "add_app", vec![f.app]).await;
    change(2, "enable", vec![]).await;
    let group_id = group["id"].as_str().unwrap();
    let invite = async |email: &str| {
        post_form(
            &app,
            &admin,
            "/dashboard/invitations",
            &[
                ("csrf_token", &csrf),
                ("group", group_id),
                ("email", email),
                ("delivery", "manual"),
            ],
        )
        .await
    };
    assert_eq!(
        invite("member@example.test").await["error"],
        "enrollment_existing_group_invitee"
    );
    let mut disable = json!({"action":"disable","revision":3});
    let preview = post(&url, disable.clone()).await;
    disable["preview_digest"] = preview["preview_digest"].clone();
    let invitation = invite("new@example.test").await;
    // A new invitation changes what disabling the group would revoke.
    let stale = post_form(
        &app,
        &admin,
        &url,
        &[("csrf_token", &csrf), ("change", &disable.to_string())],
    )
    .await;
    assert_eq!(stale["error"], "access_preview_changed");
    let link = url::Url::parse(invitation["data"]["secret"].as_str().unwrap()).unwrap();
    let token = database::link_token(&link).to_owned();
    assert_eq!(
        invite("new@example.test").await["error"],
        "enrollment_invitation_exists"
    );
    for page in [
        "/dashboard/groups",
        &url,
        &format!("{url}?kind=app"),
        &format!("{url}/candidates?kind=app"),
    ] {
        let (status, data, _) = call(&app, &admin, page, None).await;
        assert_eq!(status, StatusCode::OK, "{page} {data}");
    }
    let members = format!("/dashboard/apps/{}/members", f.app);
    let page = get_json(&app, &admin, &members).await;
    assert_eq!(
        page["data"]["rows"][0]["access"]["groups"][0]["name"], "Engineering",
        "{page}"
    );
    let end = (time::OffsetDateTime::now_utc() + time::Duration::hours(3))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let (status, v, _) = call(
        &app,
        &admin,
        &members,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "grant"),
            ("username", "workflow_user"),
            ("expires_at", &end),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let access = async || {
        user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
            .await
            .unwrap()
    };
    assert!(access().await.unwrap().explicit_until.is_none());
    change(3, "remove_member", vec![f.user]).await;
    let remaining = access().await.unwrap();
    assert!(remaining.explicit_until.is_some());
    assert_eq!(remaining.token_version, 0);
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    assert!(access().await.unwrap().reminder_id.is_some());
    let queued = async || {
        f.state
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT id FROM notification_outbox WHERE user_id=$1 AND kind='app_access_expiring'",
                [f.user.into()],
            ))
            .await
            .unwrap()
            .len()
    };
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    assert_eq!(queued().await, 1);
    // A cancelled reminder must not suppress delivery to the new verified address.
    f.sql(
        "UPDATE users SET email='replacement@example.test',email_verified_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(queued().await, 0);
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    assert_eq!(queued().await, 1);
    f.sql(
        "UPDATE user_app_access SET direct_expires_at=now(),explicit_until=now() WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(queued().await, 0);
    assert!(access().await.is_none());
    let without_source = format!("{members}?status=none");
    let page = get_json(&app, &admin, &without_source).await;
    assert_eq!(page["data"]["rows"][0]["access"]["origin"], "none");

    // A retired app's expired binding stays in group history but is not part of this grant.
    f.sql("WITH retired AS (INSERT INTO apps(code,name,status) VALUES('old','Old','disabled') RETURNING id)
        INSERT INTO access_group_apps(group_id,app_id,granted_by,granted_at,expires_at)
        SELECT g.id,r.id,$1,now()-interval '2 days',now()-interval '1 day'
        FROM retired r CROSS JOIN access_groups g",vec![f.admin.into()]).await;
    f.sql("UPDATE oauth_clients SET account_sync_enabled=true,account_sync_uri='https://example.test/events' WHERE id=$1",vec![f.client.into()]).await;
    f.sql("DELETE FROM account_sync_deliveries", vec![]).await;
    // Regrant before the worker settles expiry. The preview must not enqueue extra events.
    change(4, "add_member", vec![f.user]).await;
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    assert_eq!(access().await.unwrap().token_version, 1);
    let events = f
        .row(
            "SELECT array_agg(kind ORDER BY kind) AS kinds,
           (SELECT count(*) FROM audit_events WHERE action='app.access.expired') AS expiries
         FROM account_sync_deliveries",
            [],
        )
        .await;
    assert_eq!(
        events.try_get::<Vec<String>>("", "kinds").unwrap(),
        [
            "membership.granted",
            "membership.revoked",
            "tenant.membership.changed",
            "tenant.membership.changed"
        ]
    );
    assert_eq!(events.try_get::<i64>("", "expiries").unwrap(), 1);
    change(5, "remove_member", vec![f.user]).await;
    let page = get_json(&app, &admin, &without_source).await;
    assert_eq!(page["data"]["rows"][0]["user_id"], f.user.to_string());
    let page = get_json(&app, &admin, &format!("{members}?status=disabled")).await;
    assert_eq!(page["data"]["rows"], json!([]));
    change(6, "add_member", vec![f.user]).await;
    let revoke = async |revision: i64| {
        call(
            &app,
            &admin,
            &members,
            Some(&[
                ("csrf_token", &csrf),
                ("action", "revoke"),
                ("user_id", &f.user.to_string()),
                ("access_revision", &revision.to_string()),
            ]),
        )
        .await
    };
    let revision = access().await.unwrap().access_revision;
    assert_eq!(revoke(revision - 1).await.0, StatusCode::CONFLICT);
    let (status, result, _) = revoke(revision).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let page = get_json(&app, &admin, &members).await;
    assert_eq!(page["data"]["rows"][0]["access"]["origin"], "blocked");

    // A new group grant must not be activated by an unblock from a stale page.
    change(7, "remove_member", vec![f.user]).await;
    let page = get_json(&app, &admin, &members).await;
    let unblock = async |page: &Value| {
        call(
            &app,
            &admin,
            &members,
            Some(&[
                ("csrf_token", &csrf),
                ("action", "unblock"),
                ("user_id", &f.user.to_string()),
                (
                    "access_revision",
                    &page["data"]["rows"][0]["access"]["revision"].to_string(),
                ),
            ]),
        )
        .await
    };
    change(8, "add_member", vec![f.user]).await;
    assert_eq!(unblock(&page).await.1["error"], "access_revision_conflict");
    assert!(access().await.is_none());
    let page = get_json(&app, &admin, &members).await;
    assert_eq!(unblock(&page).await.0, StatusCode::OK);
    assert!(access().await.unwrap().direct_source.is_none());

    // The disabled application still allows a shorter term, but no extension.
    f.sql(
        "UPDATE apps SET status='disabled' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let mut term = json!({"action":"term_app","revision":9,"ids":[f.app],"reason":"wind down","expires_at":end});
    let preview = post(&url, term.clone()).await;
    term["preview_digest"] = preview["preview_digest"].clone();
    post(&url, term).await;
    let extend = json!({"action":"term_app","revision":10,"ids":[f.app],"reason":"extend"});
    let result = post_form(
        &app,
        &admin,
        &url,
        &[("csrf_token", &csrf), ("change", &extend.to_string())],
    )
    .await;
    assert_eq!(result["error"], "group_relation_conflict");
    // A failed group grant must not create a standalone account or consume the link.
    use user_center::service::admission::enrollment;
    let id = enrollment::verify(&f.state, &token).await.unwrap();
    let input = enrollment::FinalizeInput {
        username: "group_pending",
        password: "ValidPass123!",
        ..Default::default()
    };
    assert!(matches!(
        enrollment::finalize(&f.state, &token, input, None, None).await,
        Err(user_center::service::ManagementError::Invalid(
            "invalid_app_id"
        ))
    ));
    assert!(
        user_center::db::helper::user::find_by_identifier(&f.state.db, "username", "group_pending")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        enrollment::progress(&f.state.db, id).await.unwrap().status,
        "ready"
    );
    let mut disable = json!({"action":"disable","revision":10});
    let preview = post(&url, disable.clone()).await;
    assert_eq!(preview["revoked_invitations"], 1);
    disable["preview_digest"] = preview["preview_digest"].clone();
    post(&url, disable).await;
    assert_eq!(
        enrollment::progress(&f.state.db, id).await.unwrap().status,
        "revoked"
    );
    assert_eq!(
        invite("new@example.test").await["error"],
        "enrollment_unavailable"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn renewal_requires_approval_and_preserves_the_original_deadline_until_approved() {
    use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let (user, nonce, _, _) = f.login(f.user).await;
    let app = f.router();
    let members = format!("/dashboard/apps/{}/members", f.app);
    let portal = format!("/account/applications/{}", f.app);
    let start = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let end = |hours| (start + Duration::hours(hours)).format(&Rfc3339).unwrap();
    let grant = async || {
        let (status, result, _) = call(
            &app,
            &admin,
            &members,
            Some(&[
                ("action", "grant"),
                ("csrf_token", &csrf),
                ("username", "workflow_user"),
                ("expires_at", &end(1)),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{result}");
    };
    grant().await;
    f.sql(
        "UPDATE registration_policies SET approval_required=true",
        vec![],
    )
    .await;
    let renew = async |hours| {
        let (status, result, _) = call(
            &app,
            &user,
            &portal,
            Some(&[
                ("action", "renew"),
                ("csrf_token", &nonce),
                ("requested_until", &end(hours)),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{result}");
    };
    renew(3).await;
    grant().await; // Retrying the same grant must leave the renewal actionable.
    let page = get_json(&app, &admin, &members).await;
    let pending = &page["data"]["requests"][0];
    assert_eq!(pending["current_until"], end(1), "{page}");
    let approve = async |until: String| {
        call(
            &app,
            &admin,
            &members,
            Some(&[
                ("csrf_token", &csrf),
                ("action", "approve"),
                ("request_id", pending["id"].as_str().unwrap()),
                ("expires_at", &until),
            ]),
        )
        .await
    };
    assert_eq!(approve(end(4)).await.1["error"], "invalid_expiry");
    assert_eq!(approve(end(2)).await.0, StatusCode::OK);
    let requests = get_json(&app, &user, "/account/requests").await;
    assert_eq!(requests["data"]["applications"][0]["until"], end(2));

    renew(4).await;
    // A partial extension moves the renewal deadline, a sufficient one closes it.
    for hours in [3, 5] {
        let page = get_json(&app, &admin, &members).await;
        let revision = page["data"]["rows"][0]["access"]["revision"].to_string();
        let (status, result, _) = call(
            &app,
            &admin,
            &members,
            Some(&[
                ("csrf_token", &csrf),
                ("action", "set_expiry"),
                ("user_id", &f.user.to_string()),
                ("access_revision", &revision),
                ("expires_at", &end(hours)),
                ("reason", "project extended"),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let page = get_json(&app, &admin, &members).await;
        let requests = &page["data"]["requests"];
        if hours == 3 {
            assert_eq!(requests[0]["current_until"], end(3));
        } else {
            assert_eq!(*requests, json!([]));
        }
    }
    let requests = get_json(&app, &user, "/account/requests").await;
    assert_eq!(requests["data"]["applications"][0]["status"], "closed");

    // The last grant can expire between opening the page and confirming withdrawal.
    f.sql(
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![f.user.into(), f.client.into()],
    )
    .await;
    f.sql(
        "UPDATE user_app_access SET direct_expires_at=now(),explicit_until=now() WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    let (status, _, _) = call(
        &app,
        &user,
        &portal,
        Some(&[("action", "leave"), ("csrf_token", &nonce)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = get_json(&app, &admin, &members).await;
    assert_eq!(page["data"]["rows"][0]["access"]["origin"], "blocked");
    assert!(
        f.state
            .db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT 1 FROM user_consents"
            ))
            .await
            .unwrap()
            .is_none()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn direct_grant_after_expiry_does_not_approve_an_old_renewal() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let (user, nonce, _, _) = f.login(f.user).await;
    let request = Uuid::now_v7();
    let router = f.router();
    f.sql(
        "WITH expired AS (
           INSERT INTO user_app_access(user_id,app_id,direct_granted_at,direct_expires_at,explicit_until)
           VALUES ($1,$2,now()-interval '1 day',now(),now()) RETURNING direct_expires_at
         )
         INSERT INTO application_access_requests(id,user_id,app_id,intent,renewal_base,requested_until)
         SELECT $3,$1,$2,'renew',direct_expires_at,now()+interval '2 days' FROM expired",
        vec![f.user.into(), f.app.into(), request.into()],
    ).await;
    // A stale browser cannot withdraw a lapsed renewal before the worker settles it.
    let result = post_form(
        &router,
        &user,
        &format!("/account/applications/{}", f.app),
        &[
            ("csrf_token", &nonce),
            ("action", "withdraw"),
            ("request_id", &request.to_string()),
        ],
    )
    .await;
    assert_eq!(result["error"], "request_not_pending", "{result}");
    let end = (time::OffsetDateTime::now_utc() + time::Duration::days(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let (status, result, _) = call(
        &router,
        &admin,
        &format!("/dashboard/apps/{}/members", f.app),
        Some(&[
            ("csrf_token", &csrf),
            ("action", "grant"),
            ("username", "workflow_user"),
            ("expires_at", &end),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let row = f
        .row(
            "SELECT r.status,r.decided_by IS NULL AND r.approved_until IS NULL AS undecided,
                r.updated_at=r.renewal_base AS closed_at_expiry,a.direct_source
         FROM application_access_requests r JOIN user_app_access a USING(user_id,app_id)",
            [],
        )
        .await;
    assert_eq!(row.try_get::<String>("", "status").unwrap(), "closed");
    assert!(row.try_get::<bool>("", "undecided").unwrap());
    assert!(row.try_get::<bool>("", "closed_at_expiry").unwrap());
    assert_eq!(row.try_get::<String>("", "direct_source").unwrap(), "admin");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn extended_grants_are_isolated_and_single_use() {
    let f = Fixture::new().await;
    let key = user_center::db::helper::signing_key::find_active_signing_key(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    user_center::db::crypto_expr::update_signing_key_private_key(
        &f.state.db,
        include_str!("../../../tests/fixtures/rsa-private.pem"),
        key.key.id,
    )
    .await
    .unwrap();
    let router = f.router();
    let machine = Uuid::now_v7().to_string();
    let actor = database::management_actor(&f.state.db).await;
    let secret = user_center::service::applications::client::create(
        &f.state.db,
        &actor,
        f.app,
        &machine,
        user_center::service::applications::client::ClientInput {
            client_type: user_center::db::enums::OauthClientType::Confidential,
            service_introspection_enabled: None,
            name: None,
            login_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: vec![],
            scopes: vec!["svc.test.read".into()],
            grant_types: vec!["client_credentials".into()],
            require_pkce: false,
            access_token_ttl: 300,
            refresh_token_ttl: 7200,
            id_token_ttl: 7200,
        },
    )
    .await
    .unwrap()
    .unwrap();
    let machine_form = [
        ("client_id", machine.as_str()),
        ("client_secret", secret.as_str()),
        ("grant_type", "client_credentials"),
        ("scope", "svc.test.read"),
    ];
    for id in [machine.as_str(), "unknown-client"] {
        let form = [
            ("client_id", id),
            ("client_secret", "invalid"),
            machine_form[2],
        ];
        let (status, error, headers) = call(&router, "", "/api/oauth2/token", Some(&form)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.contains_key("www-authenticate"));
        assert_eq!(error["error"], "invalid_client");
        assert_eq!(error["error_description"], "Client authentication failed");
    }
    let (status, tokens, _) = call(&router, "", "/api/oauth2/token", Some(&machine_form)).await;
    assert_eq!(status, 200, "{tokens}");
    assert!(tokens.get("refresh_token").is_none() && tokens.get("id_token").is_none());
    let inspect = [
        machine_form[0],
        machine_form[1],
        ("token", tokens["access_token"].as_str().unwrap()),
    ];
    let claims = post_form(&router, "", "/api/oauth2/introspect", &inspect).await;
    let owner = f.client.to_string();
    let service_check = [
        ("client_id", owner.as_str()),
        ("client_secret", f.secret.as_str()),
        inspect[2],
    ];
    assert_eq!(
        post_form(&router, "", "/api/oauth2/introspect", &service_check).await["active"],
        false
    );
    f.sql(
        "UPDATE oauth_clients SET service_introspection_enabled=true WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(
        post_form(&router, "", "/api/oauth2/introspect", &service_check).await["active"],
        true
    );
    assert_eq!(claims["principal_type"], "service", "{claims}");
    assert!(claims.get("tenant_id").is_none());
    assert_eq!(
        call(&router, "", "/api/oauth2/revoke", Some(&inspect))
            .await
            .0,
        200
    );
    assert_eq!(
        post_form(&router, "", "/api/oauth2/introspect", &inspect).await["active"],
        false
    );
    let grant = "urn:ietf:params:oauth:grant-type:device_code";
    f.sql("INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types) VALUES($1,'console','public','{}',ARRAY[$2::text,'refresh_token']::text[])",vec![f.app.into(),grant.into()]).await;
    f.sql("INSERT INTO registration_policies(app_id,mode,approval_required,first_login_auto_access) VALUES($1,'self_service',false,true)",vec![f.app.into()]).await;
    f.state
        .db
        .execute_unprepared(
            "UPDATE apps SET tenant_mode='both',organization_auto_access=true;
         INSERT INTO tenants(kind,name) VALUES('organization','Team');
         INSERT INTO tenant_members(tenant_id,user_id,role)
         SELECT t.id,u.id,'member' FROM tenants t CROSS JOIN users u
         WHERE t.kind='organization' AND u.username='workflow_user';
         UPDATE registration_policies SET emergency_stop=true WHERE app_id IS NULL;",
        )
        .await
        .unwrap();
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let (status, start, _) = call(
        &router,
        "",
        "/api/oauth2/device_authorization",
        Some(&[("client_id", "console")]),
    )
    .await;
    assert_eq!(status, 200, "{start}");
    let poll = [
        ("client_id", "console"),
        ("grant_type", grant),
        ("device_code", start["device_code"].as_str().unwrap()),
    ];
    let token = "/api/oauth2/token";
    assert_eq!(
        post_form(&router, "", token, &poll).await["error"],
        "slow_down"
    );
    f.sql(
        "UPDATE device_authorizations SET next_poll_at=now()",
        vec![],
    )
    .await;
    // Two simultaneous polls must serialize on the same pending request.
    let (first, second) = tokio::join!(
        call(&router, "", token, Some(&poll)),
        call(&router, "", token, Some(&poll))
    );
    let errors = [&first.1["error"], &second.1["error"]];
    assert!(errors.iter().any(|&e| e == "authorization_pending"));
    assert!(errors.iter().any(|&e| e == "slow_down"));
    let lookup = [
        ("action", "lookup"),
        ("csrf_token", &csrf),
        ("user_code", start["user_code"].as_str().unwrap()),
    ];
    let paused = post_form(&router, &cookies, "/device", &lookup).await;
    assert_eq!(paused["data"]["preview"]["choices"], json!([]));
    f.sql(
        "UPDATE registration_policies SET emergency_stop=false WHERE app_id IS NULL",
        vec![],
    )
    .await;
    let page = post_form(&router, &cookies, "/device", &lookup).await;
    let preview = &page["data"]["preview"];
    assert_eq!(preview["first_login"], true, "{page}");
    assert_eq!(preview["choices"][0]["kind"], "personal");
    assert_eq!(preview["choices"][1]["kind"], "organization");
    assert_eq!(preview["allows_refresh"], true);
    let decision = [
        ("action", "allow"),
        ("csrf_token", &csrf),
        ("token", preview["token"].as_str().unwrap()),
        ("tenant_id", preview["choices"][0]["id"].as_str().unwrap()),
    ];
    let approved = post_form(&router, &cookies, "/device", &decision).await;
    assert_eq!(approved["data"]["result"], "allow", "{approved}");
    f.sql(
        "UPDATE device_authorizations SET next_poll_at=now()",
        vec![],
    )
    .await;
    let (a, b) = tokio::join!(
        call(&router, "", token, Some(&poll)),
        call(&router, "", token, Some(&poll))
    );
    let ((status, result, _), (_, retry, _)) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(retry["error"], "invalid_grant");
    assert_eq!(status, 200, "{result}");
    assert!(result["id_token"].is_string());
    assert_eq!(
        post_form(&router, "", token, &poll).await["error"],
        "invalid_grant"
    );
    let user_token = result["access_token"].as_str().unwrap();
    let owner = f.client.to_string();
    let backend = [
        ("client_id", owner.as_str()),
        ("client_secret", f.secret.as_str()),
        ("token", user_token),
    ];
    let device_claims = post_form(&router, "", "/api/oauth2/introspect", &backend).await;
    assert_eq!(device_claims["active"], true, "{device_claims}");
    assert_eq!(device_claims["sub"], f.user.to_string());
    assert_eq!(
        post_form(
            &router,
            "",
            "/api/oauth2/introspect",
            &[inspect[0], inspect[1], ("token", user_token)]
        )
        .await["active"],
        false
    );
    let rt = result["refresh_token"].as_str().unwrap();
    let rotation = [
        poll[0],
        ("grant_type", "refresh_token"),
        ("refresh_token", rt),
    ];
    assert_eq!(call(&router, "", token, Some(&rotation)).await.0, 200);
    let sessions = "/account/sessions";
    let before = get_json(&router, &cookies, sessions).await;
    assert_eq!(before["data"]["rows"].as_array().unwrap().len(), 2);
    let revoke = [poll[0], ("token", user_token)];
    assert_eq!(
        call(&router, "", "/api/oauth2/revoke", Some(&revoke))
            .await
            .0,
        200
    );
    let after = get_json(&router, &cookies, sessions).await;
    let rows = after["data"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["current"], true);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn public_first_login_requires_current_interactive_consent() {
    let f = Fixture::new().await;
    let (admin, admin_csrf) = f.admin_login().await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let router = f.router();
    let saved = post_form(
        &router,
        &admin,
        "/dashboard/registration",
        &[
            ("csrf_token", &admin_csrf),
            ("app", &f.app.to_string()),
            ("mode", "self_service"),
            ("domains", "example.test"),
            ("first_login_auto_access", "true"),
            ("version", "1"),
        ],
    )
    .await;
    assert_eq!(saved["code"], 0, "{saved}");
    // An expired application is already closed even before the cleanup worker runs.
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id,created_at,requested_until)
         VALUES(uuidv7(),$1,$2,now()-interval '2 days',now()-interval '1 day')",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let path = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    let silent = get_json(&router, &cookies, &format!("{path}&prompt=none")).await;
    assert!(
        silent["redirect"]
            .as_str()
            .unwrap()
            .contains("access_denied")
    );
    for action in ["deny", "stale", "allow"] {
        let (_, start, headers) = call(&router, &cookies, &path, None).await;
        assert_eq!(start["redirect"], "/sso/consent", "{start}");
        let extra = headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap())
            .collect::<Vec<_>>()
            .join("; ");
        let jar = format!("{cookies}; {extra}");
        let preview = get_json(&router, &jar, "/sso/consent").await;
        assert_eq!(preview["data"]["first_login"], true, "{preview}");
        assert_eq!(preview["data"]["app_name"], "Before");
        if action == "stale" {
            f.sql(
                "UPDATE registration_policies SET version=DEFAULT WHERE app_id=$1",
                vec![f.app.into()],
            )
            .await;
        }
        let result = post_form(
            &router,
            &jar,
            "/sso/consent",
            &[
                ("action", if action == "deny" { "deny" } else { "allow" }),
                ("csrf_token", &csrf),
                (
                    "request_token",
                    preview["data"]["request_token"].as_str().unwrap(),
                ),
            ],
        )
        .await;
        let grant =
            user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
                .await
                .unwrap();
        if action == "allow" {
            assert!(
                result["redirect"].as_str().unwrap().contains("code="),
                "{result}"
            );
            assert_eq!(
                grant.unwrap().direct_source.as_deref(),
                Some("self_service")
            );
        } else {
            assert!(grant.is_none());
        }
    }
    f.cleanup().await;
}

use super::*;
use crate::service::{accounts::account_security, admission::application_request};

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn enrollment_policy_proof_and_membership_lifecycle() {
    use crate::db::entity::user_app_access;
    use crate::service::admission::enrollment;
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let db = &state.db;
    let app = fixture.app;
    // Explicit app policy permits enrollment while the platform stays invite-only.
    sql(db,"INSERT INTO registration_policies(app_id,mode,approval_required) VALUES($1,'self_service',false)",vec![app.into()]).await;
    assert_eq!(
        enrollment::policy(db, None).await.unwrap().mode,
        "invite_only"
    );
    assert_eq!(
        enrollment::policy(db, Some(app)).await.unwrap().mode,
        "self_service"
    );
    let raw = pero_utils::crypto::generate_token();
    let id = Uuid::now_v7();
    sql(db,"INSERT INTO enrollments(id,app_id,client_id,email,token_hash,expires_at) VALUES($1,$2,$3,'new@example.com',$4,now()+interval '1 hour')",vec![id.into(),app.into(),fixture.client.into(),pero_utils::crypto::sha256_hex(&raw).into()]).await;
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "new_user",
                password: "ValidPass123!",
                ..Default::default()
            },
            None,
            None
        )
        .await
        .is_err()
    );
    assert!(
        crate::db::helper::user::find_by_identifier(db, "email", "new@example.com")
            .await
            .unwrap()
            .is_none()
    );
    enrollment::verify(state, &raw).await.unwrap();
    enrollment::finalize(
        state,
        &raw,
        enrollment::FinalizeInput {
            username: "new_user",
            password: "ValidPass123!",
            ..Default::default()
        },
        None,
        None,
    )
    .await
    .unwrap();
    let user = crate::db::helper::user::find_by_identifier(db, "email", "NEW@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "other",
                password: "ValidPass123!",
                ..Default::default()
            },
            None,
            None
        )
        .await
        .is_err()
    );
    let (cookie, _) = database::create_session(state, user.id).await;
    let session = state
        .session_service()
        .validate(&cookie)
        .await
        .unwrap()
        .unwrap();
    assert!(
        application_request::submit(state, &session, app)
            .await
            .unwrap()
    );
    account_security::leave_app(state, &session, app)
        .await
        .unwrap();
    assert_eq!(
        user_app_access::Entity::find_by_id((user.id, app))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .status,
        crate::db::enums::CommonStatus::Disabled
    );
    assert!(
        account_security::close_account(state, &session, "wrong")
            .await
            .is_err()
    );
    sql(
        db,
        "INSERT INTO application_access_requests(id,user_id,app_id,status,decided_by)
         VALUES(uuidv7(),$1,$2,'rejected',$3)",
        vec![user.id.into(), app.into(), fixture.user.into()],
    )
    .await;
    // Closing an account can only withdraw enrollments for contacts it verified.
    sql(
        db,
        "UPDATE users SET phone='+15550101010' WHERE id=$1",
        vec![user.id.into()],
    )
    .await;
    let by_email = Uuid::now_v7();
    let by_phone = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO enrollments(id,email,phone,token_hash,expires_at) VALUES
             ($1,'New@EXAMPLE.COM',NULL,'pending_email',now()+interval '1 hour'),
             ($2,NULL,'+15550101010','pending_phone',now()+interval '1 hour')",
        vec![by_email.into(), by_phone.into()],
    )
    .await;
    sql(db, "WITH quota AS (
                INSERT INTO tenant_creation_policies(user_id,enabled,max_tenants) VALUES($1,true,5)
             ), reset AS (
                INSERT INTO password_reset_tokens(user_id,token_hash,expires_at)
                VALUES($1,'closing',now()+interval '1 hour')
             )
             INSERT INTO contact_change_requests(user_id,change_type,new_value,status,nonce,verification_code_hash,verified_at,expires_at)
             VALUES($1,'email','old@example.test','verified','closing','hash',now(),now()+interval '1 hour')",
        vec![user.id.into()]).await;
    account_security::close_account(state, &session, "new_user")
        .await
        .unwrap();
    assert_eq!(
        enrollment::progress(db, by_email).await.unwrap().status,
        "revoked"
    );
    assert_eq!(
        enrollment::progress(db, by_phone).await.unwrap().status,
        "pending_verification"
    );
    assert!(
        application_request::current(db, user.id, app)
            .await
            .unwrap()
            .is_none()
    );
    let closed = database::row(db,
        "SELECT deleted_at IS NOT NULL AND email IS NULL
             AND NOT EXISTS (SELECT FROM tenant_creation_policies WHERE user_id=$1)
             AND NOT EXISTS (SELECT FROM contact_change_requests WHERE user_id=$1)
             AND NOT EXISTS (SELECT FROM password_reset_tokens WHERE user_id=$1)
             AND EXISTS (SELECT FROM audit_events WHERE actor_id=$1 AND action='account_closed') AS closed
         FROM users WHERE id=$1", [user.id.into()]).await;
    assert!(closed.try_get::<bool>("", "closed").unwrap());
    assert!(
        state
            .session_service()
            .validate(&cookie)
            .await
            .unwrap()
            .is_none()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn enrollment_approval_and_emergency_stop() {
    use crate::service::admission::enrollment;
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let db = &state.db;
    sql(
        db,
        "UPDATE registration_policies SET mode='self_service'",
        vec![],
    )
    .await;
    let raw = pero_utils::crypto::generate_token();
    let id = Uuid::now_v7();
    sql(db,"INSERT INTO enrollments(id,email,token_hash,expires_at) VALUES($1,'pending@example.com',$2,now()+interval '1 hour')",vec![id.into(),pero_utils::crypto::sha256_hex(&raw).into()]).await;
    enrollment::verify(state, &raw).await.unwrap();
    assert_eq!(
        enrollment::lookup(db, &raw).await.unwrap().status,
        "pending_approval"
    );
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "pending_user",
                password: "ValidPass123!",
                ..Default::default()
            },
            None,
            None
        )
        .await
        .is_err()
    );
    sql(
        db,
        "UPDATE registration_policies SET emergency_stop=true WHERE app_id IS NULL",
        vec![],
    )
    .await;
    assert!(enrollment::verify(state, &raw).await.is_err());
    sql(
        db,
        "UPDATE enrollments SET expires_at=now()-interval '1 second' WHERE id=$1",
        vec![id.into()],
    )
    .await;
    assert!(enrollment::lookup(db, &raw).await.is_err());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn enrollment_invitation_delivery_rotation_and_acceptance() {
    use crate::service::admission::enrollment;
    use sea_orm::FromQueryResult;
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    use_test_redis(&mut state);
    std::sync::Arc::make_mut(&mut state.config)
        .notification
        .endpoint = "https://notify.example.test".into();
    let db = &state.db;
    let (raw, session_id) = database::create_session(&state, fixture.user).await;
    sql(
        db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![fixture.user.into()],
    )
    .await;
    sql(db,"INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![fixture.user.into()]).await;
    sql(db,"UPDATE sso_sessions SET reauthenticated_at=now(),mfa_required=true,mfa_verified_at=now() WHERE id=$1",vec![session_id.into()]).await;
    let session = state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let actor = crate::service::administration::permissions::Actor {
        session,
        recent_auth: (&state.config.sso).into(),
    };
    let address = format!("invite-{}@example.com", Uuid::now_v7().simple());
    enrollment::invite(
        &state,
        &address,
        enrollment::InvitationTarget::App(fixture.app),
        &actor,
        false,
        "Team invitation",
        enrollment::InvitationDelivery::Email,
    )
    .await
    .unwrap();
    let rows = enrollment::Enrollment::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT * FROM enrollments WHERE email=$1",
        [address.clone().into()],
    ))
    .all(db)
    .await
    .unwrap();
    let id = rows[0].id;
    async fn emailed_token(db: &sea_orm::DatabaseConnection, id: Uuid) -> String {
        let row=database::row(db, "SELECT pgp_sym_decrypt(payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox WHERE enrollment_id=$1 AND user_id IS NULL",[id.into()]).await;
        let payload: serde_json::Value =
            serde_json::from_str(&row.try_get::<String>("", "payload").unwrap()).unwrap();
        database::link_token(&url::Url::parse(payload["link"].as_str().unwrap()).unwrap())
            .to_owned()
    }
    let first = emailed_token(db, id).await;
    sql(
        db,
        "UPDATE enrollments SET last_sent_at=now()-interval '2 minutes' WHERE id=$1",
        vec![id.into()],
    )
    .await;
    enrollment::manage(&state, &actor, id, "resend", "")
        .await
        .unwrap();
    let second = emailed_token(db, id).await;
    assert_ne!(first, second);
    assert!(enrollment::lookup(db, &first).await.is_err());
    sql(
        db,
        "UPDATE enrollments SET last_sent_at=now()-interval '2 minutes' WHERE id=$1",
        vec![id.into()],
    )
    .await;
    let link = enrollment::manage(&state, &actor, id, "issue_link", "")
        .await
        .unwrap()
        .unwrap();
    let token = database::link_token(&url::Url::parse(&link).unwrap()).to_owned();
    assert!(enrollment::lookup(db, &second).await.is_err());
    assert_eq!(
        enrollment::lookup(db, &token).await.unwrap().expires_at,
        rows[0].expires_at
    );
    let queued = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM notification_outbox WHERE enrollment_id=$1",
            [id.into()],
        ))
        .await
        .unwrap();
    assert!(queued.is_none());
    enrollment::verify(&state, &token).await.unwrap();
    enrollment::finalize(
        &state,
        &token,
        enrollment::FinalizeInput {
            username: "invited_user",
            password: "ValidPass123!",
            ..Default::default()
        },
        None,
        None,
    )
    .await
    .unwrap();
    let user = crate::db::helper::user::find_by_identifier(db, "email", &address)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_none());
    assert!(
        crate::service::admission::access::active_app_access(db, user.id, fixture.app)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        crate::service::authentication::security::role(db, user.id)
            .await
            .unwrap()
            .is_none()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn enrollment_social_completion_requires_browser_proof() {
    use crate::service::admission::enrollment::{self, SocialProof};
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let db = &state.db;
    let provider = Uuid::now_v7();
    let request = Uuid::now_v7();
    let raw = pero_utils::crypto::generate_token();
    sql(
        db,
        "UPDATE registration_policies SET mode='self_service',approval_required=false",
        vec![],
    )
    .await;
    sql(db,"INSERT INTO identity_providers(id,code,name,kind,settings) VALUES($1,'external','External','oauth2','{\"allow_registration\":true}')",vec![provider.into()]).await;
    sql(db,"INSERT INTO enrollments(id,email,token_hash,status,verified_at,provider_id,subject,expires_at) VALUES($1,'social@example.com',$2,'ready',now(),$3,'original-subject',now()+interval '1 hour')",vec![request.into(),pero_utils::crypto::sha256_hex(&raw).into(),provider.into()]).await;
    // Possessing the email link cannot authenticate another browser's upstream identity.
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "social_user",
                ..Default::default()
            },
            None,
            None
        )
        .await
        .is_err()
    );
    let mut proof = SocialProof {
        provider,
        subject: "other-subject".into(),
        proved_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        authenticated_at: None,
        app: None,
        enrollment_id: Some(request),
    };
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "social_user",
                ..Default::default()
            },
            None,
            Some(&proof)
        )
        .await
        .is_err()
    );
    proof.subject = "original-subject".into();
    proof.proved_at -= 601;
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "social_user",
                ..Default::default()
            },
            None,
            Some(&proof)
        )
        .await
        .is_err()
    );
    assert!(
        crate::db::helper::user::find_by_identifier(db, "email", "social@example.com")
            .await
            .unwrap()
            .is_none()
    );
    proof.proved_at = time::OffsetDateTime::now_utc().unix_timestamp();
    proof.enrollment_id = Some(Uuid::now_v7());
    assert!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "social_user",
                ..Default::default()
            },
            None,
            Some(&proof)
        )
        .await
        .is_err()
    );
    // The browser sends just the name and value. A matching proof keeps
    // its original HttpOnly cookie and expiry. Unrelated proofs are cleared.
    let signing_key = state.config.sso.cookie_signing_secret.expose_secret();
    for enrollment_id in [Uuid::now_v7(), request] {
        use axum::http::header::{COOKIE, SET_COOKIE};
        proof.enrollment_id = Some(enrollment_id);
        let signed =
            pero_utils::crypto::encode_signed_json(&proof, signing_key.as_bytes()).unwrap();
        let value = format!("pero_enrollment_identity={signed}");
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(COOKIE, value.parse().unwrap());
        let response = crate::web::sso::register::enter_enrollment(
            state,
            axum_extra::extract::CookieJar::from_headers(&headers),
            raw.clone(),
        )
        .await;
        assert!(response.status().is_redirection());
        let proof_cookie = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|header| header.to_str().unwrap())
            .find(|header| header.starts_with("pero_enrollment_identity="));
        assert_eq!(proof_cookie.is_none(), enrollment_id == request);
        if let Some(cookie) = proof_cookie {
            assert!(cookie.contains("Max-Age=0"));
        }
    }
    sql(
        db,
        "UPDATE identity_providers SET enabled=false WHERE id=$1",
        vec![provider.into()],
    )
    .await;
    assert!(matches!(
        enrollment::finalize(
            state,
            &raw,
            enrollment::FinalizeInput {
                username: "social_user",
                ..Default::default()
            },
            None,
            Some(&proof)
        )
        .await,
        Err(crate::service::ManagementError::Invalid(
            "registration_closed"
        ))
    ));
    sql(
        db,
        "UPDATE identity_providers SET enabled=true WHERE id=$1",
        vec![provider.into()],
    )
    .await;
    enrollment::finalize(
        state,
        &raw,
        enrollment::FinalizeInput {
            username: "social_user",
            ..Default::default()
        },
        None,
        Some(&proof),
    )
    .await
    .unwrap();
    assert!(
        crate::db::helper::user::find_by_identifier(db, "email", "social@example.com")
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

use super::*;
use crate::service::{
    accounts::user,
    administration::permissions,
    admission::access,
    applications::{app, client},
    oauth2::keys,
};

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn signing_key_rotation() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let provider = fixture.provider;
    for kid in [".", ".."] {
        let result = keys::create(
            &db,
            &database::management_actor(&db).await,
            provider,
            keys::KeyInput {
                kid: kid.into(),
                algorithm: crate::db::enums::KeyAlgorithm::Rs256,
                key_use: crate::db::enums::KeyUse::Sig,
                public_key_pem: TEST_PUBLIC_KEY.into(),
                private_key_pem: Some(TEST_PRIVATE_KEY.into()),
                certificate_pem: None,
                not_before: None,
                expires_at: None,
                active: true,
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(crate::service::ManagementError::Invalid("invalid_key_id"))
        ));
    }
    // Switching active keys preserves the old verification key and obeys the partial unique index.
    let new_key = Uuid::now_v7();
    sql(
        &db,
        "INSERT INTO identity_provider_keys(provider_id,kid,public_key_pem,active,updated_at)
         VALUES ($1,'historical',$2,false,'2020-01-01T00:00:00Z')",
        [provider.into(), TEST_PUBLIC_KEY.into()],
    )
    .await;
    sql(&db,"INSERT INTO identity_provider_keys(id,provider_id,kid,public_key_pem,active) VALUES ($1,$2,'new',$3,false)",vec![new_key.into(),provider.into(),TEST_PUBLIC_KEY.into()]).await;
    crate::db::crypto_expr::update_signing_key_private_key(&db, TEST_PRIVATE_KEY, new_key)
        .await
        .unwrap();
    let (jar, csrf_token) = state
        .web_security()
        .ensure_csrf(axum_extra::extract::CookieJar::new());
    let response = crate::web::dashboard::keys::activate(
        axum::extract::State(state.clone()),
        jar,
        database::management_context(&db).await,
        axum::extract::Path((provider, "new".into())),
        axum::Form(crate::web::util::CsrfOnly { csrf_token }),
    )
    .await;
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(response.get("error").is_none(), "{response}");
    let untouched = database::row(
        &db,
        "SELECT updated_at='2020-01-01T00:00:00Z' AS unchanged
         FROM identity_provider_keys WHERE provider_id=$1 AND kid='historical'",
        [provider.into()],
    )
    .await;
    assert!(untouched.try_get::<bool>("", "unchanged").unwrap());
    assert_eq!(
        crate::db::helper::signing_key::require_active_signing_key(&db)
            .await
            .unwrap()
            .kid,
        "new"
    );
    let previous = crate::db::helper::signing_key::find_verification_key_by_kid(&db, "old")
        .await
        .unwrap()
        .unwrap();
    assert!(previous.private_key_pem_enc.is_some());
    sql(
        &db,
        "UPDATE identity_provider_keys SET expires_at=now()-interval '1 minute',
         activate_at=now()-interval '2 minutes',last_issued_until=now()+interval '1 hour' WHERE id=$1",
        vec![previous.id.into()],
    )
    .await;
    use crate::db::helper::cleanup::clean_expired_signing_key_material;
    assert_eq!(clean_expired_signing_key_material(&db).await.unwrap(), 1);
    assert_eq!(clean_expired_signing_key_material(&db).await.unwrap(), 0);
    let expired = crate::db::helper::signing_key::find_verification_key_by_kid(&db, "old")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expired.public_key_pem, previous.public_key_pem);
    assert!(expired.private_key_pem_enc.is_none() && expired.activate_at.is_none());
    assert!(expired.last_issued_until.unwrap() > time::OffsetDateTime::now_utc());
    for retains_old_key in [true, false] {
        if !retains_old_key {
            sql(
                &db,
                "UPDATE identity_provider_keys SET last_issued_until=now()-interval '1 second' WHERE id=$1",
                vec![previous.id.into()],
            )
            .await;
        }
        assert_eq!(
            crate::db::helper::signing_key::find_verification_key_by_kid(&db, "old")
                .await
                .unwrap()
                .is_some(),
            retains_old_key
        );
        assert_eq!(
            crate::db::helper::signing_key::verification_public_key(&db, "old")
                .await
                .unwrap()
                .as_deref(),
            retains_old_key.then_some(previous.public_key_pem.as_str())
        );
        let client_key =
            crate::db::helper::signing_key::user_token_key(&db, "old", &fixture.client.to_string())
                .await
                .unwrap();
        assert_eq!(
            client_key.map(|row| row.id),
            retains_old_key.then_some(fixture.client)
        );
        assert!(
            crate::db::helper::signing_key::logout_hint_public_key(&db, "old")
                .await
                .unwrap()
                .is_some()
        );
        let response = crate::api::jwks::jwks(axum::extract::State(state.clone())).await;
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let jwks: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let listed = jwks["keys"].as_array().unwrap();
        assert!(listed.iter().any(|key| key["kid"] == "new"));
        assert_eq!(
            listed.iter().any(|key| key["kid"] == "old"),
            retains_old_key
        );
    }
    assert!(
        crate::db::helper::signing_key::user_token_key(&db, "new", "unknown")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::db::helper::signing_key::require_active_signing_key(&db)
            .await
            .unwrap()
            .kid,
        "new"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn policy_revocation_locks() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    // Policy locks make access revocation wait for in-flight issuance, then revoke its new RT too.
    let (_, fresh_session) = database::create_session(&state, user).await;
    let issuance = db.begin().await.unwrap();
    assert!(
        access::lock_grant_access(&issuance, user, app)
            .await
            .unwrap()
            .is_some()
    );
    let (jar, csrf_token) = state
        .web_security()
        .ensure_csrf(axum_extra::extract::CookieJar::new());
    let revoke_actor = database::management_actor(&state.db).await;
    let revoke_user = crate::db::entity::users::Entity::find_by_id(revoke_actor.session.user_id)
        .one(&state.db)
        .await
        .unwrap()
        .unwrap();
    let revoke_admin = crate::web::dashboard::guard::AdminContext {
        session: revoke_actor.session,
        user: revoke_user,
        access: permissions::Access {
            super_admin: true,
            ..Default::default()
        },
    };
    let revoke_state = state.clone();
    let mut revoke = tokio::spawn(async move {
        crate::web::dashboard::users::revoke_app(
            axum::extract::State(revoke_state),
            jar,
            revoke_admin,
            axum::extract::Path(user),
            axum::Form(crate::web::dashboard::dto::RevokeAppForm {
                access_revision: 0,
                csrf_token,
                app_id: app.to_string(),
            }),
        )
        .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), &mut revoke)
            .await
            .is_err()
    );
    let pending_rt = Uuid::now_v7();
    database::sql(&issuance, "INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 day')",
        vec![pending_rt.into(),pending_rt.to_string().into(),user.into(),app.into(),client.into(),fresh_session.into()]).await;
    issuance.commit().await.unwrap();
    let revoked = tokio::time::timeout(std::time::Duration::from_secs(5), revoke)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(revoked.status(), axum::http::StatusCode::OK);
    assert!(
        refresh_tokens::Entity::find_by_id(pending_rt)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    // Concurrent restores can only transition the disabled grant once.
    let management_actor = database::management_actor(&db).await;
    let restore = || {
        access::manage_grant(
            &db,
            &management_actor,
            user,
            app,
            "restore",
            access::Change {
                revision: Some(1),
                ..Default::default()
            },
        )
    };
    let (first, second) = tokio::join!(restore(), restore());
    assert_ne!(first.is_ok(), second.is_ok());
    assert!(
        access::active_app_access(&db, user, app)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        refresh_tokens::Entity::find_by_id(pending_rt)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn stale_client_updates_cannot_overwrite_policy_or_revoke_grants() {
    use sea_orm::Set;
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let original = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let (_, session) = database::create_session(&fixture.state, fixture.user).await;
    let rt = Uuid::now_v7();
    sql(db,"INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 day')",vec![rt.into(),rt.to_string().into(),fixture.user.into(),fixture.app.into(),fixture.client.into(),session.into()]).await;
    sql(
        db,
        "UPDATE oauth_clients SET require_pkce=true WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    let mut stale: oauth_clients::ActiveModel = original.clone().into();
    stale.secret_hash = Set(Some("new-secret".into()));
    assert!(
        client::save_security_change(
            db,
            &database::management_actor(db).await,
            permissions::Permission::ClientsSecretRotate,
            &original,
            stale,
            Some("secret_rotated")
        )
        .await
        .is_err()
    );
    let current = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert!(current.require_pkce);
    assert_eq!(current.secret_hash, original.secret_hash);
    assert!(
        refresh_tokens::Entity::find_by_id(rt)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    let mut changed: oauth_clients::ActiveModel = current.clone().into();
    changed.secret_hash = Set(Some("new-secret".into()));
    client::save_security_change(
        db,
        &database::management_actor(db).await,
        permissions::Permission::ClientsSecretRotate,
        &current,
        changed,
        Some("secret_rotated"),
    )
    .await
    .unwrap();
    assert!(
        refresh_tokens::Entity::find_by_id(rt)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn management_mutations_serialize_and_revoke_atomically() {
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let management_actor = database::management_actor(&state.db).await;
    let (a, b) = tokio::join!(
        app::set_enabled(&state.db, &management_actor, fixture.app, false),
        app::set_enabled(&state.db, &management_actor, fixture.app, false)
    );
    a.unwrap();
    b.unwrap();
    let app = crate::db::entity::apps::Entity::find_by_id(fixture.app)
        .one(&state.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.status, crate::db::enums::CommonStatus::Disabled);
    let (raw, _) = database::create_session(state, fixture.user).await;
    let self_actor = database::management_actor(&state.db).await;
    let actor = database::management_actor(&state.db).await;
    assert!(matches!(
        user::set_status(
            &state.db,
            &self_actor,
            self_actor.session.user_id,
            crate::db::enums::UserStatus::Disabled
        )
        .await,
        Err(crate::service::ManagementError::Invalid(
            "cannot_modify_self"
        ))
    ));
    user::set_status(
        &state.db,
        &actor,
        fixture.user,
        crate::db::enums::UserStatus::Disabled,
    )
    .await
    .unwrap();
    assert!(
        state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_none()
    );
    sql(
        &state.db,
        "UPDATE apps SET system=true WHERE id=$1",
        vec![fixture.app.into()],
    )
    .await;
    assert!(matches!(
        app::set_enabled(&state.db, &management_actor, fixture.app, false).await,
        Err(crate::service::ManagementError::Invalid(
            "system_app_protected"
        ))
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn client_revocation_precedes_authorization_request_locks() {
    let fixture = SecurityFixture::new().await;
    let (raw, _) = database::create_session(&fixture.state, fixture.user).await;
    let session = fixture
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let request = Uuid::now_v7();
    sql(&fixture.state.db, "INSERT INTO authorization_requests(id,client_id,app_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')", vec![request.into(),fixture.client.into(),fixture.app.into()]).await;
    bind_test_grants(&fixture.state.db, fixture.user, fixture.app).await;
    let txn = fixture.state.db.begin().await.unwrap();
    database::sql(
        &txn,
        "SELECT id FROM oauth_clients WHERE id=$1 FOR UPDATE",
        [fixture.client.into()],
    )
    .await;
    let pid: i32 = database::row(&txn, "SELECT pg_backend_pid() AS pid", [])
        .await
        .try_get("", "pid")
        .unwrap();
    let state = fixture.state.clone();
    let issuance = tokio::spawn(async move {
        state
            .oauth_service()
            .issue_auth_code_with_consent(request, &session, true, false)
            .await
    });
    database::wait_for_lock(&fixture.state.db, pid).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::service::authentication::session::SessionService::revoke_client_grants(
            &txn,
            fixture.client,
            "test_revocation",
        ),
    )
    .await
    .expect("revocation must not deadlock on the request")
    .unwrap();
    txn.commit().await.unwrap();
    assert!(issuance.await.unwrap().is_err());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn access_tokens_stay_revoked_after_policy_restoration() {
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let (raw_session, session) = database::create_session(state, fixture.user).await;
    let issue = async |client_id: Uuid| {
        let client = oauth_clients::Entity::find_by_id(client_id)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap();
        let code = pero_utils::crypto::generate_token();
        sql(&state.db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid']::text[],now()+interval '5 minutes')", vec![pero_utils::crypto::sha256_hex(&code).into(),fixture.user.into(),fixture.app.into(),client_id.into(),session.into()]).await;
        bind_test_grants(&state.db, fixture.user, fixture.app).await;
        let form = authorization_form(client_id, code.clone());
        let Ok(tokens) = TokenService::new(state)
            .handle_authorization_code(&form, &client)
            .await
        else {
            panic!("valid code exchange failed");
        };
        (tokens, code)
    };
    let status = async |token: &str| {
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        crate::api::userinfo::userinfo(axum::extract::State(state.clone()), headers)
            .await
            .status()
    };
    let replay = async |code: &str| {
        let client = oauth_clients::Entity::find_by_id(fixture.client)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap();
        let form = authorization_form(fixture.client, code.to_owned());
        assert!(matches!(
            TokenService::new(state)
                .handle_authorization_code(&form, &client)
                .await,
            Err(TokenEndpointError::OAuth {
                code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
                ..
            })
        ));
        assert!(
            state
                .session_service()
                .validate(&raw_session)
                .await
                .unwrap()
                .is_some()
        );
    };
    let (original, original_code) = issue(fixture.client).await;
    assert_eq!(status(&original.access_token).await, http::StatusCode::OK);
    sql(
        &state.db,
        "UPDATE authorization_codes SET created_at=now()-interval '1 hour',expires_at=now()-interval '1 minute' WHERE code_hash=$1",
        vec![pero_utils::crypto::sha256_hex(&original_code).into()],
    )
    .await;
    replay(&original_code).await;
    assert_eq!(status(&original.access_token).await, http::StatusCode::OK);
    let actor = database::management_actor(&state.db).await;
    for (action, revision) in [("revoke", 0), ("restore", 1)] {
        access::manage_grant(
            &state.db,
            &actor,
            fixture.user,
            fixture.app,
            action,
            access::Change {
                revision: Some(revision),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        status(&original.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );

    replay(&original_code).await;
    let (regranted, regranted_code) = issue(fixture.client).await;
    assert_eq!(status(&regranted.access_token).await, http::StatusCode::OK);
    let sibling = Uuid::now_v7();
    sql(&state.db, "INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,redirect_uris,scopes,require_pkce) VALUES($1,$2,$3,'test-hash',ARRAY['https://client.example.test/callback'],ARRAY['openid']::text[],false)", vec![sibling.into(),fixture.app.into(),sibling.to_string().into()]).await;
    let (sibling_tokens, _) = issue(sibling).await;
    client::reset_secret(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.client,
    )
    .await
    .unwrap();
    assert_eq!(
        status(&regranted.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        status(&sibling_tokens.access_token).await,
        http::StatusCode::OK
    );

    replay(&regranted_code).await;
    assert_eq!(
        status(&sibling_tokens.access_token).await,
        http::StatusCode::OK
    );
    let (rotated, _) = issue(fixture.client).await;
    assert_eq!(status(&rotated.access_token).await, http::StatusCode::OK);
    // Refresh issuance also binds the current versions, without revoking its previous AT.
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&state.db)
        .await
        .unwrap()
        .unwrap();
    let Ok(refreshed) = TokenService::new(state)
        .handle_refresh_token(
            &refresh_form(fixture.client, rotated.refresh_token.as_ref().unwrap()),
            &client,
        )
        .await
    else {
        panic!("valid refresh failed");
    };
    assert_eq!(status(&refreshed.access_token).await, http::StatusCode::OK);
    assert_eq!(status(&rotated.access_token).await, http::StatusCode::OK);
    client::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.client,
        false,
    )
    .await
    .unwrap();
    client::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.client,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        status(&refreshed.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&rotated.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&original.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );

    // Application disablement must persist its revocation after re-enabling too.
    let (enabled, enabled_code) = issue(fixture.client).await;
    app::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.app,
        false,
    )
    .await
    .unwrap();
    app::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.app,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        status(&enabled.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&sibling_tokens.access_token).await,
        http::StatusCode::UNAUTHORIZED
    );
    replay(&enabled_code).await;
    assert_eq!(
        status(&issue(fixture.client).await.0.access_token).await,
        http::StatusCode::OK
    );
    assert!(
        state
            .session_service()
            .validate(&raw_session)
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

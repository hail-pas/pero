use super::*;

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn grants_must_belong_to_the_authenticated_clients_app() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let other = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO apps(id,code,name) VALUES ($1,$2,'Other')",
        vec![other.into(), other.to_string().into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO user_app_access(user_id,app_id) VALUES ($1,$2)",
        vec![fixture.user.into(), other.into()],
    )
    .await;
    let session = database::account_session(&fixture.state, fixture.user).await;
    let raw = pero_utils::crypto::generate_token();
    let values = vec![
        pero_utils::crypto::sha256_hex(&raw).into(),
        fixture.user.into(),
        other.into(),
        client.id.into(),
        session.id.into(),
    ];
    sql(db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at)
             VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')",
        values.clone()).await;
    sql(db, "INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at)
             VALUES($1,$2,$3,$4,$5,ARRAY['openid'],now()+interval '1 day')", values).await;
    bind_test_grants(db, fixture.user, other).await;

    let service = TokenService::new(&fixture.state);
    let refresh = refresh_form(client.id, &raw);
    let code = authorization_form(client.id, raw);
    for result in [
        service.handle_authorization_code(&code, &client).await,
        service.handle_refresh_token(&refresh, &client).await,
    ] {
        assert!(matches!(
            result,
            Err(TokenEndpointError::OAuth {
                code: OAuth2ErrorCode::InvalidGrant,
                ..
            })
        ));
    }
    let row = database::row(
        db,
        "SELECT NOT EXISTS (SELECT FROM authorization_codes WHERE consumed_at IS NOT NULL)
            AND NOT EXISTS (SELECT FROM refresh_tokens WHERE revoked_at IS NOT NULL)
            AND NOT EXISTS (SELECT FROM client_sessions WHERE revoked_at IS NOT NULL) AS untouched",
        [],
    )
    .await;
    assert!(row.try_get::<bool>("", "untouched").unwrap());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn refresh_downscoping() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    let service = TokenService::new(&state);
    // Invalid scope must not consume the refresh credential; downscoping affects only the AT.
    let (_, downscope_session) = database::create_session(&state, user).await;
    let downscope_raw = pero_utils::crypto::generate_token();
    sql(
        &db,
        "UPDATE oauth_clients SET scopes=ARRAY['openid','email']::text[] WHERE id=$1",
        vec![client.into()],
    )
    .await;
    let scoped_client = oauth_clients::Entity::find_by_id(client)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    sql(&db,"INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5,ARRAY['openid','email']::text[],now()+interval '1 day')",vec![pero_utils::crypto::sha256_hex(&downscope_raw).into(),user.into(),app.into(),client.into(),downscope_session.into()]).await;
    bind_test_grants(&db, user, app).await;
    let mut request = refresh_form(client, &downscope_raw);
    request.scope = Some("admin".into());
    assert!(matches!(
        service.handle_refresh_token(&request, &scoped_client).await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidScope,
            ..
        })
    ));
    request.scope = Some("openid".into());
    let Ok(result) = service.handle_refresh_token(&request, &scoped_client).await else {
        panic!("downscoping failed")
    };
    assert_eq!(result.scope, "openid");
    let claims = pero_utils::oauth::jwt::verify_access_token(
        &result.access_token,
        "https://issuer.example.test",
        &client.to_string(),
        TEST_PUBLIC_KEY,
    )
    .unwrap();
    assert_eq!(claims.scope, "openid");
    let Ok(restored) = service
        .handle_refresh_token(
            &refresh_form(client, result.refresh_token.as_deref().unwrap()),
            &scoped_client,
        )
        .await
    else {
        panic!("replacement RT lost original grant")
    };
    assert_eq!(restored.scope, "openid email");
    sql(
        &db,
        "UPDATE oauth_clients SET scopes=ARRAY['openid']::text[] WHERE id=$1",
        vec![client.into()],
    )
    .await;

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn refresh_replay() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    let client_model = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&state);
    // A normal rotation succeeds; replay revokes the newly issued member of the family.
    let (_, session) = database::create_session(&state, user).await;
    let raw = pero_utils::crypto::generate_token();
    let rt = Uuid::now_v7();
    sql(&db,"INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5,$6,ARRAY['openid']::text[],now()+interval '1 day')",vec![rt.into(),pero_utils::crypto::sha256_hex(&raw).into(),user.into(),app.into(),client.into(),session.into()]).await;
    bind_test_grants(&db, user, app).await;
    let Ok(result) = service
        .handle_refresh_token(&refresh_form(client, &raw), &client_model)
        .await
    else {
        panic!("valid refresh must work");
    };
    let replacement_hash = pero_utils::crypto::sha256_hex(&result.refresh_token.unwrap());
    // Revocation failures must be retryable, rather than claiming replay handling completed.
    db.execute_unprepared("CREATE FUNCTION fail_replay_revoke() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated revocation failure'; END $$; CREATE TRIGGER fail_replay_revoke BEFORE UPDATE OF revoked_at ON client_sessions FOR EACH ROW EXECUTE FUNCTION fail_replay_revoke()")
        .await.unwrap();
    sql(
        &db,
        "UPDATE refresh_tokens SET created_at=now()-interval '2 days',expires_at=now()-interval '1 hour' WHERE id=$1",
        vec![rt.into()],
    )
    .await;
    assert!(matches!(
        service
            .handle_refresh_token(&refresh_form(client, &raw), &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    sql(
        &db,
        "UPDATE refresh_tokens SET expires_at=now()+interval '1 day' WHERE id=$1",
        vec![rt.into()],
    )
    .await;
    assert!(matches!(
        service
            .handle_refresh_token(&refresh_form(client, &raw), &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::TemporarilyUnavailable,
            ..
        })
    ));
    let replacement = refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::TokenHash.eq(replacement_hash))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(replacement.revoked_at.is_none());
    db.execute_unprepared(
        "DROP TRIGGER fail_replay_revoke ON client_sessions; DROP FUNCTION fail_replay_revoke()",
    )
    .await
    .unwrap();
    // Retrying the same old token after recovery completes session-wide revocation.
    assert!(matches!(
        service
            .handle_refresh_token(&refresh_form(client, &raw), &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    let replacement = refresh_tokens::Entity::find_by_id(replacement.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(replacement.revoked_at.is_some());

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn refresh_concurrent_replay() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    let client_model = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&state);
    // Concurrent uses of one RT have one winner; the replay revokes the whole family.
    let (_, session) = database::create_session(&state, user).await;
    let raw = pero_utils::crypto::generate_token();
    sql(&db,"INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5,ARRAY['openid']::text[],now()+interval '1 day')",vec![pero_utils::crypto::sha256_hex(&raw).into(),user.into(),app.into(),client.into(),session.into()]).await;
    bind_test_grants(&db, user, app).await;
    let request = refresh_form(client, &raw);
    let (first, second) = tokio::join!(
        service.handle_refresh_token(&request, &client_model),
        service.handle_refresh_token(&request, &client_model)
    );
    assert_eq!(
        [first, second]
            .iter()
            .filter(|result| result.is_ok())
            .count(),
        1
    );

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn expired_sessions_deny_refresh() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    let client_model = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&state);
    // Expiration, idle timeout and deletion all deny refresh, including after cleanup.
    for kind in ["expired", "idle", "deleted"] {
        let (_, session) = database::create_session(&state, user).await;
        let raw = pero_utils::crypto::generate_token();
        let rt = Uuid::now_v7();
        sql(&db,"INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 day')",vec![rt.into(),pero_utils::crypto::sha256_hex(&raw).into(),user.into(),app.into(),client.into(),session.into()]).await;
        match kind {
            "expired" => sql(&db,"UPDATE sso_sessions SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1",vec![session.into()]).await,
            "idle" => sql(&db,"UPDATE sso_sessions SET last_seen_at=now()-interval '2 minutes' WHERE id=$1",vec![session.into()]).await,
            _ => sql(&db,"DELETE FROM sso_sessions WHERE id=$1",vec![session.into()]).await,
        }
        for after_cleanup in [false, true] {
            if after_cleanup {
                crate::db::helper::cleanup::clean_expired_sso_sessions(
                    &db,
                    state.config.sso.session_idle_ttl_seconds,
                )
                .await
                .unwrap();
            }
            assert!(
                matches!(
                    service
                        .handle_refresh_token(&refresh_form(client, &raw), &client_model)
                        .await,
                    Err(TokenEndpointError::OAuth {
                        code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
                        ..
                    })
                ),
                "{kind}, cleanup={after_cleanup}"
            );
        }
    }

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn authorization_code_claims_and_scope() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    let app = fixture.app;
    let client = fixture.client;
    let client_model = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&state);
    let deadline = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap()
        + time::Duration::minutes(2);
    sql(&db,
        "UPDATE user_app_access SET direct_expires_at=$3,explicit_until=$3 WHERE user_id=$1 AND app_id=$2",
        vec![user.into(), app.into(), deadline.into()],
    ).await;
    // A successful code exchange preserves the time of actual authentication in the ID token.
    let (_, authenticated_session) = database::create_session(&state, user).await;
    let authenticated_at = time::OffsetDateTime::now_utc().unix_timestamp() - 30;
    sql(
        &db,
        "UPDATE sso_sessions SET reauthenticated_at=to_timestamp($2) WHERE id=$1",
        vec![
            authenticated_session.into(),
            (authenticated_at as f64).into(),
        ],
    )
    .await;
    let successful_code = pero_utils::crypto::generate_token();
    let pkce = pero_utils::oauth::pkce::PkcePair::generate();
    sql(&db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at,code_challenge) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid']::text[],now()+interval '5 minutes',$6)",vec![pero_utils::crypto::sha256_hex(&successful_code).into(),user.into(),app.into(),client.into(),authenticated_session.into(),pkce.code_challenge.into()]).await;
    bind_test_grants(&db, user, app).await;
    let mut successful_form = authorization_form(client, successful_code);
    // Failed PKCE checks leave the code available to the legitimate client.
    for verifier in [None, Some("a".repeat(43))] {
        successful_form.code_verifier = verifier;
        assert!(matches!(
            service
                .handle_authorization_code(&successful_form, &client_model)
                .await,
            Err(TokenEndpointError::OAuth {
                code: OAuth2ErrorCode::InvalidGrant,
                ..
            })
        ));
    }
    successful_form.code_verifier = Some(pkce.code_verifier.clone());
    let Ok(tokens) = service
        .handle_authorization_code(&successful_form, &client_model)
        .await
    else {
        panic!("valid authorization code failed");
    };
    let claims = pero_utils::oauth::jwt::verify_id_token(
        tokens.id_token.as_ref().unwrap(),
        &state.config.oidc.issuer,
        &client_model.identifier,
        TEST_PUBLIC_KEY,
    )
    .unwrap();
    assert_eq!(claims.exp, deadline.unix_timestamp());
    let access = pero_utils::oauth::jwt::verify_access_token(
        &tokens.access_token,
        &state.config.oidc.issuer,
        &client_model.identifier,
        TEST_PUBLIC_KEY,
    )
    .unwrap();
    assert_eq!(access.exp, deadline.unix_timestamp());
    assert_eq!(tokens.expires_in, access.exp - access.iat);
    let refresh = refresh_tokens::Entity::find()
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refresh.expires_at, deadline);
    assert_eq!(claims.auth_time, Some(authenticated_at));

    let mut headers = http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", tokens.access_token).parse().unwrap(),
    );
    assert_eq!(
        crate::api::userinfo::userinfo(axum::extract::State(state.clone()), headers.clone())
            .await
            .status(),
        http::StatusCode::OK
    );
    successful_form.code_verifier = Some("wrong-proof".into());
    assert!(matches!(
        service
            .handle_authorization_code(&successful_form, &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert_eq!(
        crate::api::userinfo::userinfo(axum::extract::State(state.clone()), headers.clone())
            .await
            .status(),
        http::StatusCode::OK
    );

    successful_form.code_verifier = Some(pkce.code_verifier);
    assert!(matches!(
        service
            .handle_authorization_code(&successful_form, &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert_eq!(
        crate::api::userinfo::userinfo(axum::extract::State(state.clone()), headers)
            .await
            .status(),
        http::StatusCode::UNAUTHORIZED
    );
    assert!(matches!(
        service
            .handle_refresh_token(
                &refresh_form(client, tokens.refresh_token.as_ref().unwrap()),
                &client_model
            )
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));

    // Revoked scope cannot be recovered by redeeming a previously issued authorization code.
    let (_, session) = database::create_session(&state, user).await;
    let code = pero_utils::crypto::generate_token();
    sql(&db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid','email']::text[],now()+interval '5 minutes')",vec![pero_utils::crypto::sha256_hex(&code).into(),user.into(),app.into(),client.into(),session.into()]).await;
    bind_test_grants(&db, user, app).await;
    let code_form = authorization_form(client, code);
    assert!(matches!(
        service
            .handle_authorization_code(&code_form, &client_model)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn refresh_rechecks_the_session_after_waiting_for_its_lock() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let (_, session) = database::create_session(&fixture.state, fixture.user).await;
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let raw = pero_utils::crypto::generate_token();
    sql(db, "INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at)
             VALUES($1,$2,$3,$4,$5,ARRAY['openid'],now()+interval '1 day')",
        [pero_utils::crypto::sha256_hex(&raw).into(),fixture.user.into(),fixture.app.into(),client.id.into(),session.into()]).await;
    bind_test_grants(db, fixture.user, fixture.app).await;

    let txn = db.begin().await.unwrap();
    let blocker = database::row(
        &txn,
        "SELECT pg_backend_pid() AS pid FROM sso_sessions WHERE id=$1 FOR UPDATE",
        [session.into()],
    )
    .await
    .try_get("", "pid")
    .unwrap();
    let state = fixture.state.clone();
    let refresh = tokio::spawn(async move {
        TokenService::new(&state)
            .handle_refresh_token(&refresh_form(client.id, &raw), &client)
            .await
    });
    database::wait_for_lock(db, blocker).await;
    // Simulate a deadline between the query timestamp and the row lock.
    sql(
        &txn,
        "UPDATE sso_sessions SET expires_at=clock_timestamp() WHERE id=$1",
        [session.into()],
    )
    .await;
    txn.commit().await.unwrap();
    let result = refresh.await.unwrap();
    assert!(
        matches!(
            result,
            Err(TokenEndpointError::OAuth {
                code: OAuth2ErrorCode::InvalidGrant,
                ..
            })
        ),
        "a session that expired while waiting cannot authorize rotation"
    );
    let rows = refresh_tokens::Entity::find().all(db).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].revoked_at.is_none());
    fixture.cleanup().await;
}

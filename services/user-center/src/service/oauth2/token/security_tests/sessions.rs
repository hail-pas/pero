use super::*;
use crate::service::{
    messaging::backchannel,
    oauth2::{app_session, keys, token_status},
};

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn session_touch_and_bounded_cleanup() {
    use crate::db::entity::sso_sessions;
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    let db = state.db.clone();
    let (raw, live) = database::create_session(&state, fixture.user).await;
    let before = sso_sessions::Entity::find_by_id(live)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    assert!(
        state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    let touched = sso_sessions::Entity::find_by_id(live)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    assert!(
        touched > before,
        "default preserves per-request idle renewal"
    );
    let config = std::sync::Arc::make_mut(&mut state.config);
    config.sso.session_idle_ttl_seconds = 3600;
    config.sso.session_touch_interval_seconds = 30;
    for _ in 0..10 {
        assert!(
            state
                .session_service()
                .validate(&raw)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(
        sso_sessions::Entity::find_by_id(live)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .last_seen_at,
        touched
    );
    sql(
        &db,
        "UPDATE sso_sessions SET last_seen_at=now()-interval '31 seconds' WHERE id=$1",
        vec![live.into()],
    )
    .await;
    assert!(
        state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sso_sessions::Entity::find_by_id(live)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .last_seen_at
            > touched
    );
    // More than one batch, including grants whose own expiration is still in the future.
    sql(&db, "INSERT INTO sso_sessions(token_hash,user_id,created_at,expires_at) SELECT 'expired-'||n,$1,now()-interval '2 days',now()-interval '1 day' FROM generate_series(1,1100) n", vec![fixture.user.into()]).await;
    let expired = database::row(&db,
        "INSERT INTO sso_sessions(token_hash,user_id,created_at,last_seen_at,expires_at)
         VALUES('idle-expired',$1,now()-interval '2 hours',now()-interval '2 hours',now()+interval '1 day')
         RETURNING id,last_seen_at", [fixture.user.into()]).await;
    crate::db::helper::session::touch_if_due(
        &db,
        expired.try_get("", "id").unwrap(),
        expired.try_get("", "last_seen_at").unwrap(),
        &state.config.sso,
    )
    .await
    .unwrap();
    let after_touch = sso_sessions::Entity::find_by_id(expired.try_get::<Uuid>("", "id").unwrap())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_touch.last_seen_at,
        expired
            .try_get::<time::OffsetDateTime>("", "last_seen_at")
            .unwrap(),
        "a late activity write must not revive an idle session"
    );
    sql(&db, "INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,expires_at) SELECT token_hash,user_id,$1,$2,id,now()+interval '1 day' FROM sso_sessions", vec![fixture.app.into(),fixture.client.into()]).await;
    sql(&db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,expires_at) SELECT token_hash,user_id,$1,$2,id,'https://client.example.test/callback',now()+interval '5 minutes' FROM sso_sessions", vec![fixture.app.into(),fixture.client.into()]).await;
    sql(
        &db,
        "UPDATE oauth_clients SET backchannel_logout_uri='https://client.example.test/logout' WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    sql(&db, "INSERT INTO app_sessions(user_id,app_id,sso_session_id) SELECT user_id,$1,id FROM sso_sessions WHERE token_hash IN ('expired-1','idle-expired') OR id=$2", vec![fixture.app.into(),live.into()]).await;
    sql(
        &db,
        "INSERT INTO client_sessions(app_session_id,client_id) SELECT id,$1 FROM app_sessions",
        vec![fixture.client.into()],
    )
    .await;
    assert_eq!(
        crate::db::helper::cleanup::clean_expired_sso_sessions(
            &db,
            state.config.sso.session_idle_ttl_seconds,
        )
        .await
        .unwrap(),
        1101
    );
    let delivery = database::row(&db, "SELECT count(*) AS total,count(*) FILTER (WHERE session_id IN (SELECT c.id FROM client_sessions c JOIN app_sessions a ON a.id=c.app_session_id WHERE a.sso_session_id=$1)) AS live FROM backchannel_logout_deliveries", [live.into()]).await;
    assert_eq!(delivery.try_get::<i64>("", "total").unwrap(), 2);
    assert_eq!(delivery.try_get::<i64>("", "live").unwrap(), 0);
    let row = database::row(&db, "SELECT (SELECT count(*) FROM refresh_tokens) AS refresh, (SELECT count(*) FROM authorization_codes) AS codes", []).await;
    assert_eq!(row.try_get::<i64>("", "refresh").unwrap(), 1);
    assert_eq!(row.try_get::<i64>("", "codes").unwrap(), 1);
    assert!(
        state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    sql(
        &db,
        "UPDATE sso_sessions SET revoked_at=now() WHERE id=$1",
        vec![live.into()],
    )
    .await;
    assert!(
        state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_none(),
        "touch batching never delays revocation"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn lifecycle_guards_and_transactional_logout() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    assert_eq!(
        keys::health(db, fixture.provider).await.unwrap()["healthy"],
        true
    );
    assert!(
        keys::revoke(
            db,
            &database::management_actor(db).await,
            fixture.provider,
            "old"
        )
        .await
        .is_err()
    );
    let (_, sid) = database::create_session(&fixture.state, fixture.user).await;
    sql(db,"UPDATE oauth_clients SET backchannel_logout_uri='https://rp.example.test/logout' WHERE id=$1",vec![fixture.client.into()]).await;
    sql(
        db,
        "INSERT INTO app_sessions(user_id,app_id,sso_session_id) VALUES($1,$2,$3)",
        vec![fixture.user.into(), fixture.app.into(), sid.into()],
    )
    .await;
    let rp_sid = Uuid::now_v7();
    sql(db, "INSERT INTO client_sessions(id,app_session_id,client_id) SELECT $1,id,$2 FROM app_sessions WHERE sso_session_id=$3", vec![rp_sid.into(),fixture.client.into(),sid.into()]).await;
    let txn = db.begin().await.unwrap();
    crate::db::helper::session::revoke(&txn, sid, Some("test".into()))
        .await
        .unwrap();
    txn.rollback().await.unwrap();
    let count = database::row(
        db,
        "SELECT count(*) AS n FROM backchannel_logout_deliveries",
        [],
    )
    .await;
    assert_eq!(count.try_get::<i64>("", "n").unwrap(), 0);
    // One immutable delivery belongs to the revoked RP session, not the SSO ID.
    sql(
        db,
        "UPDATE oauth_clients SET backchannel_logout_uri='https://rp.example.test/session' WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    sql(
        db,
        "UPDATE sso_sessions SET revoked_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    fixture
        .state
        .session_service()
        .revoke_login_state(sid, "logout")
        .await
        .unwrap();
    fixture
        .state
        .session_service()
        .revoke_login_state(sid, "logout")
        .await
        .unwrap();
    let count = database::row(
        db,
        "SELECT count(*) AS n FROM backchannel_logout_deliveries",
        [],
    )
    .await;
    assert_eq!(count.try_get::<i64>("", "n").unwrap(), 1);
    struct LogoutReceiver {
        seen: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    }
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for LogoutReceiver {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            assert_eq!(request.uri(), "https://rp.example.test/session");
            assert!(
                request
                    .extensions()
                    .get::<pero_http_client_core::NoRetry>()
                    .is_some()
            );
            assert_eq!(
                request.headers()[http::header::CONTENT_TYPE],
                "application/x-www-form-urlencoded"
            );
            let token = url::form_urlencoded::parse(request.body())
                .find(|(k, _)| k == "logout_token")
                .unwrap()
                .1
                .into_owned();
            let header = jsonwebtoken::decode_header(&token).unwrap();
            assert_eq!(header.typ.as_deref(), Some("logout+jwt"));
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
            validation.set_issuer(&["https://issuer.example.test"]);
            validation.validate_aud = false;
            let claims = jsonwebtoken::decode::<serde_json::Value>(
                &token,
                &jsonwebtoken::DecodingKey::from_rsa_pem(TEST_PUBLIC_KEY.as_bytes()).unwrap(),
                &validation,
            )
            .unwrap()
            .claims;
            assert!(claims.get("nonce").is_none());
            assert_eq!(
                claims["events"],
                serde_json::json!({"http://schemas.openid.net/event/backchannel-logout":{}})
            );
            let mut seen = self.seen.lock().unwrap();
            seen.push(claims);
            Ok(pero_http_client_core::HttpResponse {
                status: if seen.len() == 1 {
                    http::StatusCode::SERVICE_UNAVAILABLE
                } else {
                    http::StatusCode::OK
                },
                headers: Default::default(),
                body: vec![],
            })
        }
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut delivery_state = fixture.state.clone();
    delivery_state.http_client = std::sync::Arc::new(LogoutReceiver { seen: seen.clone() });
    // Removing or changing the receiver must prevent delivery to a stale endpoint.
    for endpoint in [None, Some("https://rp.example.test/replacement")] {
        sql(
            db,
            "UPDATE oauth_clients SET backchannel_logout_uri=$2 WHERE id=$1",
            vec![fixture.client.into(), endpoint.map(str::to_owned).into()],
        )
        .await;
        assert!(!backchannel::deliver_one(&delivery_state).await.unwrap());
    }
    assert!(seen.lock().unwrap().is_empty());
    sql(
        db,
        "UPDATE oauth_clients SET backchannel_logout_uri='https://rp.example.test/session' WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    assert!(backchannel::deliver_one(&delivery_state).await.unwrap());
    sql(
        db,
        "UPDATE backchannel_logout_deliveries SET next_attempt_at=now()",
        vec![],
    )
    .await;
    assert!(backchannel::deliver_one(&delivery_state).await.unwrap());
    {
        let claims = seen.lock().unwrap();
        assert_eq!(claims.len(), 2);
        assert_eq!(claims[0]["jti"], claims[1]["jti"]);
        assert_eq!(claims[0]["sid"], rp_sid.to_string());
        assert_eq!(claims[0]["aud"], fixture.client.to_string());
    }
    let key = crate::db::helper::signing_key::require_active_signing_key(db)
        .await
        .unwrap();
    key.record_issuance(db, 86_400).await.unwrap();
    let before = crate::db::helper::signing_key::find_verification_key_by_kid(db, &key.kid)
        .await
        .unwrap()
        .unwrap()
        .last_issued_until;
    key.record_issuance(db, 120).await.unwrap();
    let after = crate::db::helper::signing_key::find_verification_key_by_kid(db, &key.kid)
        .await
        .unwrap()
        .unwrap()
        .last_issued_until;
    assert!(before.is_some());
    assert_eq!(before, after);
    sql(
        db,
        "UPDATE identity_provider_keys SET active=false WHERE kid=$1",
        vec![key.kid.clone().into()],
    )
    .await;
    assert!(matches!(
        keys::revoke(
            db,
            &database::management_actor(db).await,
            fixture.provider,
            &key.kid
        )
        .await,
        Err(crate::service::ManagementError::Invalid(
            "key_still_needed_for_verification"
        ))
    ));
    assert!(key.record_issuance(db, 120).await.is_err());
    sql(db,"UPDATE identity_provider_keys SET last_issued_until=now()-interval '1 second' WHERE kid=$1",vec![key.kid.clone().into()]).await;
    keys::revoke(
        db,
        &database::management_actor(db).await,
        fixture.provider,
        &key.kid,
    )
    .await
    .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn application_device_limit_and_takeover() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let service = TokenService::new(&fixture.state);
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let (_, first) = database::create_session(&fixture.state, fixture.user).await;
    let (_, second) = database::create_session(&fixture.state, fixture.user).await;
    let tenant =
        crate::service::organizations::tenant_context::resolve(db, fixture.user, fixture.app, None)
            .await
            .unwrap()
            .unwrap();
    let request = async |sso: Uuid, confirmed: bool| {
        let raw = pero_utils::crypto::generate_token();
        let snapshot = app_session::latest(db, fixture.user, fixture.app, sso)
            .await
            .unwrap();
        sql(db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,redirect_uri,scopes,expires_at,admission_session_id,admission_revoked,takeover_allowed) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes',$9,$10,$11)",
            vec![pero_utils::crypto::sha256_hex(&raw).into(), fixture.user.into(), fixture.app.into(),
                fixture.client.into(), sso.into(), tenant.tenant_id.into(), tenant.tenant_version.into(),
                tenant.tenant_member_version.into(), snapshot.as_ref().map(|d| d.id).into(),
                snapshot.is_some_and(|d| d.revoked).into(), confirmed.into()]).await;
        authorization_form(fixture.client, raw)
    };
    let a = request(first, false).await;
    let b = request(second, false).await;
    let (a, b) = tokio::join!(
        service.handle_authorization_code(&a, &client),
        service.handle_authorization_code(&b, &client),
    );
    let (winner, loser, original) = match (a, b) {
        (
            Ok(tokens),
            Err(TokenEndpointError::OAuth {
                code: OAuth2ErrorCode::InvalidGrant,
                ..
            }),
        ) => (first, second, tokens),
        (
            Err(TokenEndpointError::OAuth {
                code: OAuth2ErrorCode::InvalidGrant,
                ..
            }),
            Ok(tokens),
        ) => (second, first, tokens),
        _ => panic!("one device must win the unconfirmed admission"),
    };
    let stale = request(winner, false).await;
    let takeover = request(loser, true).await;
    let Ok(replacement) = service.handle_authorization_code(&takeover, &client).await else {
        panic!("confirmed takeover failed");
    };
    assert!(
        token_status::active_access(&fixture.state, &original.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        token_status::active_access(&fixture.state, &replacement.access_token)
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        service.handle_authorization_code(&stale, &client).await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(matches!(
        service
            .handle_refresh_token(
                &refresh_form(fixture.client, original.refresh_token.as_deref().unwrap()),
                &client
            )
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(
        app_session::needs_confirmation(db, fixture.user, fixture.app, winner, 60)
            .await
            .unwrap()
    );
    let count = || async {
        database::row(db, "SELECT count(*) AS n FROM app_sessions WHERE user_id=$1 AND app_id=$2 AND revoked_at IS NULL",
            [fixture.user.into(), fixture.app.into()]).await.try_get::<i64>("", "n").unwrap()
    };
    assert_eq!(count().await, 1);
    // Relaxation never resurrects old credentials; confirmed re-entry gets a new sid.
    sql(
        db,
        "UPDATE apps SET max_sessions=2 WHERE id=$1",
        vec![fixture.app.into()],
    )
    .await;
    let reentry = request(winner, true).await;
    let Ok(reentered) = service.handle_authorization_code(&reentry, &client).await else {
        panic!("second device failed");
    };
    assert_eq!(count().await, 2);
    assert!(
        token_status::active_access(&fixture.state, &original.access_token)
            .await
            .unwrap()
            .is_none()
    );
    sql(
        db,
        "UPDATE apps SET max_sessions=0 WHERE id=$1",
        vec![fixture.app.into()],
    )
    .await;
    let (_, third) = database::create_session(&fixture.state, fixture.user).await;
    let unlimited = request(third, false).await;
    let Ok(latest) = service.handle_authorization_code(&unlimited, &client).await else {
        panic!("unlimited admission failed");
    };
    assert_eq!(count().await, 3);
    let txn = db.begin().await.unwrap();
    database::sql(
        &txn,
        "UPDATE apps SET max_sessions=1 WHERE id=$1",
        [fixture.app.into()],
    )
    .await;
    app_session::prune(&txn, fixture.app, 1, 60).await.unwrap();
    txn.commit().await.unwrap();
    assert_eq!(count().await, 1);
    assert!(
        token_status::active_access(&fixture.state, &replacement.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        token_status::active_access(&fixture.state, &reentered.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        token_status::active_access(&fixture.state, &latest.access_token)
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

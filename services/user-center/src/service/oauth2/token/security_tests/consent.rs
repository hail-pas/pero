use super::*;
use crate::service::{accounts::account_security, oauth2::token_status};

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn consent_submissions_bind_to_the_displayed_request_and_session() {
    use crate::web::{
        security::AuthReqCookieValue,
        sso::{consent, dto::ConsentForm},
    };
    use axum_extra::extract::cookie::{Cookie, CookieJar};
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let client_b = Uuid::now_v7();
    sql(&state.db,"INSERT INTO oauth_clients(id,app_id,identifier,type,redirect_uris,scopes) VALUES($1,$2,$3,'public',ARRAY['https://client.example.test/callback'],ARRAY['openid'])",vec![client_b.into(),fixture.app.into(),client_b.to_string().into()]).await;
    let (raw, sid) = database::create_session(state, fixture.user).await;
    let (jar, csrf_token) = state
        .web_security()
        .ensure_csrf(CookieJar::new().add(Cookie::new("pero_sso", raw)));
    let request_cookie = state.cookie_factory().auth_req_cookie_name();
    let mut requests = Vec::new();
    let pkce = pero_utils::oauth::pkce::PkcePair::generate();
    for client in [fixture.client, client_b] {
        let id = Uuid::now_v7();
        sql(&state.db,"INSERT INTO authorization_requests(id,client_id,app_id,redirect_uri,scopes,code_challenge,expires_at) VALUES($1,$2,$3,'https://client.example.test/callback',ARRAY['openid'],$4,now()+interval '5 minutes')",vec![id.into(),client.into(),fixture.app.into(),pkce.code_challenge.clone().into()]).await;
        bind_test_grants(&state.db, fixture.user, fixture.app).await;
        let token = state
            .cookie_factory()
            .encode_auth_request(&AuthReqCookieValue {
                first: None,
                auth_request_id: id,
                user_id: fixture.user,
                session_id: sid,
            })
            .unwrap();
        let page = consent::get(
            axum::extract::State(state.clone()),
            jar.clone()
                .add(Cookie::new(request_cookie.clone(), token.clone())),
            axum::extract::Query(Default::default()),
        )
        .await;
        let data: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(page.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(data["data"]["request_token"], token);
        requests.push((id, token));
    }
    // The second tab has replaced the shared cookie, but the first tab still submits A.
    let jar = jar.add(Cookie::new(request_cookie.clone(), requests[1].1.clone()));
    let (other_raw, _) = database::create_session(state, fixture.user).await;
    let other_jar = CookieJar::new().add(Cookie::new("pero_sso", other_raw));
    let (other_jar, other_csrf) = state.web_security().ensure_csrf(other_jar);
    let rejected = consent::post(
        axum::extract::State(state.clone()),
        other_jar,
        axum::Form(ConsentForm {
            action: "allow".into(),
            csrf_token: other_csrf,
            request_token: requests[0].1.clone(),
        }),
    )
    .await;
    assert_eq!(
        rejected.headers()["location"],
        "/sso/error?code=invalid_request"
    );
    let response = consent::post(
        axum::extract::State(state.clone()),
        jar.clone(),
        axum::Form(ConsentForm {
            action: "allow".into(),
            csrf_token: csrf_token.clone(),
            request_token: requests[0].1.clone(),
        }),
    )
    .await;
    assert!(
        response.headers()["location"]
            .to_str()
            .unwrap()
            .contains("code=")
    );
    let expected_cookie = format!("{request_cookie}={}", requests[1].1);
    assert!(
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .all(|value| {
                let value = value.to_str().unwrap();
                !value.starts_with(&format!("{request_cookie}="))
                    || value.split(';').next() == Some(expected_cookie.as_str())
            })
    );
    let codes = crate::db::entity::authorization_codes::Entity::find()
        .all(&state.db)
        .await
        .unwrap();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].client_id, fixture.client);
    // Declining another request must not remove an existing grant.
    sql(
        &state.db,
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![fixture.user.into(), client_b.into()],
    )
    .await;
    sql(
        &state.db,
        "UPDATE oauth_clients SET redirect_uris=ARRAY['https://client.example.test/new-callback'] WHERE id=$1",
        vec![client_b.into()],
    )
    .await;
    let response = consent::post(
        axum::extract::State(state.clone()),
        jar.clone(),
        axum::Form(ConsentForm {
            action: "deny".into(),
            csrf_token: csrf_token.clone(),
            request_token: requests[1].1.clone(),
        }),
    )
    .await;
    assert_eq!(
        response.headers()["location"],
        "/sso/error?code=invalid_request"
    );
    sql(
        &state.db,
        "UPDATE oauth_clients SET redirect_uris=ARRAY['https://client.example.test/callback'] WHERE id=$1",
        vec![client_b.into()],
    )
    .await;
    let response = consent::post(
        axum::extract::State(state.clone()),
        jar,
        axum::Form(ConsentForm {
            action: "deny".into(),
            csrf_token,
            request_token: requests[1].1.clone(),
        }),
    )
    .await;
    assert!(
        response.headers()["location"]
            .to_str()
            .unwrap()
            .contains("error=access_denied")
    );
    let grants = crate::db::entity::user_consents::Entity::find()
        .all(&state.db)
        .await
        .unwrap();
    assert_eq!(grants.len(), 2);
    assert!(grants.iter().any(|grant| grant.client_id == fixture.client));
    assert!(grants.iter().any(|grant| grant.client_id == client_b));
    assert!(
        crate::db::entity::authorization_requests::Entity::find_by_id(requests[1].0)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap()
            .completed_at
            .is_some()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn concurrent_first_consents_both_issue_codes() {
    let fixture = SecurityFixture::new().await;
    sql(
        &fixture.state.db,
        "UPDATE oauth_clients SET scopes=ARRAY['openid','profile'] WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    let (_, session_id) = database::create_session(&fixture.state, fixture.user).await;
    let now = time::OffsetDateTime::now_utc();
    let session = crate::state::session::SsoSession {
        id: session_id,
        user_id: fixture.user,
        identity_id: None,
        created_at: now,
        reauthenticated_at: Some(now),
    };
    let mut requests = Vec::new();
    for scope in ["openid", "profile"] {
        let id = Uuid::now_v7();
        sql(&fixture.state.db, "INSERT INTO authorization_requests(id,client_id,app_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,'https://client.example.test/callback',ARRAY[$4::text],now()+interval '5 minutes')", vec![id.into(),fixture.client.into(),fixture.app.into(),scope.into()]).await;
        bind_test_grants(&fixture.state.db, fixture.user, fixture.app).await;
        requests.push(id);
    }
    let oauth = fixture.state.oauth_service();
    let (first, second) = tokio::join!(
        oauth.issue_auth_code_with_consent(requests[0], &session, true, false),
        oauth.issue_auth_code_with_consent(requests[1], &session, true, false),
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert_ne!(first, second);
    let grants = crate::db::entity::user_consents::Entity::find()
        .all(&fixture.state.db)
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scopes, vec!["openid", "profile"]);
    let codes = crate::db::entity::authorization_codes::Entity::find()
        .all(&fixture.state.db)
        .await
        .unwrap();
    assert_eq!(codes.len(), 2);
    assert!(codes.iter().any(|code| code.scopes == vec!["openid"]));
    assert!(codes.iter().any(|code| code.scopes == vec!["profile"]));

    // Both codes were issued before this browser had an application device.
    // Their parallel exchanges must reuse one device and one RP session.
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(&fixture.state.db)
        .await
        .unwrap()
        .unwrap();
    let exchange = |code| authorization_form(fixture.client, code);
    let first = exchange(first);
    let second = exchange(second);
    let service = TokenService::new(&fixture.state);
    let (first, second) = tokio::join!(
        service.handle_authorization_code(&first, &client),
        service.handle_authorization_code(&second, &client),
    );
    let (Ok(first), Ok(second)) = (first, second) else {
        panic!("concurrent same-device grants must both succeed");
    };
    let first = token_status::active_access(&fixture.state, &first.access_token)
        .await
        .unwrap()
        .unwrap();
    let second = token_status::active_access(&fixture.state, &second.access_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.claims.sid, second.claims.sid);

    // A denial that already passed the HTTP precheck must not overwrite a
    // completion committed while its UPDATE was waiting for the request lock.
    use axum_extra::extract::cookie::{Cookie, CookieJar};
    let request = Uuid::now_v7();
    sql(&fixture.state.db, "INSERT INTO authorization_requests(id,client_id,app_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')", vec![request.into(),fixture.client.into(),fixture.app.into()]).await;
    bind_test_grants(&fixture.state.db, fixture.user, fixture.app).await;
    let (raw, _) = database::create_session(&fixture.state, fixture.user).await;
    let session = fixture
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let request_token = fixture
        .state
        .cookie_factory()
        .encode_auth_request(&crate::web::security::AuthReqCookieValue {
            first: None,
            auth_request_id: request,
            user_id: fixture.user,
            session_id: session.id,
        })
        .unwrap();
    let (jar, csrf_token) = fixture
        .state
        .web_security()
        .ensure_csrf(CookieJar::new().add(Cookie::new("pero_sso", raw)));
    let txn = fixture.state.db.begin().await.unwrap();
    database::sql(
        &txn,
        "SELECT id FROM authorization_requests WHERE id=$1 FOR UPDATE",
        [request.into()],
    )
    .await;
    let blocker: i32 = database::row(&txn, "SELECT pg_backend_pid() AS pid", [])
        .await
        .try_get("", "pid")
        .unwrap();
    let state = fixture.state.clone();
    let denial = tokio::spawn(async move {
        crate::web::sso::consent::post(
            axum::extract::State(state),
            jar,
            axum::Form(crate::web::sso::dto::ConsentForm {
                action: "deny".into(),
                csrf_token,
                request_token,
            }),
        )
        .await
    });
    database::wait_for_lock(&fixture.state.db, blocker).await;
    database::sql(
        &txn,
        "UPDATE authorization_requests SET completed_at=now(),authorized_user_id=$2 WHERE id=$1",
        [request.into(), fixture.user.into()],
    )
    .await;
    txn.commit().await.unwrap();
    let response = denial.await.unwrap();
    assert_eq!(
        response.headers()["location"],
        "/sso/error?code=invalid_request"
    );
    assert!(
        crate::db::entity::user_consents::Entity::find_by_id((fixture.user, fixture.client))
            .one(&fixture.state.db)
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn personal_app_mfa_is_optional_scoped_and_enforced_for_tokens() {
    use crate::db::entity::sso_sessions;
    use sea_orm::{ColumnTrait, QueryFilter};
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let db = &state.db;
    // Enrolled administrators still log into ordinary apps without an OTP by default.
    sql(
        db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![fixture.user.into()],
    )
    .await;
    sql(db,"INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![fixture.user.into()]).await;
    let (raw, sid) = database::create_session(state, fixture.user).await;
    let session = state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let ready = || {
        crate::db::helper::session::app_query(time::OffsetDateTime::now_utc(), 60, fixture.app)
            .filter(sso_sessions::Column::Id.eq(sid))
    };
    assert!(ready().one(db).await.unwrap().is_some());
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(state);
    let code = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')",vec![pero_utils::crypto::sha256_hex(&code).into(),fixture.user.into(),fixture.app.into(),fixture.client.into(),sid.into()]).await;
    bind_test_grants(db, fixture.user, fixture.app).await;
    let request = authorization_form(fixture.client, code);
    let Ok(tokens) = service.handle_authorization_code(&request, &client).await else {
        panic!("ordinary application must accept primary login")
    };
    assert!(
        token_status::active_access(state, &tokens.access_token)
            .await
            .unwrap()
            .is_some()
    );
    let Ok(refreshed) = service
        .handle_refresh_token(
            &refresh_form(fixture.client, tokens.refresh_token.as_deref().unwrap()),
            &client,
        )
        .await
    else {
        panic!("ordinary app refresh must not require MFA")
    };
    // Enforced at online token use and refresh, independently of browser redirects.
    sql(
        db,
        "UPDATE user_app_access SET require_mfa=true WHERE user_id=$1 AND app_id=$2",
        vec![fixture.user.into(), fixture.app.into()],
    )
    .await;
    assert!(
        token_status::active_access(state, &refreshed.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        service
            .handle_refresh_token(
                &refresh_form(fixture.client, refreshed.refresh_token.as_deref().unwrap()),
                &client
            )
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    let blocked_code = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')",vec![pero_utils::crypto::sha256_hex(&blocked_code).into(),fixture.user.into(),fixture.app.into(),fixture.client.into(),sid.into()]).await;
    bind_test_grants(db, fixture.user, fixture.app).await;
    let blocked_request = TokenRequest {
        code: Some(blocked_code),
        ..request
    };
    assert!(matches!(
        service
            .handle_authorization_code(&blocked_request, &client)
            .await,
        Err(TokenEndpointError::OAuth {
            code: OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    sql(
        db,
        "UPDATE user_app_access SET require_mfa=false WHERE user_id=$1 AND app_id=$2",
        vec![fixture.user.into(), fixture.app.into()],
    )
    .await;
    // Setting changes require recent MFA, even though ordinary application access does not.
    assert!(
        account_security::set_app_mfa(state, &session, fixture.app, true)
            .await
            .is_err()
    );
    sql(
        db,
        "UPDATE sso_sessions SET mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    account_security::set_app_mfa(state, &session, fixture.app, true)
        .await
        .unwrap();
    assert!(
        token_status::active_access(state, &refreshed.access_token)
            .await
            .unwrap()
            .is_none(),
        "preference changes revoke previous grants"
    );
    let (_, pending) = database::create_session(state, fixture.user).await;
    assert!(
        crate::db::helper::session::app_query(time::OffsetDateTime::now_utc(), 60, fixture.app)
            .filter(sso_sessions::Column::Id.eq(pending))
            .one(db)
            .await
            .unwrap()
            .is_none()
    );
    // Another application and another user are unaffected by this preference.
    let other_app = Uuid::now_v7();
    let other_user = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO apps(id,code,name) VALUES($1,$2,'Other')",
        vec![other_app.into(), other_app.to_string().into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO users(id,username) VALUES($1,$2)",
        vec![other_user.into(), other_user.to_string().into()],
    )
    .await;
    for (user, app) in [(fixture.user, other_app), (other_user, fixture.app)] {
        sql(
            db,
            "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
            vec![user.into(), app.into()],
        )
        .await;
        let (_, id) = database::create_session(state, user).await;
        assert!(
            crate::db::helper::session::app_query(time::OffsetDateTime::now_utc(), 60, app)
                .filter(sso_sessions::Column::Id.eq(id))
                .one(db)
                .await
                .unwrap()
                .is_some()
        );
    }
    // Turning it back off restores default behavior for new primary sessions.
    account_security::set_app_mfa(state, &session, fixture.app, false)
        .await
        .unwrap();
    assert!(
        crate::db::helper::session::app_query(time::OffsetDateTime::now_utc(), 60, fixture.app)
            .filter(sso_sessions::Column::Id.eq(pending))
            .one(db)
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

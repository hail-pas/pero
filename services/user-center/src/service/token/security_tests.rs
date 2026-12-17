mod database {
    use crate as user_center;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/database.rs"
    ));
}
// Run against a fresh, dedicated PostgreSQL 18 database with migrations applied.
use super::*;
use crate::{
    config::AppConfig,
    db::entity::{oauth_clients, refresh_tokens},
    service::{
        account::AccountService,
        contact::{ContactChannel, ContactVerificationService},
        password::PasswordIdentityService,
    },
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Statement, TransactionTrait,
};
use uuid::Uuid;

async fn sql(db: &sea_orm::DatabaseConnection, query: &str, values: Vec<sea_orm::Value>) {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        query,
        values,
    ))
    .await
    .unwrap();
}

// Bind hand-built protocol fixtures to the same personal tenant as issued grants.
async fn bind_test_grants(db: &sea_orm::DatabaseConnection, user: Uuid, app: Uuid) {
    let ctx = crate::service::tenant_context::resolve(db, user, app, None)
        .await
        .unwrap()
        .expect("personal tenant");
    sql(
        db,
        "UPDATE authorization_requests SET tenant_id=$2 WHERE app_id=$1 AND tenant_id IS NULL",
        vec![app.into(), ctx.tenant_id.into()],
    )
    .await;
    for table in ["authorization_codes", "refresh_tokens"] {
        let statement = format!(
            "UPDATE {table} SET tenant_id=$3,tenant_version=$4,tenant_member_version=$5 WHERE user_id=$1 AND app_id=$2 AND tenant_id IS NULL"
        );
        sql(
            db,
            &statement,
            vec![
                user.into(),
                app.into(),
                ctx.tenant_id.into(),
                ctx.tenant_version.into(),
                ctx.tenant_member_version.into(),
            ],
        )
        .await;
    }
    // Direct SQL fixtures bypass token issuance: give pending refresh grants their
    // own RP session and snapshot the device for unconsumed authorization codes.
    sql(db, "INSERT INTO app_sessions(user_id,app_id,sso_session_id) SELECT DISTINCT r.user_id,r.app_id,r.session_id FROM refresh_tokens r WHERE r.user_id=$1 AND r.app_id=$2 AND r.session_id IS NOT NULL AND r.client_session_id IS NULL AND r.revoked_at IS NULL ON CONFLICT(user_id,app_id,sso_session_id) WHERE revoked_at IS NULL DO NOTHING", vec![user.into(),app.into()]).await;
    sql(db, "INSERT INTO client_sessions(app_session_id,client_id,tenant_id) SELECT DISTINCT a.id,r.client_id,r.tenant_id FROM refresh_tokens r JOIN app_sessions a ON a.user_id=r.user_id AND a.app_id=r.app_id AND a.sso_session_id=r.session_id AND a.revoked_at IS NULL WHERE r.user_id=$1 AND r.app_id=$2 AND r.client_session_id IS NULL AND r.revoked_at IS NULL ON CONFLICT(app_session_id,client_id,tenant_id) WHERE revoked_at IS NULL DO NOTHING", vec![user.into(),app.into()]).await;
    sql(db, "UPDATE refresh_tokens r SET client_session_id=c.id FROM app_sessions a JOIN client_sessions c ON c.app_session_id=a.id WHERE r.user_id=$1 AND r.app_id=$2 AND r.user_id=a.user_id AND r.app_id=a.app_id AND r.session_id=a.sso_session_id AND r.client_id=c.client_id AND r.tenant_id IS NOT DISTINCT FROM c.tenant_id AND r.client_session_id IS NULL AND r.revoked_at IS NULL AND a.revoked_at IS NULL AND c.revoked_at IS NULL", vec![user.into(),app.into()]).await;
    sql(db, "UPDATE authorization_codes k SET admission_session_id=a.id,admission_revoked=a.revoked_at IS NOT NULL,takeover_allowed=true FROM (SELECT DISTINCT ON (user_id,app_id,sso_session_id) id,user_id,app_id,sso_session_id,revoked_at FROM app_sessions ORDER BY user_id,app_id,sso_session_id,created_at DESC,id DESC) a WHERE k.user_id=$1 AND k.app_id=$2 AND k.user_id=a.user_id AND k.app_id=a.app_id AND k.session_id=a.sso_session_id AND k.consumed_at IS NULL AND k.admission_session_id IS NULL", vec![user.into(),app.into()]).await;
}

struct SecurityFixture {
    fixture: database::DatabaseFixture,
    guard: pero_db_seaorm::DatabaseGuard,
    state: AppState,
    user: Uuid,
    app: Uuid,
    client: Uuid,
    provider: Uuid,
}

impl SecurityFixture {
    async fn new() -> Self {
        let fixture = database::DatabaseFixture::new().await;
        let config: AppConfig = serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"test-only-database-key","min_connections":1,"max_connections":8},
        "redis":{"url":"redis://127.0.0.1:1","connect_timeout_secs":1,"command_timeout_secs":1},
        "sso":{"cookie_signing_secret":"test-only-cookie-signing-key-long-enough","session_idle_ttl_seconds":60},
        "oidc":{"issuer":"https://issuer.example.test"},
        "notification":{"bearer_token":"test-gateway-secret"},
        "password_reset":{"signing_key":"test-only-recovery-signing-key-long-enough"}
    })).unwrap();
        let (db, guard) = crate::db::init::init_db(&config).await.unwrap();
        fixture.migrate(&db).await;
        let cache = pero_cache_redis::RedisCacheStore::from_config(&config.redis).unwrap();
        let http =
            pero_http_client_reqwest::ReqwestHttpClient::from_config(&config.http_config).unwrap();
        let state = AppState::new(config, db.clone(), cache, http);
        let _router = crate::router::build(state.clone());
        let (user, app, client, provider) = (
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
        );
        sql(
            &db,
            "INSERT INTO users(id,username) VALUES ($1,$2)",
            vec![user.into(), user.to_string().into()],
        )
        .await;
        sql(
            &db,
            "INSERT INTO apps(id,code,name) VALUES ($1,$2,'Test')",
            vec![app.into(), app.to_string().into()],
        )
        .await;
        sql(
            &db,
            "INSERT INTO user_app_access(user_id,app_id) VALUES ($1,$2)",
            vec![user.into(), app.into()],
        )
        .await;
        sql(&db,"INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce) VALUES ($1,$2,$3,'test-hash','confidential',ARRAY['https://client.example.test/callback'],ARRAY['openid']::text[],false)",vec![client.into(),app.into(),client.to_string().into()]).await;
        sql(&db,"INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES ($1,'local','Local','local','https://issuer.example.test')",vec![provider.into()]).await;
        let key_id = Uuid::now_v7();
        sql(&db,"INSERT INTO identity_provider_keys(id,provider_id,kid,public_key_pem,active) VALUES ($1,$2,'old',$3,true)",vec![key_id.into(),provider.into(),include_str!("../../../../../tests/fixtures/rsa-public.pem").into()]).await;
        crate::db::crypto_expr::update_signing_key_private_key(
            &db,
            include_str!("../../../../../tests/fixtures/rsa-private.pem"),
            key_id,
        )
        .await
        .unwrap();
        Self {
            fixture,
            guard,
            state,
            user,
            app,
            client,
            provider,
        }
    }
    async fn cleanup(self) {
        self.guard.shutdown().await;
        self.fixture.cleanup().await;
    }
}

fn refresh_form(client: Uuid, raw: &str) -> TokenRequest {
    TokenRequest {
        device_code: None,
        grant_type: "refresh_token".into(),
        code: None,
        redirect_uri: None,
        code_verifier: None,
        refresh_token: Some(raw.into()),
        scope: None,
        client_id: client.to_string(),
        client_secret: None,
    }
}

fn verification_notice(nonce: &str) -> crate::service::verification::VerificationCode {
    let code = "123456";
    crate::service::verification::VerificationCode {
        code: code.into(),
        nonce: nonce.into(),
    }
}

fn use_test_redis(state: &mut AppState) {
    let config = &mut std::sync::Arc::make_mut(&mut state.config).redis;
    config.url = std::env::var("PERO_TEST_REDIS_URL")
        .unwrap()
        .parse()
        .unwrap();
    state.cache =
        std::sync::Arc::new(pero_cache_redis::RedisCacheStore::from_config(config).unwrap());
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn formatted_identifiers_keep_their_database_identity() {
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    use_test_redis(&mut state);
    let source = std::net::IpAddr::V6(std::net::Ipv6Addr::from(fixture.user.as_u128()));
    let base = format!("9{}", uuid::Uuid::now_v7().as_u128());
    let formatted = format!("{base}-123");
    let compact = format!("{base}123");
    let phone_suffix = fixture.user.as_u128() % 1_000_000;
    let phone = format!("+447400{phone_suffix:06}");
    let formatted_phone = format!("0044 (0)7400 {phone_suffix:06}");
    let phone_with_extension = format!("+44 7400 {phone_suffix:06} ext. 123");
    let phone_with_spaces = format!("+44 7400 {phone_suffix:06}");
    let other_user = Uuid::now_v7();
    sql(
        &state.db,
        "UPDATE users SET username=$2,phone=$3,phone_verified_at=now() WHERE id=$1",
        vec![
            fixture.user.into(),
            formatted.clone().into(),
            phone.clone().into(),
        ],
    )
    .await;
    sql(
        &state.db,
        "INSERT INTO users(id,username) VALUES($1,$2)",
        vec![other_user.into(), compact.clone().into()],
    )
    .await;
    let hash = PasswordIdentityService::hash_password("OriginalPass123!")
        .await
        .unwrap();
    PasswordIdentityService::create_hashed(
        &state.db,
        fixture.user,
        fixture.provider,
        fixture.user.to_string(),
        hash,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let login = crate::service::login::LoginService::new(&state.db, &state.cache);
    let result = login
        .password_login(
            &state.session_service(),
            None,
            "username",
            &formatted,
            "OriginalPass123!",
            None,
        )
        .await;
    let token = result.unwrap_or_else(|_| panic!("password login failed"));
    let session = state
        .session_service()
        .validate(&token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.user_id, fixture.user);

    sql(
        &state.db,
        "UPDATE oauth_clients SET identifier=$2,type='public',secret_hash=NULL WHERE id=$1",
        vec![fixture.client.into(), formatted.clone().into()],
    )
    .await;
    let other_client = Uuid::now_v7();
    sql(&state.db, "INSERT INTO oauth_clients(id,app_id,identifier,type,redirect_uris) VALUES($1,$2,$3,'public',ARRAY['https://client.example.test/callback'])", vec![other_client.into(),fixture.app.into(),compact.into()]).await;
    let service = TokenService::new(&state);
    let mut form = refresh_form(fixture.client, "unused");
    form.client_id = formatted.clone();
    assert!(
        matches!(service.authenticate_client(&form).await, Ok(client) if client.id == fixture.client)
    );

    std::sync::Arc::make_mut(&mut state.config)
        .notification
        .endpoint = "https://gateway.example.test/send".into();
    let email = format!("{base}{{A}}@MAIL");
    let registered_email = crate::service::enrollment::email(&email).unwrap();
    let email_variant = registered_email.clone();
    sql(
        &state.db,
        "UPDATE users SET email=$2,email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into(), registered_email.into()],
    )
    .await;
    let (jar, csrf) = state
        .web_security()
        .ensure_csrf(axum_extra::extract::CookieJar::new());
    use ContactChannel::{Email, Phone};
    for (channel, identifier, error) in [
        (Phone, formatted_phone.as_str(), "phone_invalid"),
        (Phone, &phone_with_extension, "phone_invalid"),
        (Phone, &phone_with_spaces, "phone_invalid"),
        (Phone, "+2908999", "phone_invalid"),
        (Phone, "+80012345678", "phone_invalid"),
        (Phone, &phone, ""),
        (Phone, &phone, ""),
        (Phone, &phone, ""),
        (Phone, &phone, "rate_limited"),
        (Email, "lin.example.com", "email_invalid"),
        (Email, &email, ""),
        (Email, &email, ""),
        (Email, &email, ""),
        (Email, &email_variant, "rate_limited"),
    ] {
        let response = crate::web::sso::forgot_password::post_forgot(
            axum::extract::State(state.clone()),
            pero_api_axum::extractor::ClientIp(Some(source.into())),
            jar.clone(),
            axum::Form(crate::web::sso::dto::ForgotPasswordForm {
                csrf_token: csrf.clone(),
                identifier_type: channel,
                identifier: identifier.to_owned(),
            }),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page["data"]["success"], error.is_empty());
        assert_eq!(page["data"]["error"], error);
    }
    // One source cannot bypass the budget by rotating recipient identifiers.
    let source = pero_api_axum::extractor::ClientIp(Some("192.0.2.33/32".parse().unwrap()));
    let source_key = pero_cache_redis::rate_limit_key::rl_reset_ip
        .key(&source.for_rate_limit())
        .unwrap();
    state.cache.set(source_key.clone(), &20_u64).await.unwrap();
    let response = crate::web::sso::forgot_password::post_forgot(
        axum::extract::State(state.clone()),
        source,
        jar,
        axum::Form(crate::web::sso::dto::ForgotPasswordForm {
            csrf_token: csrf,
            identifier_type: Email,
            identifier: format!("new-{base}@example.test"),
        }),
    )
    .await;
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["data"]["error"], "rate_limited");
    state.cache.del(source_key).await.unwrap();
    // Invalid phone input must not match a stored contact.
    let invalid_phone = format!("{base}-456");
    let result = login
        .password_login(
            &state.session_service(),
            None,
            "phone",
            &invalid_phone,
            "OriginalPass123!",
            None,
        )
        .await;
    assert!(result.is_err());
    crate::service::recovery::request(&state, &invalid_phone)
        .await
        .unwrap();
    let tokens = crate::db::entity::password_reset_tokens::Entity::find()
        .all(&state.db)
        .await
        .unwrap();
    assert_eq!(tokens.len(), 6);
    assert!(tokens.iter().all(|token| token.user_id == fixture.user));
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
    let (_, downscope_session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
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
        include_str!("../../../../../tests/fixtures/rsa-public.pem"),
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
    let (_, session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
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
    let (_, session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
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
        let (_, session) = state
            .session_service()
            .create(user, None, None, None, None)
            .await
            .unwrap();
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
    let (_, authenticated_session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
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
    let mut successful_form = TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: Some(successful_code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        code_verifier: None,
        ..refresh_form(client, "")
    };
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
        include_str!("../../../../../tests/fixtures/rsa-public.pem"),
    )
    .unwrap();
    assert_eq!(claims.exp, deadline.unix_timestamp());
    let access =
        pero_utils::oauth::jwt::decode_access_token_claims_unverified(&tokens.access_token)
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
    let (_, session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let code = pero_utils::crypto::generate_token();
    sql(&db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid','email']::text[],now()+interval '5 minutes')",vec![pero_utils::crypto::sha256_hex(&code).into(),user.into(),app.into(),client.into(),session.into()]).await;
    bind_test_grants(&db, user, app).await;
    let code_form = TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        ..refresh_form(client, "")
    };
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
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn recovery_and_contact_expiry() {
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    use_test_redis(&mut state);
    let db = state.db.clone();
    let user = fixture.user;
    let provider = fixture.provider;
    let config = std::sync::Arc::make_mut(&mut state.config);
    config.notification.endpoint = "https://notify.example.test".into();
    sql(
        &db,
        "UPDATE users SET email='recovery@example.test',phone='+15551234567' WHERE id=$1",
        vec![user.into()],
    )
    .await;
    // A social-only account must not receive a reset link that cannot be used.
    crate::service::recovery::request(&state, "recovery@example.test")
        .await
        .unwrap();
    use crate::db::entity::password_reset_tokens;
    use sea_orm::PaginatorTrait;
    assert_eq!(
        password_reset_tokens::Entity::find()
            .count(&db)
            .await
            .unwrap(),
        0
    );
    let notification_count = || async {
        db.query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT count(*) AS count FROM notification_outbox WHERE kind IN ('reset_password','verify_contact')".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "count")
        .unwrap()
    };
    assert_eq!(notification_count().await, 0);
    // Outstanding recovery tokens are all consumed by a reset; a second token cannot restore access.
    let txn = db.begin().await.unwrap();
    let original_identity = PasswordIdentityService::create(
        &txn,
        user,
        provider,
        user.to_string(),
        "OldPassword123",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    txn.commit().await.unwrap();
    // Neither an unverified primary identifier nor an injected secondary identifier can recover the account.
    for identifier in ["recovery@example.test", "+15551234567"] {
        crate::service::recovery::request(&state, identifier)
            .await
            .unwrap();
    }
    assert_eq!(
        password_reset_tokens::Entity::find()
            .count(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(notification_count().await, 0);
    sql(
        &db,
        "UPDATE users SET email_verified_at=now() WHERE id=$1",
        vec![user.into()],
    )
    .await;
    crate::service::recovery::request(&state, "recovery@example.test")
        .await
        .unwrap();
    assert_eq!(
        password_reset_tokens::Entity::find()
            .count(&db)
            .await
            .unwrap(),
        1
    );
    assert_eq!(notification_count().await, 1);

    let (contact_token, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let contact_session = state
        .session_service()
        .validate(&contact_token)
        .await
        .unwrap()
        .unwrap();
    let contacts = ContactVerificationService::new(&state);
    let (_, pending_nonce) = contacts
        .create_contact_request(
            &contact_session,
            ContactChannel::Phone,
            Some("+15557654321".into()),
            Some("https://issuer.example.test"),
        )
        .await
        .ok()
        .unwrap();
    assert_eq!(notification_count().await, 2);
    let mut resets = Vec::new();
    for _ in 0..2 {
        let token = pero_utils::oauth::jwt::sign_password_reset_token(
            &user.to_string(),
            3600,
            state.config.password_reset.signing_key.expose_secret(),
        )
        .unwrap();
        sql(&db,"INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '1 hour')",vec![user.into(),pero_utils::crypto::sha256_hex(&token).into()]).await;
        resets.push(token);
    }
    let account = AccountService::new(&state);
    assert!(
        account
            .reset_password(&resets[0], "NewPassword123", "NewPassword123")
            .await
            .is_ok()
    );
    assert!(
        contacts
            .load_pending_request(user, &pending_nonce)
            .await
            .ok()
            .unwrap()
            .is_none()
    );
    assert_eq!(notification_count().await, 0);
    let alerts=db.query_one_raw(Statement::from_string(DbBackend::Postgres,"SELECT count(*) AS count FROM notification_outbox WHERE kind='password_reset_completed'".to_owned())).await.unwrap().unwrap();
    assert_eq!(alerts.try_get::<i64>("", "count").unwrap(), 1);
    crate::service::recovery::request(&state, "+15551234567")
        .await
        .unwrap();
    assert_eq!(notification_count().await, 0);
    assert!(
        account
            .reset_password(&resets[1], "OtherPassword123", "OtherPassword123")
            .await
            .is_err()
    );

    let reset_quota = pero_cache_redis::rate_limit_key::rl_reset_submit
        .key(&user.to_string())
        .unwrap();
    assert_eq!(
        state.cache.get(reset_quota).await.unwrap(),
        Some(1),
        "a consumed reset token must not use the account's submission quota"
    );

    assert!(
        state
            .session_service()
            .create_verified_password(&original_identity, None, None)
            .await
            .is_err(),
        "a verified but subsequently changed password cannot establish a new session"
    );
    let mut concurrent_resets = Vec::new();
    for _ in 0..2 {
        let token = pero_utils::oauth::jwt::sign_password_reset_token(
            &user.to_string(),
            3600,
            state.config.password_reset.signing_key.expose_secret(),
        )
        .unwrap();
        sql(&db,"INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '1 hour')",vec![user.into(),pero_utils::crypto::sha256_hex(&token).into()]).await;
        concurrent_resets.push(token);
    }
    let (first, second) = tokio::join!(
        account.reset_password(
            &concurrent_resets[0],
            "ConcurrentOne123",
            "ConcurrentOne123"
        ),
        account.reset_password(
            &concurrent_resets[1],
            "ConcurrentTwo123",
            "ConcurrentTwo123"
        )
    );
    assert_eq!(
        [first.is_ok(), second.is_ok()]
            .into_iter()
            .filter(|value| *value)
            .count(),
        1
    );

    // An expired pending request does not occupy its target or prevent resending.
    let (contact_token, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let contact_session = state
        .session_service()
        .validate(&contact_token)
        .await
        .unwrap()
        .unwrap();
    let contacts = ContactVerificationService::new(&state);
    let (_, nonce) = contacts
        .create_contact_request(
            &contact_session,
            ContactChannel::Email,
            Some("first@example.test".into()),
            Some("https://issuer.example.test"),
        )
        .await
        .ok()
        .expect("first contact");
    assert!(matches!(
        contacts
            .create_contact_request(
                &contact_session,
                ContactChannel::Email,
                Some("FIRST@example.test".into()),
                None,
            )
            .await,
        Err(crate::service::contact::ContactError::SamePendingValue)
    ));
    sql(&db,"UPDATE contact_change_requests SET requested_at=now()-interval '30 minutes',expires_at=now()-interval '15 minutes' WHERE nonce=$1",vec![nonce.into()]).await;
    let (_, replacement) = contacts
        .create_contact_request(
            &contact_session,
            ContactChannel::Email,
            Some("FIRST@example.test".into()),
            Some("https://issuer.example.test"),
        )
        .await
        .ok()
        .expect("replace expired contact");
    assert_eq!(notification_count().await, 1);
    assert!(
        contacts
            .cancel_contact(&contact_session, &replacement)
            .await
            .is_ok()
    );
    assert_eq!(notification_count().await, 0);

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn signing_key_rotation() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let provider = fixture.provider;
    for kid in [".", ".."] {
        let result = crate::service::keys::create(
            &db,
            &database::management_actor(&db).await,
            provider,
            crate::service::keys::KeyInput {
                kid: kid.into(),
                algorithm: crate::db::enums::KeyAlgorithm::Rs256,
                key_use: crate::db::enums::KeyUse::Sig,
                public_key_pem: include_str!("../../../../../tests/fixtures/rsa-public.pem").into(),
                private_key_pem: Some(
                    include_str!("../../../../../tests/fixtures/rsa-private.pem").into(),
                ),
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
    sql(&db,"INSERT INTO identity_provider_keys(id,provider_id,kid,public_key_pem,active) VALUES ($1,$2,'new',$3,false)",vec![new_key.into(),provider.into(),include_str!("../../../../../tests/fixtures/rsa-public.pem").into()]).await;
    crate::db::crypto_expr::update_signing_key_private_key(
        &db,
        include_str!("../../../../../tests/fixtures/rsa-private.pem"),
        new_key,
    )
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
async fn notification_retries_and_leases() {
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = state.db.clone();
    let user = fixture.user;
    // Notification failures remain queued and retries carry the same idempotency key.
    #[derive(Default)]
    struct Gateway {
        attempts: std::sync::Mutex<Vec<String>>,
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for Gateway {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            assert_eq!(request.uri(), "https://notifications.example.test/send");
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(
                request.headers()[http::header::CONTENT_TYPE],
                "application/json"
            );
            assert_eq!(
                request.headers()["authorization"],
                "Bearer test-gateway-secret"
            );
            let body: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
            assert_eq!(body["code"], "123456");
            assert!(body.get("locale").is_none());
            let language = request.headers().get(http::header::ACCEPT_LANGUAGE);
            if body["link"].as_str().unwrap().ends_with("nonce=test-nonce") {
                assert_eq!(language.unwrap(), "zh-CN");
            } else {
                assert!(language.is_none());
            }
            let first = {
                let mut attempts = self.attempts.lock().unwrap();
                attempts.push(
                    request.headers()["idempotency-key"]
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
                attempts.len() == 1
            };
            let status = if first {
                self.started.notify_one();
                self.release.notified().await;
                http::StatusCode::SERVICE_UNAVAILABLE
            } else {
                http::StatusCode::ACCEPTED
            };
            Ok(pero_http_client_core::HttpResponse {
                status,
                headers: Default::default(),
                body: Vec::new(),
            })
        }
    }

    let gateway = std::sync::Arc::new(Gateway::default());
    let mut delivery_state = state.clone();
    std::sync::Arc::make_mut(&mut delivery_state.config)
        .notification
        .endpoint = "https://notifications.example.test/send".into();
    delivery_state.http_client = gateway.clone();
    use crate::service::notify::{Locale, NOTIFICATION_LOCALE, enqueue_verification};
    NOTIFICATION_LOCALE
        .scope(
            Some(Locale::Chinese),
            enqueue_verification(
                &db,
                user,
                "https://issuer.example.test",
                "email",
                "first@example.test",
                &verification_notice("test-nonce"),
                time::OffsetDateTime::now_utc() + time::Duration::minutes(15),
            ),
        )
        .await
        .unwrap();
    let worker_state = delivery_state.clone();
    let worker =
        tokio::spawn(async move { crate::service::notify::deliver_one(&worker_state).await });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        gateway.started.notified(),
    )
    .await
    .unwrap();
    // No database row lock survives the HTTP request and another worker cannot take the live lease.
    let lock_probe = db.begin().await.unwrap();
    lock_probe
        .execute_unprepared("SELECT id FROM notification_outbox FOR UPDATE NOWAIT")
        .await
        .unwrap();
    lock_probe.rollback().await.unwrap();
    assert!(
        !crate::service::notify::deliver_one(&delivery_state)
            .await
            .unwrap()
    );
    gateway.release.notify_one();
    assert!(worker.await.unwrap().unwrap());
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT attempts, payload_enc FROM notification_outbox".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<i32>("", "attempts").unwrap(), 1);
    let ciphertext = row.try_get::<Vec<u8>>("", "payload_enc").unwrap();
    assert!(!ciphertext.windows(6).any(|value| value == b"123456"));
    let record = db.query_one_raw(Statement::from_string(DbBackend::Postgres,
        "SELECT id,status,attempts,last_error,http_status,recipient FROM notification_deliveries".to_owned())).await.unwrap().unwrap();
    let delivery_id: Uuid = record.try_get("", "id").unwrap();
    assert_eq!(record.try_get::<String>("", "status").unwrap(), "retrying");
    assert_eq!(
        record.try_get::<String>("", "last_error").unwrap(),
        "http_error"
    );
    assert_eq!(record.try_get::<i32>("", "http_status").unwrap(), 503);
    assert_eq!(
        record.try_get::<String>("", "recipient").unwrap(),
        "f******@example.test"
    );
    let response = crate::web::dashboard::notifications::list(
        axum::extract::State(delivery_state.clone()),
        axum_extra::extract::CookieJar::new(),
        crate::web::dashboard::guard::AdminContext {
            access: crate::service::permissions::Access {
                super_admin: true,
                ..Default::default()
            },
            session: crate::state::session::SsoSession {
                id: Uuid::now_v7(),
                user_id: user,
                identity_id: None,
                created_at: time::OffsetDateTime::now_utc(),
                reauthenticated_at: Some(time::OffsetDateTime::now_utc()),
            },
            user: crate::db::entity::users::Entity::find_by_id(user)
                .one(&db)
                .await
                .unwrap()
                .unwrap(),
        },
        axum::extract::Query(
            serde_json::from_value(serde_json::json!({"status":"retrying"})).unwrap(),
        ),
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["view"], "NotificationListView");
    assert_eq!(page["data"]["summary"]["pending"], 1);
    assert_eq!(page["data"]["rows"][0]["can_retry"], true);
    assert!(page["data"]["rows"][0].get("payload_enc").is_none());
    assert!(!String::from_utf8_lossy(&body).contains("123456"));
    crate::service::notify::retry(
        &delivery_state,
        &database::management_actor(&delivery_state.db).await,
        delivery_id,
    )
    .await
    .unwrap();
    assert!(
        crate::service::notify::retry(
            &delivery_state,
            &database::management_actor(&delivery_state.db).await,
            delivery_id
        )
        .await
        .is_err()
    );
    assert!(
        crate::service::notify::deliver_one(&delivery_state)
            .await
            .unwrap()
    );
    assert!(
        !crate::service::notify::deliver_one(&delivery_state)
            .await
            .unwrap()
    );
    {
        let requests = gateway.attempts.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
    }
    let record = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT status,attempts FROM notification_deliveries WHERE id=$1",
            [delivery_id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.try_get::<String>("", "status").unwrap(), "delivered");
    assert_eq!(record.try_get::<i32>("", "attempts").unwrap(), 2);
    assert!(
        crate::service::notify::retry(
            &delivery_state,
            &database::management_actor(&delivery_state.db).await,
            delivery_id
        )
        .await
        .is_err()
    );
    // Credential invalidation preserves only cancelled metadata; expiry does the same.
    for expired in [false, true] {
        crate::service::notify::enqueue(
            &db,
            crate::service::notify::Owner::User(user),
            &crate::service::notify::Notification {
                channel: "email",
                kind: "verify_contact",
                to: "private@example.test",
                code: Some("654321"),
                link: "https://secret.test",
            },
            time::OffsetDateTime::now_utc()
                + if expired {
                    time::Duration::seconds(-1)
                } else {
                    time::Duration::minutes(1)
                },
        )
        .await
        .unwrap();
        sql(&db, "DELETE FROM notification_outbox", vec![]).await;
        let status = if expired { "expired" } else { "cancelled" };
        let record = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT id FROM notification_deliveries WHERE status=$1",
                [status.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        let id: Uuid = record.try_get("", "id").unwrap();
        assert!(
            crate::service::notify::retry(
                &delivery_state,
                &database::management_actor(&delivery_state.db).await,
                id
            )
            .await
            .is_err()
        );
    }
    // A stalled delivery must not block another message in the same batch.
    gateway.attempts.lock().unwrap().clear();
    for nonce in ["parallel-first", "parallel-second"] {
        crate::service::notify::enqueue_verification(
            &db,
            user,
            "https://issuer.example.test",
            "email",
            "first@example.test",
            &verification_notice(nonce),
            time::OffsetDateTime::now_utc() + time::Duration::minutes(15),
        )
        .await
        .unwrap();
    }
    let worker_state = delivery_state.clone();
    let batch =
        tokio::spawn(async move { crate::service::notify::deliver_batch(&worker_state).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        gateway.started.notified().await;
        loop {
            if gateway.attempts.lock().unwrap().len() == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!batch.is_finished());
    gateway.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), batch)
        .await
        .unwrap()
        .unwrap();
    {
        let requests = gateway.attempts.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0], requests[1]);
    }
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
    let (_, fresh_session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let issuance = db.begin().await.unwrap();
    assert!(
        crate::service::access::lock_grant_access(&issuance, user, app)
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
        access: crate::service::permissions::Access {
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
    issuance.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO refresh_tokens(id,token_hash,user_id,app_id,client_id,session_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 day')",
        vec![pending_rt.into(),pending_rt.to_string().into(),user.into(),app.into(),client.into(),fresh_session.into()])).await.unwrap();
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
        crate::service::access::manage_grant(
            &db,
            &management_actor,
            user,
            app,
            "restore",
            crate::service::access::Change {
                revision: Some(1),
                ..Default::default()
            },
        )
    };
    let (first, second) = tokio::join!(restore(), restore());
    assert_ne!(first.is_ok(), second.is_ok());
    assert!(
        crate::service::access::active_app_access(&db, user, app)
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
async fn session_touch_and_bounded_cleanup() {
    use crate::db::entity::sso_sessions;
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    let db = state.db.clone();
    let (raw, live) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    sql(&db, "INSERT INTO sso_sessions(token_hash,user_id,created_at,last_seen_at,expires_at) VALUES('idle-expired',$1,now()-interval '2 hours',now()-interval '2 hours',now()+interval '1 day')", vec![fixture.user.into()]).await;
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
    let delivery = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "SELECT count(*) AS total,count(*) FILTER (WHERE session_id IN (SELECT c.id FROM client_sessions c JOIN app_sessions a ON a.id=c.app_session_id WHERE a.sso_session_id=$1)) AS live FROM backchannel_logout_deliveries", [live.into()])).await.unwrap().unwrap();
    assert_eq!(delivery.try_get::<i64>("", "total").unwrap(), 2);
    assert_eq!(delivery.try_get::<i64>("", "live").unwrap(), 0);
    let row = db.query_one_raw(Statement::from_string(DbBackend::Postgres, "SELECT (SELECT count(*) FROM refresh_tokens) AS refresh, (SELECT count(*) FROM authorization_codes) AS codes")).await.unwrap().unwrap();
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
async fn stale_client_updates_cannot_overwrite_policy_or_revoke_grants() {
    use sea_orm::Set;
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let original = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let (_, session) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
        crate::service::client::save_security_change(
            db,
            &database::management_actor(db).await,
            crate::service::permissions::Permission::ClientsSecretRotate,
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
    crate::service::client::save_security_change(
        db,
        &database::management_actor(db).await,
        crate::service::permissions::Permission::ClientsSecretRotate,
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
async fn notification_cleanup_is_bounded_and_links_preserve_base_paths() {
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    let db = state.db.clone();
    sql(&db,"INSERT INTO notification_outbox (id,payload_enc,expires_at,user_id,kind) SELECT uuidv7(),''::bytea,now()-interval '1 second',$1,'verify_contact' FROM generate_series(1,1001)",vec![fixture.user.into()]).await;
    let leased = Uuid::now_v7();
    sql(
        &db,
        "INSERT INTO notification_outbox (id,payload_enc,expires_at,user_id,kind,lease_id,leased_until)
         VALUES ($1,''::bytea,now()-interval '1 second',$2,'verify_contact',uuidv7(),now()+interval '2 minutes')",
        vec![leased.into(), fixture.user.into()],
    )
    .await;
    for remaining in [502i64, 2, 1] {
        crate::service::notify::deliver_batch(&state).await;
        let row = db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT count(*) AS n FROM notification_outbox".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "n").unwrap(), remaining);
    }
    sql(
        &db,
        "UPDATE notification_outbox SET leased_until=now() WHERE id=$1",
        vec![leased.into()],
    )
    .await;
    assert_eq!(
        crate::db::helper::cleanup::clean_expired_notification_batch(&db)
            .await
            .unwrap(),
        1
    );
    let config = std::sync::Arc::make_mut(&mut state.config);
    config.sso.base_url = "https://issuer.example.test/tenant/".into();
    config.notification.endpoint = "https://gateway.example.test/send".into();
    sql(
        &db,
        "UPDATE users SET email='recovery@example.test',email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into()],
    )
    .await;
    PasswordIdentityService::create(
        &db,
        fixture.user,
        fixture.provider,
        fixture.user.to_string(),
        "OriginalPass123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    crate::service::recovery::request(&state, "recovery@example.test")
        .await
        .unwrap();
    crate::service::notify::enqueue_verification(
        &db,
        fixture.user,
        &state.config.sso.base_url,
        "email",
        "recovery@example.test",
        &verification_notice("a&b+c"),
        time::OffsetDateTime::now_utc() + time::Duration::minutes(15),
    )
    .await
    .unwrap();
    let rows=db.query_all_raw(Statement::from_string(DbBackend::Postgres,"SELECT pgp_sym_decrypt(payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox".to_owned())).await.unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let payload: String = row.try_get("", "payload").unwrap();
        let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let link = url::Url::parse(payload["link"].as_str().unwrap()).unwrap();
        assert!(link.path().starts_with("/tenant/"));
        assert!(!link.path().contains("//"));
        if payload["kind"] == "verify_contact" {
            assert!(
                link.query_pairs()
                    .any(|(k, v)| k == "nonce" && v == "a&b+c")
            );
        } else {
            assert!(link.query_pairs().any(|(k, v)| {
                k == "token"
                    && pero_utils::oauth::jwt::verify_password_reset_token(
                        &v,
                        state.config.password_reset.signing_key.expose_secret(),
                    )
                    .is_ok()
            }));
        }
    }
    db.clone().close().await.unwrap();
    assert!(matches!(
        crate::service::recovery::request(&state, "recovery@example.test").await,
        Err(crate::service::recovery::RecoveryError::Dependency(_))
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn management_mutations_serialize_and_revoke_atomically() {
    let fixture = SecurityFixture::new().await;
    let state = &fixture.state;
    let management_actor = database::management_actor(&state.db).await;
    let (a, b) = tokio::join!(
        crate::service::app::set_enabled(&state.db, &management_actor, fixture.app, false),
        crate::service::app::set_enabled(&state.db, &management_actor, fixture.app, false)
    );
    a.unwrap();
    b.unwrap();
    let app = crate::db::entity::apps::Entity::find_by_id(fixture.app)
        .one(&state.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.status, crate::db::enums::CommonStatus::Disabled);
    let (raw, _) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let self_actor = database::management_actor(&state.db).await;
    let actor = database::management_actor(&state.db).await;
    assert!(matches!(
        crate::service::user::set_status(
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
    crate::service::user::set_status(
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
        crate::service::app::set_enabled(&state.db, &management_actor, fixture.app, false).await,
        Err(crate::service::ManagementError::Invalid(
            "system_app_protected"
        ))
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn upstream_oidc_subject_nonce_and_configuration_cache_contract() {
    use crate::service::social::{SocialLoginError, TokenResult};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Upstream {
        jwks_calls: Arc<AtomicUsize>,
        wrong_subject: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for Upstream {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            let body = if request.uri().path() == "/jwks" {
                self.jwks_calls.fetch_add(1, Ordering::SeqCst);
                let jwk = pero_utils::oauth::jwk::rsa_public_key_to_jwk(
                    include_str!("../../../../../tests/fixtures/rsa-public.pem"),
                    "upstream",
                    "RS256",
                )
                .unwrap();
                serde_json::json!({"keys":[jwk]})
            } else {
                assert_eq!(request.headers()["authorization"], "Bearer upstream-access");
                serde_json::json!({"sub":if self.wrong_subject.load(Ordering::SeqCst)==1 {"wrong-user"} else {"upstream-user"},"email":"upstream@example.test","email_verified":true})
            };
            Ok(pero_http_client_core::HttpResponse {
                status: http::StatusCode::OK,
                headers: Default::default(),
                body: serde_json::to_vec(&body).unwrap(),
            })
        }
    }
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let wrong = Arc::new(AtomicUsize::new(0));
    state.http_client = Arc::new(Upstream {
        jwks_calls: calls.clone(),
        wrong_subject: wrong.clone(),
    });
    Arc::make_mut(&mut state.config)
        .oauth2
        .upstream_jwks_cache_ttl_seconds = 60;
    let mut provider = crate::db::helper::provider::ProviderWithSecret {
        provider: crate::db::entity::identity_providers::Entity::find_by_id(fixture.provider)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap(),
        client_secret: None,
    };
    provider.provider.kind = crate::db::enums::IdentityProviderKind::Oidc;
    provider.provider.issuer = Some("https://upstream.example.test".into());
    provider.provider.client_id = Some("upstream-client".into());
    provider.provider.jwks_uri = Some("https://upstream.example.test/jwks".into());
    provider.provider.userinfo_endpoint = Some("https://upstream.example.test/userinfo".into());
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = serde_json::json!({"iss":"https://upstream.example.test","aud":"upstream-client","sub":"upstream-user","exp":now+600,"iat":now,"nonce":"current-flow","auth_time":now});
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("upstream".into());
    let jwt = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
            "../../../../../tests/fixtures/rsa-private.pem"
        ))
        .unwrap(),
    )
    .unwrap();
    let token = TokenResult {
        access_token: "upstream-access".into(),
        raw: serde_json::json!({"id_token":jwt}),
    };
    for _ in 0..2 {
        let info = state
            .social_service()
            .fetch_userinfo(&provider, &token, Some("current-flow"), Some(now))
            .await
            .ok()
            .unwrap();
        assert_eq!(info.sub, "upstream-user");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    provider.provider.updated_at += time::Duration::seconds(1);
    assert!(
        state
            .social_service()
            .fetch_userinfo(&provider, &token, Some("current-flow"), Some(now))
            .await
            .is_ok()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(matches!(
        state
            .social_service()
            .fetch_userinfo(&provider, &token, Some("replayed-flow"), None)
            .await,
        Err(SocialLoginError::TokenExchangeFailed(_))
    ));
    wrong.store(1, Ordering::SeqCst);
    assert!(matches!(
        state
            .social_service()
            .fetch_userinfo(&provider, &token, Some("current-flow"), None)
            .await,
        Err(SocialLoginError::UserinfoFailed(_))
    ));
    fixture.cleanup().await;
}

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
    let (raw, sid) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let (other_raw, _) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let (_, session_id) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let exchange = |code| TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        ..refresh_form(fixture.client, "")
    };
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
    let first = crate::service::token_status::active_access(&fixture.state, &first.access_token)
        .await
        .unwrap()
        .unwrap();
    let second = crate::service::token_status::active_access(&fixture.state, &second.access_token)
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
    let (raw, _) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM authorization_requests WHERE id=$1 FOR UPDATE",
        [request.into()],
    ))
    .await
    .unwrap();
    let blocker: i32 = txn
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT pg_backend_pid() AS pid".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap()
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
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let blocked: bool = fixture.state.db.query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))) AS blocked",
                [blocker.into()])).await.unwrap().unwrap().try_get("", "blocked").unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("denial reached the request write after its precheck");
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE authorization_requests SET completed_at=now(),authorized_user_id=$2 WHERE id=$1",
        [request.into(), fixture.user.into()],
    ))
    .await
    .unwrap();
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
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn client_revocation_precedes_authorization_request_locks() {
    let fixture = SecurityFixture::new().await;
    let (raw, _) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM oauth_clients WHERE id=$1 FOR UPDATE",
        [fixture.client.into()],
    ))
    .await
    .unwrap();
    let pid: i32 = txn
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT pg_backend_pid() AS pid".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "pid")
        .unwrap();
    let state = fixture.state.clone();
    let issuance = tokio::spawn(async move {
        state
            .oauth_service()
            .issue_auth_code_with_consent(request, &session, true, false)
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = fixture.state.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))) AS blocked", [pid.into()])).await.unwrap().unwrap().try_get("", "blocked").unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("issuance must wait on the client policy lock");
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::service::session::SessionService::revoke_client_grants(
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
    let (raw_session, session) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let issue = async |client_id: Uuid| {
        let client = oauth_clients::Entity::find_by_id(client_id)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap();
        let code = pero_utils::crypto::generate_token();
        sql(&state.db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,$4,$5,'https://client.example.test/callback',ARRAY['openid']::text[],now()+interval '5 minutes')", vec![pero_utils::crypto::sha256_hex(&code).into(),fixture.user.into(),fixture.app.into(),client_id.into(),session.into()]).await;
        bind_test_grants(&state.db, fixture.user, fixture.app).await;
        let form = TokenRequest {
            device_code: None,
            grant_type: "authorization_code".into(),
            code: Some(code.clone()),
            redirect_uri: Some("https://client.example.test/callback".into()),
            ..refresh_form(client_id, "")
        };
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
        let form = TokenRequest {
            device_code: None,
            grant_type: "authorization_code".into(),
            code: Some(code.to_owned()),
            redirect_uri: Some("https://client.example.test/callback".into()),
            ..refresh_form(fixture.client, "")
        };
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
        crate::service::access::manage_grant(
            &state.db,
            &actor,
            fixture.user,
            fixture.app,
            action,
            crate::service::access::Change {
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
    crate::service::client::reset_secret(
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
    crate::service::client::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.client,
        false,
    )
    .await
    .unwrap();
    crate::service::client::set_enabled(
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
    crate::service::app::set_enabled(
        &state.db,
        &database::management_actor(&state.db).await,
        fixture.app,
        false,
    )
    .await
    .unwrap();
    crate::service::app::set_enabled(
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

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn account_security_pages_enforce_ownership_and_revoke_grants() {
    use crate::db::entity::{
        audit_events, identities, sso_sessions, user_app_access, user_consents,
    };
    use crate::db::enums::CommonStatus;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use axum_extra::extract::{CookieJar, cookie::Cookie};
    use sea_orm::ColumnTrait;
    use tower::ServiceExt;
    async fn request(
        app: &axum::Router,
        cookies: &str,
        path: &str,
        form: Option<Vec<(&str, String)>>,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let (method, body) = match form {
            Some(fields) => (
                "POST",
                url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(fields)
                    .finish(),
            ),
            None => ("GET", String::new()),
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("cookie", cookies)
                    .header("accept", "application/json")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    let fixture = SecurityFixture::new().await;
    let state = fixture.state.clone();
    let db = &state.db;
    let (raw, current) = state
        .session_service()
        .create(fixture.user, None, None, None, Some("Test browser".into()))
        .await
        .unwrap();
    let other_user = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO users(id,username) VALUES($1,'another_user')",
        vec![other_user.into()],
    )
    .await;
    let (foreign_raw, foreign_session) = state
        .session_service()
        .create(other_user, None, None, None, None)
        .await
        .unwrap();
    let account_session = state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    let foreign_proof = state
        .session_service()
        .validate(&foreign_raw)
        .await
        .unwrap()
        .unwrap();
    let (jar, csrf) = state
        .web_security()
        .ensure_csrf(CookieJar::new().add(Cookie::new("pero_sso", raw)));
    let cookies = jar
        .iter()
        .map(|c| format!("{}={}", c.name(), c.value()))
        .collect::<Vec<_>>()
        .join("; ");
    let app = crate::router::build(state.clone());
    let (_, sessions) = request(&app, &cookies, "/account/sessions", None).await;
    assert_eq!(sessions["data"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(sessions["data"]["rows"][0]["current"], true);
    assert!(!sessions.to_string().contains("token_hash"));
    request(
        &app,
        &cookies,
        "/account/sessions/revoke",
        Some(vec![
            ("csrf_token", csrf.clone()),
            ("scope", "one".into()),
            ("session_id", foreign_session.to_string()),
        ]),
    )
    .await;
    assert!(
        sso_sessions::Entity::find_by_id(foreign_session)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_eq!(
        request(
            &app,
            &cookies,
            "/account/sessions/revoke",
            Some(vec![
                ("csrf_token", "invalid".into()),
                ("scope", "all".into())
            ])
        )
        .await
        .0,
        400
    );

    let login = crate::service::login::LoginService::new(db, &state.cache)
        .with_user_agent(Some("Test browser".into()));
    login.record_failure(fixture.user, None, None, None).await;
    login.record_failure(other_user, None, None, None).await;
    let (_, activity) = request(
        &app,
        &cookies,
        &format!("/account/activity?user_id={other_user}"),
        None,
    )
    .await;
    let events = activity["data"]["rows"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event["user_id"] == fixture.user.to_string())
    );
    assert_eq!(
        events
            .iter()
            .map(|event| event["event_type"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from(["login_success", "login_failure"])
    );

    let provider = Uuid::now_v7();
    sql(db,"INSERT INTO identity_providers(id,code,name,kind) VALUES($1,'external','External','oauth2')",vec![provider.into()]).await;
    let info = crate::service::social::SocialUserInfo {
        authenticated_at: None,
        sub: "external-subject".into(),
        email: None,
        email_verified: false,
        name: None,
        avatar_url: None,
        profile_extra: serde_json::json!({}),
    };
    sql(
        db,
        "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE id=$1",
        vec![account_session.id.into()],
    )
    .await;
    assert!(matches!(
        state
            .social_service()
            .bind_social_identity(&account_session, provider, &info)
            .await,
        Err(crate::service::social::SocialLinkError::ReauthenticationRequired)
    ));
    sql(
        db,
        "UPDATE sso_sessions SET reauthenticated_at=now() WHERE id=$1",
        vec![account_session.id.into()],
    )
    .await;
    let identity = state
        .social_service()
        .bind_social_identity(&account_session, provider, &info)
        .await
        .ok()
        .unwrap();
    assert!(matches!(
        state
            .social_service()
            .bind_social_identity(&foreign_proof, provider, &info)
            .await,
        Err(crate::service::social::SocialLinkError::IdentityTaken)
    ));
    let (_, linked_session) = state
        .session_service()
        .create_social(fixture.user, identity, provider, None, None, None)
        .await
        .unwrap();
    assert!(
        sso_sessions::Entity::find_by_id(linked_session)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .reauthenticated_at
            .is_none(),
        "A new OAuth callback without auth_time must not establish recent credential authentication"
    );
    let path = format!("/account/identities/{identity}/unlink");
    let (_, denied) = request(
        &app,
        &cookies,
        &path,
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert_eq!(denied["error"], "last_login_identity");
    let oidc = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'oidc','OIDC','oidc','https://oidc.example.test')",
        vec![oidc.into()],
    )
    .await;
    let oidc_identity = state
        .social_service()
        .bind_social_identity(&account_session, oidc, &info)
        .await
        .ok()
        .unwrap();
    let oidc_path = format!("/account/identities/{oidc_identity}/unlink");
    let (_, denied) = request(
        &app,
        &cookies,
        &oidc_path,
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert_eq!(denied["error"], "last_reauthentication_identity");
    PasswordIdentityService::create(
        db,
        fixture.user,
        fixture.provider,
        fixture.user.to_string(),
        "OriginalPass123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (_, unlinked) = request(
        &app,
        &cookies,
        &oidc_path,
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert_eq!(unlinked["code"], 0);
    let (_, linked) = request(&app, &cookies, "/account/identities", None).await;
    assert_eq!(linked["data"]["rows"][0]["id"], identity.to_string());
    sql(
        db,
        "UPDATE sso_sessions SET oidc_reauthenticated_at=now() WHERE id=$1",
        vec![current.into()],
    )
    .await;
    let (_, unlinked) = request(
        &app,
        &cookies,
        &path,
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert_eq!(unlinked["code"], 0);
    assert!(
        sso_sessions::Entity::find_by_id(current)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .oidc_reauthenticated_at
            .is_none()
    );
    assert!(
        identities::Entity::find_by_id(identity)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .unbound_at
            .is_some()
    );
    assert!(
        sso_sessions::Entity::find_by_id(linked_session)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );

    sql(
        db,
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![fixture.user.into(), fixture.client.into()],
    )
    .await;
    let tenant = crate::service::tenant_context::resolve(db, fixture.user, fixture.app, None)
        .await
        .unwrap()
        .expect("single personal workspace");
    let client_session = database::client_session(
        db,
        fixture.user,
        fixture.app,
        fixture.client,
        current,
        Some(tenant.tenant_id),
    )
    .await;
    let refresh_raw = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,scopes,expires_at,tenant_id,tenant_version,tenant_member_version,client_session_id) VALUES($1,$2,$3,$4,$5,ARRAY['openid'],now()+interval '1 day',$6,$7,$8,$9)",vec![pero_utils::crypto::sha256_hex(&refresh_raw).into(),fixture.user.into(),fixture.app.into(),fixture.client.into(),current.into(),tenant.tenant_id.into(),tenant.tenant_version.into(),tenant.tenant_member_version.into(),client_session.into()]).await;
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let token_service = TokenService::new(&state);
    let Ok(rotated) = token_service
        .handle_refresh_token(&refresh_form(fixture.client, &refresh_raw), &client)
        .await
    else {
        panic!("valid refresh must rotate before consent withdrawal");
    };
    let signing = crate::db::helper::signing_key::require_active_signing_key(db)
        .await
        .unwrap();
    signing
        .record_issuance(db, i64::from(client.access_token_ttl_seconds))
        .await
        .unwrap();
    let old_token = super::token_issuer::TokenIssuer::new(&state, &client, &signing, Some(&tenant))
        .ok()
        .unwrap()
        .issue_access_token(fixture.user, "openid", Some(client_session), 0)
        .unwrap();
    let userinfo = |token: String| {
        let state = state.clone();
        async move {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
            crate::api::userinfo::userinfo(axum::extract::State(state), headers)
                .await
                .status()
        }
    };
    assert_eq!(userinfo(old_token.clone()).await, 200);
    let (_, grants) = request(&app, &cookies, "/account/authorizations", None).await;
    assert_eq!(grants["data"]["rows"][0]["app_id"], fixture.app.to_string());
    request(
        &app,
        &cookies,
        &format!("/account/authorizations/{}/revoke", fixture.app),
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert!(
        user_consents::Entity::find_by_id((fixture.user, fixture.client))
            .one(db)
            .await
            .unwrap()
            .is_none()
    );
    let access = user_app_access::Entity::find_by_id((fixture.user, fixture.app))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(access.status, CommonStatus::Active);
    assert_eq!(access.token_version, 1);
    for revoked_token in [rotated.refresh_token.unwrap(), refresh_raw] {
        assert!(matches!(
            token_service
                .handle_refresh_token(&refresh_form(fixture.client, &revoked_token), &client)
                .await,
            Err(TokenEndpointError::OAuth {
                code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
                ..
            })
        ));
        assert!(
            sso_sessions::Entity::find_by_id(current)
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none(),
            "consent withdrawal must not let old refresh tokens revoke the SSO session"
        );
    }
    assert_eq!(userinfo(old_token.clone()).await, 401);
    assert!(
        refresh_tokens::Entity::find()
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    sql(
        db,
        "INSERT INTO user_consents(user_id,client_id,scopes) VALUES($1,$2,ARRAY['openid'])",
        vec![fixture.user.into(), fixture.client.into()],
    )
    .await;
    assert_eq!(
        userinfo(old_token).await,
        401,
        "renewed consent cannot restore an old token"
    );

    assert_eq!(
        request(&app, &cookies, "/dashboard/audit", None).await.0,
        403
    );
    sql(
        db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![fixture.user.into()],
    )
    .await;
    sql(db,"INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![fixture.user.into()]).await;
    sql(
        db,
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        vec![current.into()],
    )
    .await;
    let fields = vec![
        ("csrf_token", csrf.clone()),
        ("code", "audited-app".into()),
        ("name", "Audited".into()),
        ("description", "".into()),
        ("homepage_url", "".into()),
        ("logo_url", "".into()),
    ];
    assert_eq!(
        request(&app, &cookies, "/dashboard/apps/new", Some(fields.clone()))
            .await
            .1["code"],
        0
    );
    assert_eq!(
        request(&app, &cookies, "/dashboard/apps/new", Some(fields))
            .await
            .0,
        400
    );
    let (_, audit) = request(&app, &cookies, "/dashboard/audit", None).await;
    assert_eq!(audit["data"]["rows"].as_array().unwrap().len(), 2);
    assert_eq!(audit["data"]["rows"][0]["outcome"], "failure");
    assert_eq!(audit["data"]["rows"][1]["outcome"], "success");
    assert_eq!(audit_events::Entity::find().all(db).await.unwrap().len(), 2);
    assert!(!audit["data"]["rows"].to_string().contains(&csrf));

    // A disjunction must remain inside the authenticated-user ownership constraint.
    let txn = db.begin().await.unwrap();
    crate::service::account_security::revoke_sessions(
        &txn,
        fixture.user,
        sea_orm::Condition::any()
            .add(sso_sessions::Column::Id.eq(foreign_session))
            .add(sso_sessions::Column::Id.eq(linked_session)),
        "test_selection",
    )
    .await
    .unwrap();
    txn.commit().await.unwrap();
    assert!(
        sso_sessions::Entity::find_by_id(foreign_session)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );

    // An audit completion outage must not discard a committed one-time client secret.
    db.execute_unprepared("CREATE FUNCTION reject_audit_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit outage'; END $$; CREATE TRIGGER reject_audit_update BEFORE UPDATE ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_audit_update()")
        .await.unwrap();
    let (status, reset) = request(
        &app,
        &cookies,
        &format!("/dashboard/clients/{}/reset-secret", fixture.client),
        Some(vec![("csrf_token", csrf.clone())]),
    )
    .await;
    assert_eq!(status, 200);
    let secret = reset["data"]["secret"].as_str().unwrap();
    let updated_client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert!(
        pero_utils::crypto::verify_secret_async(
            secret,
            updated_client.secret_hash.as_deref().unwrap()
        )
        .await
        .unwrap()
    );
    let (_, audit) = request(&app, &cookies, "/dashboard/audit?outcome=pending", None).await;
    assert_eq!(audit["data"]["rows"].as_array().unwrap().len(), 1);
    assert!(!audit["data"]["rows"].to_string().contains(secret));
    let (_, logged_out) = request(
        &app,
        &cookies,
        "/account/sessions/revoke",
        Some(vec![("csrf_token", csrf), ("scope", "all".into())]),
    )
    .await;
    assert_eq!(logged_out["redirect"], "/account/login");
    assert!(
        sso_sessions::Entity::find_by_id(current)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        matches!(
            state
                .social_service()
                .bind_social_identity(&account_session, provider, &info)
                .await,
            Err(crate::service::social::SocialLinkError::InvalidSession)
        ),
        "revoked session proof cannot bind a login identity"
    );
    assert!(matches!(
        crate::service::account_security::unlink_identity(
            db,
            &account_session,
            &state.config.sso,
            identity
        )
        .await,
        Err(crate::service::ManagementError::Invalid("unauthorized"))
    ));
    let pending_request = Uuid::now_v7();
    sql(db, "INSERT INTO authorization_requests(id,client_id,app_id,redirect_uri,scopes,expires_at) VALUES($1,$2,$3,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes')", vec![pending_request.into(),fixture.client.into(),fixture.app.into()]).await;
    sql(
        db,
        "DELETE FROM user_consents WHERE user_id=$1 AND client_id=$2",
        vec![fixture.user.into(), fixture.client.into()],
    )
    .await;
    assert!(matches!(
        state
            .oauth_service()
            .issue_auth_code_with_consent(pending_request, &account_session, true, false)
            .await,
        Err(crate::service::oauth::OAuthError::AccessDenied)
    ));
    assert!(
        user_consents::Entity::find_by_id((fixture.user, fixture.client))
            .one(db)
            .await
            .unwrap()
            .is_none(),
        "revoked session proof cannot restore consent"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn enrollment_policy_proof_and_membership_lifecycle() {
    use crate::db::entity::{user_app_access, users};
    use crate::service::enrollment;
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
    let (cookie, _) = state
        .session_service()
        .create(user.id, None, None, None, None)
        .await
        .unwrap();
    let session = state
        .session_service()
        .validate(&cookie)
        .await
        .unwrap()
        .unwrap();
    assert!(
        crate::service::application_request::submit(state, &session, app)
            .await
            .unwrap()
    );
    crate::service::account_security::leave_app(state, &session, app)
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
        crate::service::account_security::close_account(state, &session, "wrong")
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
    crate::service::account_security::close_account(state, &session, "new_user")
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
        crate::service::application_request::current(db, user.id, app)
            .await
            .unwrap()
            .is_none()
    );
    let deleted = users::Entity::find_by_id(user.id)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert!(deleted.deleted_at.is_some() && deleted.email.is_none());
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
    use crate::service::enrollment;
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
    use crate::service::enrollment;
    use sea_orm::FromQueryResult;
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    use_test_redis(&mut state);
    std::sync::Arc::make_mut(&mut state.config)
        .notification
        .endpoint = "https://notify.example.test".into();
    let db = &state.db;
    let (raw, session_id) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let actor = crate::service::permissions::Actor {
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
        let row=db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,"SELECT pgp_sym_decrypt(payload_enc,current_setting('app.encrypt_key')) AS payload FROM notification_outbox WHERE enrollment_id=$1 AND user_id IS NULL",[id.into()])).await.unwrap().unwrap();
        let payload: serde_json::Value =
            serde_json::from_str(&row.try_get::<String>("", "payload").unwrap()).unwrap();
        url::Url::parse(payload["link"].as_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "token")
            .unwrap()
            .1
            .into_owned()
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
    let token = url::Url::parse(&link)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "token")
        .unwrap()
        .1
        .into_owned();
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
        crate::service::access::active_app_access(db, user.id, fixture.app)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        crate::service::security::role(db, user.id)
            .await
            .unwrap()
            .is_none()
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn enrollment_social_completion_requires_browser_proof() {
    use crate::service::enrollment::{self, SocialProof};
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
    proof.enrollment_id = Some(request);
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

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn lifecycle_guards_and_transactional_logout() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    assert_eq!(
        crate::service::keys::health(db, fixture.provider)
            .await
            .unwrap()["healthy"],
        true
    );
    assert!(
        crate::service::keys::revoke(
            db,
            &database::management_actor(db).await,
            fixture.provider,
            "old"
        )
        .await
        .is_err()
    );
    let (_, sid) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let count = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT count(*) AS n FROM backchannel_logout_deliveries".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap();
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
    let count = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT count(*) AS n FROM backchannel_logout_deliveries".to_owned(),
        ))
        .await
        .unwrap()
        .unwrap();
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
                &jsonwebtoken::DecodingKey::from_rsa_pem(include_bytes!(
                    "../../../../../tests/fixtures/rsa-public.pem"
                ))
                .unwrap(),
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
        assert!(
            !crate::service::backchannel::deliver_one(&delivery_state)
                .await
                .unwrap()
        );
    }
    assert!(seen.lock().unwrap().is_empty());
    sql(
        db,
        "UPDATE oauth_clients SET backchannel_logout_uri='https://rp.example.test/session' WHERE id=$1",
        vec![fixture.client.into()],
    )
    .await;
    assert!(
        crate::service::backchannel::deliver_one(&delivery_state)
            .await
            .unwrap()
    );
    sql(
        db,
        "UPDATE backchannel_logout_deliveries SET next_attempt_at=now()",
        vec![],
    )
    .await;
    assert!(
        crate::service::backchannel::deliver_one(&delivery_state)
            .await
            .unwrap()
    );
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
        crate::service::keys::revoke(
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
    crate::service::keys::revoke(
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
#[ignore = "requires dedicated PostgreSQL"]
async fn account_sync_is_transactional_signed_and_scoped() {
    let f = SecurityFixture::new().await;
    let db = &f.state.db;
    let count = |kind: &'static str| async move {
        db.query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT count(*) AS n FROM account_sync_deliveries WHERE kind=$1",
            [kind.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "n")
        .unwrap()
    };
    sql(db,"UPDATE oauth_clients SET status='disabled',account_sync_enabled=true,account_sync_uri='https://rp.example.test/sync',scopes=ARRAY['openid','profile'] WHERE id=$1",vec![f.client.into()]).await;
    sql(
        db,
        "UPDATE users SET nickname='While disabled' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(count("sync.requested").await, 0);
    assert_eq!(count("account.updated").await, 0);
    sql(
        db,
        "UPDATE oauth_clients SET status='active' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(count("sync.requested").await, 1);
    let txn = db.begin().await.unwrap();
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE users SET nickname='Rolled back' WHERE id=$1",
        [f.user.into()],
    ))
    .await
    .unwrap();
    txn.rollback().await.unwrap();
    assert_eq!(count("account.updated").await, 0);
    sql(db,"UPDATE users SET nickname='Updated',email='private@example.test',email_verified_at=now() WHERE id=$1",vec![f.user.into()]).await;
    assert_eq!(count("account.updated").await, 1);
    // No-op profile writes and token revocation are not account/member changes.
    sql(
        db,
        "UPDATE users SET nickname=nickname,updated_at=now() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    sql(
        db,
        "UPDATE user_app_access SET token_version=token_version+1 WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(count("account.updated").await, 1);
    assert_eq!(count("membership.granted").await, 0);
    let snapshot = crate::service::account_sync::snapshot(db, f.client, f.user)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["profile"]["name"], "Updated");
    assert!(snapshot["profile"].get("email").is_none());
    assert_eq!(snapshot["active"], true);
    assert!(
        crate::service::account_sync::snapshot(db, f.client, Uuid::now_v7())
            .await
            .unwrap()
            .is_none()
    );

    struct Receiver(std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>);
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for Receiver {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            assert_eq!(request.uri(), "https://rp.example.test/sync");
            assert!(
                request
                    .extensions()
                    .get::<pero_http_client_core::NoRetry>()
                    .is_some()
            );
            let token = url::form_urlencoded::parse(request.body())
                .find(|(key, _)| key == "event_token")
                .unwrap()
                .1
                .into_owned();
            assert_eq!(
                jsonwebtoken::decode_header(&token).unwrap().typ.as_deref(),
                Some("pero-account-sync+jwt")
            );
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
            validation.set_issuer(&["https://issuer.example.test"]);
            validation.validate_aud = false;
            let claims = jsonwebtoken::decode::<serde_json::Value>(
                &token,
                &jsonwebtoken::DecodingKey::from_rsa_pem(include_bytes!(
                    "../../../../../tests/fixtures/rsa-public.pem"
                ))
                .unwrap(),
                &validation,
            )
            .unwrap()
            .claims;
            assert!(claims.get("profile").is_none());
            assert_eq!(claims["event"], "sync.requested");
            let mut seen = self.0.lock().unwrap();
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
    let mut state = f.state.clone();
    state.http_client = std::sync::Arc::new(Receiver(seen.clone()));
    assert!(
        crate::service::account_sync::deliver_one(&state)
            .await
            .unwrap()
    );
    sql(db,"UPDATE account_sync_deliveries SET next_attempt_at=now()-interval '1 minute' WHERE attempts=1",vec![]).await;
    assert!(
        crate::service::account_sync::deliver_one(&state)
            .await
            .unwrap()
    );
    {
        let events = seen.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["jti"], events[1]["jti"]);
        assert_eq!(events[0]["sub"], f.user.to_string());
        assert_eq!(events[0]["aud"], f.client.to_string());
    }
    // Application status contributes to the projection too; both transitions must notify.
    for (status, expected_active, expected_events) in [("disabled", false, 2), ("active", true, 3)]
    {
        sql(
            db,
            "UPDATE apps SET status=$2::common_status WHERE id=$1",
            vec![f.app.into(), status.into()],
        )
        .await;
        assert_eq!(count("sync.requested").await, expected_events);
        let snapshot = crate::service::account_sync::snapshot(db, f.client, f.user)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(snapshot["active"], expected_active);
    }
    sql(
        db,
        "UPDATE user_app_access SET status='disabled' WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(count("membership.revoked").await, 1);
    let snapshot = crate::service::account_sync::snapshot(db, f.client, f.user)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["active"], false);
    assert_eq!(snapshot["profile"], serde_json::json!({}));
    sql(
        db,
        "UPDATE user_app_access SET status='active' WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(count("membership.granted").await, 1);
    sql(
        db,
        "UPDATE users SET status='disabled' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(count("account.status_changed").await, 1);
    sql(db,"UPDATE users SET status='disabled',deleted_at=now(),email=NULL,email_verified_at=NULL,nickname=NULL WHERE id=$1",vec![f.user.into()]).await;
    assert_eq!(count("account.deleted").await, 1);
    let snapshot = crate::service::account_sync::snapshot(db, f.client, f.user)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["account_status"], "deleted");
    assert_eq!(snapshot["profile"], serde_json::json!({}));
    sql(
        db,
        "UPDATE oauth_clients SET account_sync_uri=NULL WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert!(
        !crate::service::account_sync::deliver_one(&state)
            .await
            .unwrap()
    );
    assert_eq!(
        crate::service::account_sync::snapshot(db, f.client, f.user)
            .await
            .unwrap(),
        Some(snapshot)
    );
    f.cleanup().await;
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
    let (raw, sid) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
    let request = TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        ..refresh_form(fixture.client, "")
    };
    let Ok(tokens) = service.handle_authorization_code(&request, &client).await else {
        panic!("ordinary application must accept primary login")
    };
    assert!(
        crate::service::token_status::active_access(state, &tokens.access_token)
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
        crate::service::token_status::active_access(state, &refreshed.access_token)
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
        crate::service::account_security::set_app_mfa(state, &session, fixture.app, true)
            .await
            .is_err()
    );
    sql(
        db,
        "UPDATE sso_sessions SET mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    crate::service::account_security::set_app_mfa(state, &session, fixture.app, true)
        .await
        .unwrap();
    assert!(
        crate::service::token_status::active_access(state, &refreshed.access_token)
            .await
            .unwrap()
            .is_none(),
        "preference changes revoke previous grants"
    );
    let (_, pending) = state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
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
        let (_, id) = state
            .session_service()
            .create(user, None, None, None, None)
            .await
            .unwrap();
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
    crate::service::account_security::set_app_mfa(state, &session, fixture.app, false)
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

async fn accept_tenant_invitation(
    state: &crate::state::app::AppState,
    user: Uuid,
    token: &str,
) -> Result<(), crate::service::ManagementError> {
    let (raw, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await?;
    let session = state.session_service().validate(&raw).await?.unwrap();
    crate::service::tenant::finalize_invitation(state, token, &session)
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn tenant_membership_changes_revoke_only_the_affected_workspace() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let owner_session = database::account_session(&fixture.state, fixture.user).await;
    let owner = crate::service::tenant::Actor::Account(&owner_session, &fixture.state.config.sso);
    sql(
        db,
        "UPDATE users SET email='owner@tenant.example',email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO tenant_creation_policies(user_id,enabled,max_tenants) VALUES($1,true,1)",
        vec![fixture.user.into()],
    )
    .await;
    let slug = format!("org-{}", Uuid::now_v7().simple());
    crate::service::tenant::create(db, owner, "Integration Org", &slug)
        .await
        .unwrap();
    let organization = crate::service::tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .find(|tenant| tenant.kind == "organization")
        .unwrap();

    let member = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'member@tenant.example',now())",
        vec![member.into(), member.to_string().into()],
    )
    .await;
    sql(
        db,
        "UPDATE apps SET tenant_mode='both' WHERE id=$1",
        vec![fixture.app.into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![member.into(), fixture.app.into()],
    )
    .await;
    let invitation = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&invitation).into(),
            fixture.user.into(),
            member.into(),
        ],
    )
    .await;
    accept_tenant_invitation(&fixture.state, member, &invitation)
        .await
        .unwrap();
    assert!(
        accept_tenant_invitation(&fixture.state, member, &invitation)
            .await
            .is_err()
    );

    let personal = crate::service::tenant::list(db, member)
        .await
        .unwrap()
        .into_iter()
        .find(|tenant| tenant.kind == "personal")
        .unwrap();
    let individual = crate::service::tenant_context::active(db, member, fixture.app, personal.id)
        .await
        .unwrap()
        .unwrap();
    let prior = crate::service::tenant_context::active(db, member, fixture.app, organization.id)
        .await
        .unwrap()
        .unwrap();

    // A disabled account must not acquire organization ownership.
    sql(
        db,
        "UPDATE users SET status='disabled' WHERE id=$1",
        vec![member.into()],
    )
    .await;
    assert!(matches!(
        crate::service::tenant::update_member(db, owner, organization.id, member, "owner").await,
        Err(crate::service::ManagementError::Invalid("not_found"))
    ));
    sql(
        db,
        "UPDATE users SET status='active' WHERE id=$1",
        vec![member.into()],
    )
    .await;

    // Replayed credentials from an old tenant grant cannot revoke the shared SSO session.
    let (session_token, session) = fixture
        .state
        .session_service()
        .create(member, None, None, None, None)
        .await
        .unwrap();

    let member_session = fixture
        .state
        .session_service()
        .validate(&session_token)
        .await
        .unwrap()
        .unwrap();
    let member_actor =
        crate::service::tenant::Actor::Account(&member_session, &fixture.state.config.sso);
    let raw = pero_utils::crypto::generate_token();
    let rp_sid = database::client_session(
        db,
        member,
        fixture.app,
        fixture.client,
        session,
        Some(organization.id),
    )
    .await;
    sql(db,"INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,scopes,expires_at,client_session_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,ARRAY['openid']::text[],now()+interval '1 day',$9)",vec![pero_utils::crypto::sha256_hex(&raw).into(),member.into(),fixture.app.into(),fixture.client.into(),session.into(),organization.id.into(),prior.tenant_version.into(),prior.tenant_member_version.into(),rp_sid.into()]).await;
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&fixture.state);
    let request = refresh_form(fixture.client, &raw);
    assert!(
        service
            .handle_refresh_token(&request, &client)
            .await
            .is_ok()
    );
    let code = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,redirect_uri,scopes,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'https://client.example.test/callback',ARRAY['openid']::text[],now()+interval '5 minutes',now())",vec![pero_utils::crypto::sha256_hex(&code).into(),member.into(),fixture.app.into(),fixture.client.into(),session.into(),organization.id.into(),prior.tenant_version.into(),prior.tenant_member_version.into()]).await;
    let code_request = TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        refresh_token: None,
        ..refresh_form(fixture.client, &raw)
    };

    crate::service::tenant::update_member(db, owner, organization.id, member, "admin")
        .await
        .unwrap();
    assert!(matches!(
        service.handle_refresh_token(&request, &client).await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(matches!(
        service
            .handle_authorization_code(&code_request, &client)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(
        fixture
            .state
            .session_service()
            .validate(&session_token)
            .await
            .unwrap()
            .is_some()
    );
    assert_ne!(
        crate::service::tenant_context::active(db, member, fixture.app, organization.id)
            .await
            .unwrap()
            .unwrap()
            .tenant_member_version,
        prior.tenant_member_version
    );
    assert_eq!(
        crate::service::tenant_context::active(db, member, fixture.app, personal.id)
            .await
            .unwrap()
            .map(|context| (context.tenant_version, context.tenant_member_version)),
        Some((individual.tenant_version, individual.tenant_member_version))
    );
    assert!(
        crate::service::tenant::update_member(
            db,
            member_actor,
            organization.id,
            fixture.user,
            "remove",
        )
        .await
        .is_err()
    );
    assert!(matches!(
        crate::service::tenant::leave(db, owner, organization.id).await,
        Err(crate::service::ManagementError::Invalid(
            "last_tenant_owner"
        ))
    ));
    // An unused invitation must never let a removed member restore their own access.
    let stale_invite = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&stale_invite).into(),
            fixture.user.into(),
            member.into(),
        ],
    )
    .await;
    let issued_invite = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at)
             VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&issued_invite).into(),
            member.into(),
            fixture.user.into(),
        ],
    )
    .await;
    crate::service::tenant::update_member(db, owner, organization.id, member, "remove")
        .await
        .unwrap();
    assert_eq!(
        crate::service::tenant::invitation_progress(db, &issued_invite)
            .await
            .unwrap()
            .status,
        "revoked"
    );
    assert!(
        accept_tenant_invitation(&fixture.state, member, &stale_invite)
            .await
            .is_err()
    );
    assert!(
        crate::service::tenant_context::active(db, member, fixture.app, organization.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::service::tenant_context::active(db, member, fixture.app, personal.id)
            .await
            .unwrap()
            .map(|context| (context.tenant_version, context.tenant_member_version)),
        Some((individual.tenant_version, individual.tenant_member_version))
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn tenant_quota_reduction_preserves_organizations_and_membership() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let owner_session = database::account_session(&fixture.state, fixture.user).await;
    let owner = crate::service::tenant::Actor::Account(&owner_session, &fixture.state.config.sso);
    sql(
        db,
        "UPDATE users SET email='quota-owner@tenant.example',email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into()],
    )
    .await;
    // A missing policy must deny creation; all quota checks use persisted state.
    let name = format!("quota-{}", Uuid::now_v7().simple());
    assert!(
        crate::service::tenant::create(db, owner, "Blocked", &name)
            .await
            .is_err()
    );
    sql(
        db,
        "INSERT INTO tenant_creation_policies(user_id,enabled,max_tenants) VALUES($1,true,3)",
        vec![fixture.user.into()],
    )
    .await;
    for label in ["Empty A", "Kept", "Empty B"] {
        let slug = format!("quota-{}", Uuid::now_v7().simple());
        crate::service::tenant::create(db, owner, label, &slug)
            .await
            .unwrap();
    }
    let kept = crate::service::tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.name == "Kept")
        .unwrap();
    let member = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'quota-member@tenant.example',now())",
        vec![member.into(), member.to_string().into()],
    )
    .await;
    let invitation = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![kept.id.into(),pero_utils::crypto::sha256_hex(&invitation).into(),fixture.user.into(),member.into()],
    )
    .await;
    accept_tenant_invitation(&fixture.state, member, &invitation)
        .await
        .unwrap();

    // Reducing creation quota never deletes an existing organization or blocks membership.
    let txn = db.begin().await.unwrap();
    txn.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT user_id FROM tenant_creation_policies WHERE user_id=$1 FOR UPDATE",
        [fixture.user.into()],
    ))
    .await
    .unwrap();
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE tenant_creation_policies SET max_tenants=0 WHERE user_id=$1",
        [fixture.user.into()],
    ))
    .await
    .unwrap();
    txn.commit().await.unwrap();

    let organizations: Vec<_> = crate::service::tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.kind == "organization")
        .collect();
    assert_eq!(organizations.len(), 3);
    assert!(organizations.iter().any(|t| t.id == kept.id));
    let slug = format!("quota-{}", Uuid::now_v7().simple());
    assert!(
        crate::service::tenant::create(db, owner, "Excess", &slug)
            .await
            .is_err()
    );
    // A pending invitation remains valid despite a reduced creation quota.
    let another = Uuid::now_v7();
    sql(db,"INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'quota-another@tenant.example',now())",
        vec![another.into(),another.to_string().into()]).await;
    let pending = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![kept.id.into(),pero_utils::crypto::sha256_hex(&pending).into(),fixture.user.into(),another.into()]).await;
    accept_tenant_invitation(&fixture.state, another, &pending)
        .await
        .unwrap();
    // Nonempty organizations can still update their existing members and metadata.
    crate::service::tenant::rename(db, owner, kept.id, "Still Managed")
        .await
        .unwrap();
    crate::service::tenant::update_member(db, owner, kept.id, member, "admin")
        .await
        .unwrap();
    // Removing a member must not delete an organization when its creator is above quota.
    crate::service::tenant::update_member(db, owner, kept.id, member, "remove")
        .await
        .unwrap();
    assert_eq!(
        crate::service::tenant::list(db, fixture.user)
            .await
            .unwrap()
            .iter()
            .filter(|t| t.kind == "organization")
            .count(),
        3
    );
    let empty = organizations.iter().find(|t| t.name == "Empty A").unwrap();
    sql(
        db,
        "INSERT INTO tenant_app_requests(tenant_id,app_id,requested_by,status) VALUES($1,$2,$3,'pending')",
        vec![empty.id.into(), fixture.app.into(), fixture.user.into()],
    )
    .await;
    let sessions = fixture.state.session_service();
    let (raw, _) = sessions
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let session = sessions.validate(&raw).await.unwrap().unwrap();
    let closure = db.begin().await.unwrap();
    crate::service::account_security::lock_recent_account_session(
        &closure,
        &session,
        &fixture.state.config.sso,
    )
    .await
    .unwrap();
    // Organization invitation and request writes take a foreign-key lock after the tenant lock.
    db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM users WHERE id=$1 FOR KEY SHARE NOWAIT",
        [fixture.user.into()],
    ))
    .await
    .unwrap();
    closure.rollback().await.unwrap();
    crate::service::tenant::delete(
        &fixture.state,
        &session,
        empty.id,
        empty.slug.as_deref().unwrap(),
    )
    .await
    .unwrap();
    assert!(
        db.query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM tenant_app_requests WHERE tenant_id=$1",
            [empty.id.into()],
        ))
        .await
        .unwrap()
        .is_none()
    );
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
    let (_, first) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let (_, second) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let tenant = crate::service::tenant_context::resolve(db, fixture.user, fixture.app, None)
        .await
        .unwrap()
        .unwrap();
    let request = async |sso: Uuid, confirmed: bool| {
        let raw = pero_utils::crypto::generate_token();
        let snapshot = crate::service::app_session::latest(db, fixture.user, fixture.app, sso)
            .await
            .unwrap();
        sql(db, "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,redirect_uri,scopes,expires_at,admission_session_id,admission_revoked,takeover_allowed) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'https://client.example.test/callback',ARRAY['openid'],now()+interval '5 minutes',$9,$10,$11)",
            vec![pero_utils::crypto::sha256_hex(&raw).into(), fixture.user.into(), fixture.app.into(),
                fixture.client.into(), sso.into(), tenant.tenant_id.into(), tenant.tenant_version.into(),
                tenant.tenant_member_version.into(), snapshot.as_ref().map(|d| d.id).into(),
                snapshot.is_some_and(|d| d.revoked).into(), confirmed.into()]).await;
        TokenRequest {
            device_code: None,
            grant_type: "authorization_code".into(),
            code: Some(raw),
            redirect_uri: Some("https://client.example.test/callback".into()),
            ..refresh_form(fixture.client, "")
        }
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
        crate::service::token_status::active_access(&fixture.state, &original.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        crate::service::token_status::active_access(&fixture.state, &replacement.access_token)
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
        crate::service::app_session::needs_confirmation(db, fixture.user, fixture.app, winner, 60)
            .await
            .unwrap()
    );
    let count = || async {
        db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT count(*) AS n FROM app_sessions WHERE user_id=$1 AND app_id=$2 AND revoked_at IS NULL",
            [fixture.user.into(), fixture.app.into()])).await.unwrap().unwrap().try_get::<i64>("", "n").unwrap()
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
        crate::service::token_status::active_access(&fixture.state, &original.access_token)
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
    let (_, third) = fixture
        .state
        .session_service()
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let unlimited = request(third, false).await;
    let Ok(latest) = service.handle_authorization_code(&unlimited, &client).await else {
        panic!("unlimited admission failed");
    };
    assert_eq!(count().await, 3);
    let txn = db.begin().await.unwrap();
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE apps SET max_sessions=1 WHERE id=$1",
        [fixture.app.into()],
    ))
    .await
    .unwrap();
    crate::service::app_session::prune(&txn, fixture.app, 1, 60)
        .await
        .unwrap();
    txn.commit().await.unwrap();
    assert_eq!(count().await, 1);
    assert!(
        crate::service::token_status::active_access(&fixture.state, &replacement.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        crate::service::token_status::active_access(&fixture.state, &reentered.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        crate::service::token_status::active_access(&fixture.state, &latest.access_token)
            .await
            .unwrap()
            .is_some()
    );
    fixture.cleanup().await;
}

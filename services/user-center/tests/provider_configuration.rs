#[path = "support/database.rs"]
mod database;
use axum::{
    Form,
    extract::{Path, State},
};
use axum_extra::extract::CookieJar;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use user_center::{
    state::app::AppState,
    web::dashboard::{dto::ProviderFormData, providers},
};

fn callback_state_token(authorize_url: &str) -> String {
    url::Url::parse(authorize_url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned()
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn wechat_configuration_roundtrip_and_activation_validation() {
    let fixture = database::DatabaseFixture::new().await;
    let (db, guard, state) = fixture.start().await;
    let (jar, csrf) = state.web_security().ensure_csrf(CookieJar::new());
    let form = || ProviderFormData {
        csrf_token: csrf.clone(),
        code: "wechat".into(),
        name: "WeChat".into(),
        kind: "wechat".into(),
        authorization_endpoint: "https://open.weixin.qq.com/connect/qrconnect".into(),
        token_endpoint: "https://api.weixin.qq.com/sns/oauth2/access_token".into(),
        userinfo_endpoint: "https://api.weixin.qq.com/sns/userinfo".into(),
        client_id: "test-appid".into(),
        client_secret: "test-secret".into(),
        enabled: true,
        ..Default::default()
    };
    assert!(
        serde_json::to_value(form())
            .unwrap()
            .get("client_secret")
            .is_none()
    );
    for code in [".", ".."] {
        let mut invalid = form();
        invalid.code = code.into();
        assert_eq!(
            providers::create(
                State(state.clone()),
                jar.clone(),
                database::management_context(&db).await,
                Form(invalid)
            )
            .await
            .status(),
            400
        );
    }
    assert_eq!(
        providers::create(
            State(state.clone()),
            jar.clone(),
            database::management_context(&db).await,
            Form(form())
        )
        .await
        .status(),
        200
    );
    use user_center::db::entity::identity_providers as ip;
    let row = ip::Entity::find()
        .filter(ip::Column::Code.eq("wechat"))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let mut changed = form();
    changed.name = "WeChat renamed".into();
    changed.client_secret = String::new();
    let response = providers::update(
        State(state.clone()),
        jar.clone(),
        database::management_context(&db).await,
        Path(row.id),
        Form(changed),
    )
    .await;
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"],
        0
    );
    let provider = user_center::db::helper::provider::find_provider_with_secret(&db, row.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(provider.client_secret.as_deref(), Some("test-secret"));
    assert_eq!(provider.provider.client_id.as_deref(), Some("test-appid"));
    // Repointing an existing namespace would reuse other users' upstream subjects.
    let mut oidc = form();
    oidc.code = "oidc".into();
    oidc.kind = "oidc".into();
    oidc.issuer = "https://old.example.test".into();
    oidc.jwks_uri = "https://old.example.test/jwks".into();
    oidc.scopes = "openid".into();
    providers::create(
        State(state.clone()),
        jar.clone(),
        database::management_context(&db).await,
        Form(oidc.clone()),
    )
    .await;
    let oidc_id = ip::Entity::find()
        .filter(ip::Column::Code.eq("oidc"))
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .id;
    oidc.issuer = "https://new.example.test".into();
    assert_eq!(
        providers::update(
            State(state.clone()),
            jar.clone(),
            database::management_context(&db).await,
            Path(oidc_id),
            Form(oidc)
        )
        .await
        .status(),
        400
    );
    for field in ["client_id", "userinfo_endpoint"] {
        let mut repointed = form();
        if field == "client_id" {
            repointed.client_id = "different-appid".into();
        } else {
            repointed.userinfo_endpoint = "https://new.example.test/userinfo".into();
        }
        assert_eq!(
            providers::update(
                State(state.clone()),
                jar.clone(),
                database::management_context(&db).await,
                Path(row.id),
                Form(repointed)
            )
            .await
            .status(),
            400
        );
    }
    let service = state.social_service();
    let prepared = service
        .prepare_login_state(
            &provider.provider,
            "/dashboard",
            user_center::service::authentication::social::LoginFlow::Login,
        )
        .await
        .ok()
        .unwrap();
    let url = url::Url::parse(&prepared.authorize_url).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "appid" && v == "test-appid")
    );
    let mut invalid = provider.provider.clone();
    invalid.client_id = None;
    assert!(
        user_center::service::authentication::provider::validate_configuration(&invalid, true)
            .is_err()
    );
    invalid.enabled = false;
    assert!(
        user_center::service::authentication::provider::validate_configuration(&invalid, true)
            .is_ok()
    );
    invalid.token_endpoint = Some("https://127.0.0.1/token".into());
    assert!(
        user_center::service::authentication::provider::validate_configuration(&invalid, true)
            .is_err()
    );

    // A callback or cached account-link flow may outlive provider disablement.
    use user_center::service::accounts::password::PasswordIdentityService;
    let user_id = uuid::Uuid::now_v7();
    let local_id = uuid::Uuid::now_v7();
    database::sql(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'provider_guard_user')",
        [user_id.into()],
    )
    .await;
    database::sql(&db, "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','https://issuer.example.test')",
        [local_id.into()]).await;
    let password = PasswordIdentityService::create(
        &db,
        user_id,
        local_id,
        user_id.to_string(),
        "OriginalPass123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    // Reject enc before changing the local provider's active signing key.
    let (key_jar, key_csrf) = state.web_security().ensure_csrf(CookieJar::new());
    let key_form = || user_center::web::dashboard::dto::KeyForm {
        csrf_token: key_csrf.clone(),
        kid: "local-signing".into(),
        algorithm: "RS256".into(),
        key_use: "sig".into(),
        public_key_pem: include_str!("../../../tests/fixtures/rsa-public.pem").into(),
        private_key_pem: include_str!("../../../tests/fixtures/rsa-private.pem").into(),
        certificate_pem: String::new(),
        active: true,
        not_before: String::new(),
        expires_at: String::new(),
    };
    assert_eq!(
        user_center::web::dashboard::keys::create(
            State(state.clone()),
            key_jar.clone(),
            database::management_context(&db).await,
            Path(local_id),
            Form(key_form())
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        user_center::web::dashboard::keys::create(
            State(state.clone()),
            key_jar.clone(),
            database::management_context(&db).await,
            Path(row.id),
            Form(key_form())
        )
        .await
        .status(),
        404
    );
    let mut invalid = key_form();
    invalid.kid = "unsupported-encryption".into();
    invalid.key_use = "enc".into();
    assert_eq!(
        user_center::web::dashboard::keys::create(
            State(state.clone()),
            key_jar,
            database::management_context(&db).await,
            Path(local_id),
            Form(invalid)
        )
        .await
        .status(),
        400
    );
    database::sql(
        &db,
        "UPDATE identity_provider_keys SET active=false, activate_at=now()-interval '1 minute',
         expires_at=now()+interval '1 day' WHERE provider_id=$1 AND kid='local-signing'",
        [local_id.into()],
    )
    .await;
    user_center::service::oauth2::keys::maintain(&db)
        .await
        .unwrap();
    assert_eq!(
        user_center::db::helper::signing_key::require_active_signing_key(&db)
            .await
            .unwrap()
            .kid,
        "local-signing"
    );

    let link = user_center::cache::key::SocialLinkValue {
        redirect: "/dashboard".into(),
        auth_request_id: None,
        user_id,
        provider_id: row.id,
        provider_updated_at: provider.provider.updated_at,
        provider_name: "WeChat".into(),
        subject: "wechat-user".into(),
        email: None,
        email_verified: false,
        name: None,
        avatar_url: None,
    };
    let identity_id = service
        .link_social_identity(&password, &link)
        .await
        .ok()
        .unwrap();
    let sessions = state.session_service();
    assert!(
        sessions
            .create_social(user_id, identity_id, row.id, None, None, None)
            .await
            .is_ok()
    );
    // The server-side login state retains the destination through the callback.
    let callback_state = AppState::new(
        (*state.config).clone(),
        db.clone(),
        pero_cache_redis::RedisCacheStore::from_config(&state.config.redis).unwrap(),
        ProviderHttp,
    );
    let jar = CookieJar::new().add(axum_extra::extract::cookie::Cookie::new(
        state.cookie_factory().social_state_cookie_name(),
        prepared.state_hash,
    ));
    let callback = |state, jar| {
        user_center::web::sso::social::callback(
            State(state),
            jar,
            pero_api_axum::extractor::ClientIp(None),
            Path("wechat".into()),
            axum::http::HeaderMap::new(),
            axum::extract::Query(user_center::web::sso::social::CallbackParams {
                code: Some("one-use-code".into()),
                state: Some(callback_state_token(&prepared.authorize_url)),
                error: None,
            }),
        )
    };
    let offline_cache =
        serde_json::from_value(serde_json::json!({"url":"redis://127.0.0.1:1"})).unwrap();
    let offline = AppState::new(
        (*state.config).clone(),
        db.clone(),
        pero_cache_redis::RedisCacheStore::from_config(&offline_cache).unwrap(),
        ProviderHttp,
    );
    let response = callback(offline, jar.clone()).await;
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let response = callback(callback_state.clone(), jar.clone()).await;
    assert_eq!(response.headers()["location"], "/dashboard");
    let repeated = callback(callback_state.clone(), jar).await;
    assert!(
        repeated.headers()["location"]
            .to_str()
            .unwrap()
            .contains("invalid_state")
    );
    // Proactive linking must retain the exact session that initiated the flow.
    for same_session in [true, false] {
        let (raw, session_id) = sessions
            .create(user_id, None, None, None, None)
            .await
            .unwrap();
        let prepared = service
            .prepare_login_state(
                &provider.provider,
                "/account/identities",
                user_center::service::authentication::social::LoginFlow::AccountLink {
                    user_id,
                    session_id,
                },
            )
            .await
            .ok()
            .unwrap();
        let raw = if same_session {
            raw
        } else {
            sessions
                .create(user_id, None, None, None, None)
                .await
                .unwrap()
                .0
        };
        let jar = CookieJar::new()
            .add(axum_extra::extract::cookie::Cookie::new(
                state.cookie_factory().social_state_cookie_name(),
                prepared.state_hash,
            ))
            .add(axum_extra::extract::cookie::Cookie::new("pero_sso", raw));
        let response = user_center::web::sso::social::callback(
            State(callback_state.clone()),
            jar,
            pero_api_axum::extractor::ClientIp(None),
            Path("wechat".into()),
            axum::http::HeaderMap::new(),
            axum::extract::Query(user_center::web::sso::social::CallbackParams {
                code: Some("link-code".into()),
                state: Some(callback_state_token(&prepared.authorize_url)),
                error: None,
            }),
        )
        .await;
        assert_eq!(
            response.headers()["location"],
            if same_session {
                "/account/identities"
            } else {
                "/account/login?redirect=%2Faccount%2Fidentities"
            }
        );
    }
    let pending = service
        .create_social_link(
            &provider,
            &user_center::service::authentication::social::SocialUserInfo {
                authenticated_at: None,
                sub: "another-subject".into(),
                email: None,
                email_verified: false,
                name: None,
                avatar_url: None,
                profile_extra: serde_json::json!({}),
            },
            &user_center::db::entity::users::Entity::find_by_id(user_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap(),
            None,
            "/dashboard",
        )
        .await
        .ok()
        .unwrap();
    assert_eq!(
        service
            .load_social_link(&pending)
            .await
            .ok()
            .unwrap()
            .unwrap()
            .redirect,
        "/dashboard"
    );
    // The pending link must not be usable in a browser that did not complete OAuth.
    use user_center::web::sso::{dto::SocialLinkForm, social};
    let (jar, csrf) = state.web_security().ensure_csrf(CookieJar::new());
    let response = social::link_post(
        State(state.clone()),
        jar.clone(),
        pero_api_axum::extractor::ClientIp(None),
        axum::http::HeaderMap::new(),
        Form(SocialLinkForm {
            csrf_token: csrf,
            nonce: pending.clone(),
            password: "OriginalPass123!".into(),
        }),
    )
    .await;
    assert_eq!(
        response.headers()["location"],
        "/sso/login?error=social_link_expired"
    );
    let response = social::link_get(State(state.clone()), jar).await;
    assert_eq!(
        response.headers()["location"],
        "/sso/login?error=social_link_expired"
    );
    let jar = CookieJar::new().add(state.cookie_factory().build_short_lived_cookie(
        "pero_social_link",
        &pending,
        state.config.oauth2.auth_code_ttl_seconds,
    ));
    assert_eq!(
        social::link_get(State(state.clone()), jar).await.status(),
        200
    );
    service.delete_social_link_cache(&pending).await;

    let outstanding = service
        .prepare_login_state(
            &provider.provider,
            "/dashboard",
            user_center::service::authentication::social::LoginFlow::Login,
        )
        .await
        .ok()
        .unwrap();
    user_center::service::authentication::provider::set_enabled(
        &db,
        &database::management_actor(&db).await,
        row.id,
        false,
    )
    .await
    .unwrap();
    let accepted_link = service.link_social_identity(&password, &link).await.is_ok();
    let accepted_session = sessions
        .create_social(user_id, identity_id, row.id, None, None, None)
        .await
        .is_ok();
    assert!(
        !accepted_link && !accepted_session,
        "disabled provider accepted link={accepted_link}, session={accepted_session}"
    );
    // Re-enabling a provider must not revive its earlier callbacks or linking proof.
    user_center::service::authentication::provider::set_enabled(
        &db,
        &database::management_actor(&db).await,
        row.id,
        true,
    )
    .await
    .unwrap();
    assert!(matches!(
        service
            .validate_callback_state(&outstanding.state_hash, "wechat")
            .await,
        Err(user_center::service::authentication::social::SocialLoginError::InvalidState)
    ));
    assert!(
        service
            .link_social_identity(&password, &link)
            .await
            .is_err()
    );
    let current = service.find_provider_by_code("wechat").await.ok().unwrap();
    let fresh = service
        .prepare_login_state(
            &current,
            "/dashboard",
            user_center::service::authentication::social::LoginFlow::Login,
        )
        .await
        .ok()
        .unwrap();
    assert!(
        service
            .validate_callback_state(&fresh.state_hash, "wechat")
            .await
            .is_ok()
    );
    guard.shutdown().await;
    fixture.cleanup().await;
}

struct ProviderHttp;
#[async_trait::async_trait]
impl pero_http_client_core::HttpClient for ProviderHttp {
    async fn send(
        &self,
        _: http::Request<Vec<u8>>,
    ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
        Ok(pero_http_client_core::HttpResponse {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: serde_json::to_vec(
                &serde_json::json!({"access_token":"upstream-token","openid":"wechat-user"}),
            )
            .unwrap(),
        })
    }
}

use super::*;
use crate::service::accounts::recovery;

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
    let login = crate::service::authentication::login::LoginService::new(&state.db, &state.cache);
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
    let registered_email = crate::service::admission::enrollment::email(&email).unwrap();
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
    recovery::request(&state, &invalid_phone).await.unwrap();
    let tokens = crate::db::entity::password_reset_tokens::Entity::find()
        .all(&state.db)
        .await
        .unwrap();
    assert_eq!(tokens.len(), 6);
    assert!(tokens.iter().all(|token| token.user_id == fixture.user));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn a_contact_reservation_cannot_replace_another_accounts_address() {
    use crate::service::accounts::contact::ContactError;
    let fixture = SecurityFixture::new().await;
    let mut state = fixture.state.clone();
    use_test_redis(&mut state);
    let other = Uuid::now_v7();
    sql(
        &state.db,
        "INSERT INTO users(id,username) VALUES($1,'second_user')",
        [other.into()],
    )
    .await;
    let first = database::account_session(&state, fixture.user).await;
    let second = database::account_session(&state, other).await;
    let service = ContactVerificationService::new(&state);
    let address = "member@example.test";
    let (code, nonce) = service
        .create_contact_request(&first, ContactChannel::Email, Some(address.into()), None)
        .await
        .ok()
        .expect("reserve the address");
    assert!(matches!(
        service
            .create_contact_request(
                &second,
                ContactChannel::Email,
                Some(address.to_uppercase()),
                None
            )
            .await,
        Err(ContactError::ContactTaken)
    ));
    // An administrator update can claim the address between send and confirmation.
    sql(
        &state.db,
        "UPDATE users SET email=$2 WHERE id=$1",
        [other.into(), address.into()],
    )
    .await;
    assert!(matches!(
        service.verify_contact(&first, &nonce, &code).await,
        Err(ContactError::ContactTaken)
    ));
    let pending = database::row(
        &state.db,
        "SELECT u.email IS NULL AND r.status='pending' AS intact FROM users u
         JOIN contact_change_requests r ON r.user_id=u.id WHERE r.nonce=$1",
        [nonce.into()],
    )
    .await;
    assert!(pending.try_get::<bool>("", "intact").unwrap());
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
    recovery::request(&state, "recovery@example.test")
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
        database::row(&db, "SELECT count(*) AS count FROM notification_outbox WHERE kind IN ('reset_password','verify_contact')", []).await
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
        recovery::request(&state, identifier).await.unwrap();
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
    recovery::request(&state, "recovery@example.test")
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

    let (contact_token, _) = database::create_session(&state, user).await;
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
    let alerts = database::row(
        &db,
        "SELECT count(*) AS count FROM notification_outbox WHERE kind='password_reset_completed'",
        [],
    )
    .await;
    assert_eq!(alerts.try_get::<i64>("", "count").unwrap(), 1);
    recovery::request(&state, "+15551234567").await.unwrap();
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
    let (contact_token, _) = database::create_session(&state, user).await;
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
        Err(crate::service::accounts::contact::ContactError::SamePendingValue)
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
async fn upstream_oidc_subject_nonce_and_configuration_cache_contract() {
    use crate::service::authentication::social::{SocialLoginError, TokenResult};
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
                    TEST_PUBLIC_KEY,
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
        &jsonwebtoken::EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY.as_bytes()).unwrap(),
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
        Err(SocialLoginError::TokenExchangeFailed)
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

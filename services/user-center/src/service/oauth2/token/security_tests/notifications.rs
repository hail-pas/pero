use super::*;
use crate::service::{accounts::recovery, messaging::notify};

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
    use crate::service::messaging::notify::{Locale, NOTIFICATION_LOCALE, enqueue_verification};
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
    let worker = tokio::spawn(async move { notify::deliver_one(&worker_state).await });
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
    assert!(!notify::deliver_one(&delivery_state).await.unwrap());
    gateway.release.notify_one();
    assert!(worker.await.unwrap().unwrap());
    let row = database::row(
        &db,
        "SELECT attempts, payload_enc FROM notification_outbox",
        [],
    )
    .await;
    assert_eq!(row.try_get::<i32>("", "attempts").unwrap(), 1);
    let ciphertext = row.try_get::<Vec<u8>>("", "payload_enc").unwrap();
    assert!(!ciphertext.windows(6).any(|value| value == b"123456"));
    let record = database::row(
        &db,
        "SELECT id,status,attempts,last_error,http_status,recipient FROM notification_deliveries",
        [],
    )
    .await;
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
            access: crate::service::administration::permissions::Access {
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
    notify::retry(
        &delivery_state,
        &database::management_actor(&delivery_state.db).await,
        delivery_id,
    )
    .await
    .unwrap();
    assert!(
        notify::retry(
            &delivery_state,
            &database::management_actor(&delivery_state.db).await,
            delivery_id
        )
        .await
        .is_err()
    );
    assert!(notify::deliver_one(&delivery_state).await.unwrap());
    assert!(!notify::deliver_one(&delivery_state).await.unwrap());
    {
        let requests = gateway.attempts.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
    }
    let record = database::row(
        &db,
        "SELECT status,attempts FROM notification_deliveries WHERE id=$1",
        [delivery_id.into()],
    )
    .await;
    assert_eq!(record.try_get::<String>("", "status").unwrap(), "delivered");
    assert_eq!(record.try_get::<i32>("", "attempts").unwrap(), 2);
    assert!(
        notify::retry(
            &delivery_state,
            &database::management_actor(&delivery_state.db).await,
            delivery_id
        )
        .await
        .is_err()
    );
    // Credential invalidation preserves only cancelled metadata; expiry does the same.
    for expired in [false, true] {
        notify::enqueue(
            &db,
            notify::Owner::User(user),
            &notify::Notification {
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
        let record = database::row(
            &db,
            "SELECT id FROM notification_deliveries WHERE status=$1",
            [status.into()],
        )
        .await;
        let id: Uuid = record.try_get("", "id").unwrap();
        assert!(
            notify::retry(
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
        notify::enqueue_verification(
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
    let batch = tokio::spawn(async move { notify::deliver_batch(&worker_state).await });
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
        notify::deliver_batch(&state).await;
        let row = database::row(&db, "SELECT count(*) AS n FROM notification_outbox", []).await;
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
    recovery::request(&state, "recovery@example.test")
        .await
        .unwrap();
    notify::enqueue_verification(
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
            assert!(link.query().is_none());
            let token = database::link_token(&link);
            assert!(
                pero_utils::oauth::jwt::verify_password_reset_token(
                    token,
                    state.config.password_reset.signing_key.expose_secret(),
                )
                .is_ok()
            );
        }
    }
    db.clone().close().await.unwrap();
    assert!(matches!(
        recovery::request(&state, "recovery@example.test").await,
        Err(recovery::RecoveryError::Dependency(_))
    ));
    fixture.cleanup().await;
}

use super::*;

fn sync_claims(request: &http::Request<Vec<u8>>, client: Uuid) -> serde_json::Value {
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
        .1;
    assert_eq!(
        jsonwebtoken::decode_header(token.as_bytes())
            .unwrap()
            .typ
            .as_deref(),
        Some("pero-account-sync+jwt")
    );
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&["https://issuer.example.test"]);
    validation.set_audience(&[client.to_string()]);
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        token.as_bytes(),
        &jsonwebtoken::DecodingKey::from_rsa_pem(TEST_PUBLIC_KEY.as_bytes()).unwrap(),
        &validation,
    )
    .unwrap()
    .claims;
    assert!(claims.get("profile").is_none());
    claims
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn signed_resync_after_outage_prioritizes_incremental_revocation() {
    use crate::service::messaging::{account_sync, backchannel, delivery, resync};
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    type ProjectionKey = (Uuid, Option<Uuid>, String);
    struct Receiver {
        db: sea_orm::DatabaseConnection,
        client: Uuid,
        revoked: Uuid,
        active: AtomicUsize,
        peak: AtomicUsize,
        seen: Mutex<HashMap<Uuid, ProjectionKey>>,
    }
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for Receiver {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            let claims = sync_claims(&request, self.client);
            let id: Uuid = serde_json::from_value(claims["jti"].clone()).unwrap();
            let sub: Uuid = serde_json::from_value(claims["sub"].clone()).unwrap();
            let tenant: Option<Uuid> = serde_json::from_value(claims["tenant_id"].clone()).unwrap();
            let kind = claims["event"].as_str().unwrap().to_owned();
            let projection = account_sync::snapshot(&self.db, self.client, sub)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(projection["active"], sub != self.revoked);
            if sub == self.revoked {
                assert_eq!(projection["profile"], serde_json::json!({}));
            }
            assert!(
                self.seen
                    .lock()
                    .unwrap()
                    .insert(id, (sub, tenant, kind))
                    .is_none()
            );
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(pero_http_client_core::HttpResponse {
                status: http::StatusCode::OK,
                headers: Default::default(),
                body: vec![],
            })
        }
    }

    let f = SecurityFixture::new().await;
    let db = &f.state.db;
    sql(
        db,
        "INSERT INTO users(username) SELECT 'recover-'||i FROM generate_series(1,6) i",
        vec![],
    )
    .await;
    sql(db, "INSERT INTO user_app_access(user_id,app_id) SELECT id,$1 FROM users WHERE username LIKE 'recover-%'", vec![f.app.into()]).await;
    sql(db, "UPDATE oauth_clients SET account_sync_enabled=true,account_sync_uri='https://rp.example.test/sync',backchannel_logout_uri='https://rp.example.test/logout' WHERE id=$1", vec![f.client.into()]).await;
    sql(db, "UPDATE account_sync_deliveries SET created_at=now()-interval '25 hours',expires_at=now()-interval '1 hour',attempts=25,last_error='timeout',next_attempt_at=now()-interval '1 hour'", vec![]).await;
    sql(db, "INSERT INTO backchannel_logout_deliveries(client_id,user_id,session_id,endpoint,created_at,expires_at,attempts,last_error) VALUES ($1,$2,gen_random_uuid(),'https://rp.example.test/logout',now()-interval '25 hours',now()-interval '1 hour',25,'timeout')", vec![f.client.into(), f.user.into()]).await;
    let revision: i64 = database::row(
        db,
        "SELECT sync_revision FROM oauth_clients WHERE id=$1",
        [f.client.into()],
    )
    .await
    .try_get("", "sync_revision")
    .unwrap();
    let job = Uuid::now_v7();
    resync::request(
        db,
        &database::management_actor(db).await,
        f.client,
        job,
        revision,
    )
    .await
    .unwrap();
    let started = Instant::now();
    for _ in 0..2 {
        resync::advance(db).await.unwrap();
    }
    let generated = started.elapsed();
    let expected = db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id,user_id,tenant_id,kind FROM account_sync_deliveries WHERE resync_id=$1",
            [job.into()],
        ))
        .await
        .unwrap();
    assert_eq!(expected.len(), 14);
    let receiver = Arc::new(Receiver {
        db: db.clone(),
        client: f.client,
        revoked: f.user,
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        seen: Mutex::default(),
    });
    let mut state = f.state.clone();
    state.http_client = receiver.clone();
    let waiting = Instant::now();
    sql(db, "UPDATE user_app_access SET status='disabled',direct_source=NULL WHERE user_id=$1 AND app_id=$2",vec![f.user.into(), f.app.into()]).await;
    // Observe the first claim separately: concurrent HTTP arrival order is not claim order.
    assert!(account_sync::deliver_one(&state).await.unwrap());
    let first = waiting.elapsed();
    let first_id = *receiver.seen.lock().unwrap().keys().next().unwrap();
    assert!(db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT 1 FROM account_sync_deliveries WHERE id=$1 AND user_id=$2 AND resync_id IS NULL AND delivered_at IS NOT NULL AND expires_at>now()", [first_id.into(), f.user.into()])).await.unwrap().is_some());
    let delivery_start = Instant::now();
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            delivery::batch(&state, "account_sync", 1, async |state| {
                account_sync::deliver_increment(&state).await
            }),
            delivery::batch(&state, "account_sync", 3, async |state| {
                account_sync::deliver_one(&state).await
            }),
        );
    })
    .await
    .unwrap();
    let elapsed = delivery_start.elapsed();
    assert!(!backchannel::deliver_one(&state).await.unwrap());
    let peak = receiver.peak.load(Ordering::SeqCst);
    assert!((1..=4).contains(&peak));
    {
        let seen = receiver.seen.lock().unwrap();
        assert_eq!(seen.len(), 16);
        let mut subjects = std::collections::HashSet::new();
        for row in expected {
            let id: Uuid = row.try_get("", "id").unwrap();
            let sub: Uuid = row.try_get("", "user_id").unwrap();
            let tenant: Option<Uuid> = row.try_get("", "tenant_id").unwrap();
            let kind: String = row.try_get("", "kind").unwrap();
            assert_eq!(
                kind,
                if tenant.is_some() {
                    "tenant.membership.changed"
                } else {
                    "sync.requested"
                }
            );
            assert!(subjects.insert((sub, tenant.is_some())));
            assert_eq!(seen.get(&id), Some(&(sub, tenant, kind)));
        }
        assert!(subjects.contains(&(f.user, true)) && subjects.contains(&(f.user, false)));
    }
    let counts = database::row(db, "SELECT count(*) FILTER (WHERE attempts=25 AND delivered_at IS NULL) AS expired, count(*) FILTER (WHERE delivered_at IS NOT NULL) AS accepted FROM account_sync_deliveries", []).await;
    assert_eq!(counts.try_get::<i64>("", "expired").unwrap(), 14);
    assert_eq!(counts.try_get::<i64>("", "accepted").unwrap(), 16);
    eprintln!(
        "resync: batches=2 events=14 enqueue_us={} incremental_first_us={} worker_batches=1 batch_events=15 worker_us={} peak_receiver={}",
        generated.as_micros(),
        first.as_micros(),
        elapsed.as_micros(),
        peak
    );
    drop(receiver);
    drop(state);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn stalled_resync_does_not_block_incremental_revocation() {
    use std::{sync::Arc, time::Duration};
    use tokio::sync::mpsc;

    struct StalledReceiver {
        client: Uuid,
        events: mpsc::Sender<String>,
    }
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for StalledReceiver {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            let claims = sync_claims(&request, self.client);
            self.events
                .send(claims["event"].as_str().unwrap().to_owned())
                .await
                .unwrap();
            std::future::pending().await
        }
    }

    let f = SecurityFixture::new().await;
    let db = &f.state.db;
    sql(
        db,
        "UPDATE oauth_clients SET account_sync_enabled=true,
         account_sync_uri='https://rp.example.test/sync' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    sql(
        db,
        "UPDATE account_sync_deliveries SET delivered_at=now()",
        vec![],
    )
    .await;
    sql(
        db,
        "INSERT INTO account_sync_deliveries(client_id,user_id,endpoint,kind,resync_id)
         SELECT $1,$2,'https://rp.example.test/sync','sync.requested',$3
         FROM generate_series(1,4)",
        vec![f.client.into(), f.user.into(), Uuid::now_v7().into()],
    )
    .await;
    let (tx, mut received) = mpsc::channel(4);
    let mut state = f.state.clone();
    state.http_client = Arc::new(StalledReceiver {
        client: f.client,
        events: tx,
    });
    let worker = crate::service::messaging::account_sync::start(state);
    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..3 {
            assert_eq!(received.recv().await.unwrap(), "sync.requested");
        }
        sql(
            db,
            "INSERT INTO account_sync_deliveries(client_id,user_id,endpoint,kind)
             VALUES ($1,$2,'https://rp.example.test/sync','membership.revoked')",
            vec![f.client.into(), f.user.into()],
        )
        .await;
        received.recv().await
    })
    .await;
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    f.cleanup().await;
    assert_eq!(outcome.unwrap().as_deref(), Some("membership.revoked"));
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn account_sync_is_transactional_signed_and_scoped() {
    let f = SecurityFixture::new().await;
    let db = &f.state.db;
    let count = |kind: &'static str| async move {
        database::row(
            db,
            "SELECT count(*) AS n FROM account_sync_deliveries WHERE kind=$1",
            [kind.into()],
        )
        .await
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
    database::sql(
        &txn,
        "UPDATE users SET nickname='Rolled back' WHERE id=$1",
        [f.user.into()],
    )
    .await;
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
    let snapshot = crate::service::messaging::account_sync::snapshot(db, f.client, f.user)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["profile"]["name"], "Updated");
    assert!(snapshot["profile"].get("email").is_none());
    assert_eq!(snapshot["active"], true);
    assert!(
        crate::service::messaging::account_sync::snapshot(db, f.client, Uuid::now_v7())
            .await
            .unwrap()
            .is_none()
    );

    struct Receiver(
        Uuid,
        std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    );
    #[async_trait::async_trait]
    impl pero_http_client_core::HttpClient for Receiver {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
            let claims = sync_claims(&request, self.0);
            assert_eq!(claims["event"], "sync.requested");
            let mut seen = self.1.lock().unwrap();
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
    state.http_client = std::sync::Arc::new(Receiver(f.client, seen.clone()));
    assert!(
        crate::service::messaging::account_sync::deliver_one(&state)
            .await
            .unwrap()
    );
    sql(db,"UPDATE account_sync_deliveries SET next_attempt_at=now()-interval '1 minute' WHERE attempts=1",vec![]).await;
    assert!(
        crate::service::messaging::account_sync::deliver_one(&state)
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
        let snapshot = crate::service::messaging::account_sync::snapshot(db, f.client, f.user)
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
    let snapshot = crate::service::messaging::account_sync::snapshot(db, f.client, f.user)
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
    let snapshot = crate::service::messaging::account_sync::snapshot(db, f.client, f.user)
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
        !crate::service::messaging::account_sync::deliver_one(&state)
            .await
            .unwrap()
    );
    assert_eq!(
        crate::service::messaging::account_sync::snapshot(db, f.client, f.user)
            .await
            .unwrap(),
        Some(snapshot)
    );
    f.cleanup().await;
}

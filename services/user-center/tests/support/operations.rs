use super::*;
use user_center::service::monitor::{Outcome, Stage};

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn optional_queries_release_database_locks_on_timeout() {
    use sea_orm::TransactionTrait;
    let f = Fixture::new().await;
    let (admin, _) = f.admin_login().await;
    let (user, csrf, _, _) = f.login(f.user).await;
    f.sql(
        "UPDATE apps SET homepage_url='https://portal.example.org/start'",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let router = user_center::router::build(f.state.clone());
    let blocker = f.state.db.begin().await.unwrap();
    blocker
        .execute_unprepared(
            "LOCK TABLE user_portal_apps, notification_outbox IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    let launch = format!("/account/applications/{}/open", f.app);
    let form = [("csrf_token", csrf.as_str())];
    let ((_, opened, _), (_, report, _)) = tokio::join!(
        call(&router, &user, &launch, Some(&form)),
        call(&router, &admin, "/dashboard/monitor", None)
    );
    assert_eq!(opened["redirect"], "https://portal.example.org/start");
    assert!(report["data"]["queues"]["notifications"].is_null());
    assert!(report["data"]["queues"]["sync"].is_object());
    let waiting = blocker
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid))",
        ))
        .await
        .unwrap();
    blocker.rollback().await.unwrap();
    assert!(
        waiting.is_none(),
        "a timed-out request still occupies a database connection"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn operations_monitor_counts_only_decisions_and_rechecks_permissions() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let (_, _, sid, _) = f.login(f.user).await;
    let router = user_center::router::build(f.state.clone());
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    database::client_session(&f.state.db, f.user, f.app, f.client, sid, None).await;
    f.sql("WITH device AS (INSERT INTO sso_sessions(user_id,session_kind,token_hash,created_at,expires_at,last_seen_at)
           SELECT $1,'device',gen_random_uuid()::text,now()-interval '11 days',expiry,last_seen FROM (VALUES
             (now()+interval '1 hour',now()), (now()+interval '1 hour',now()-interval '10 days'),
             (now()-interval '1 minute',now())) t(expiry,last_seen) RETURNING id)
           INSERT INTO app_sessions(user_id,app_id,sso_session_id) SELECT $1,$2,id FROM device",vec![f.user.into(),f.app.into()]).await;
    f.sql("INSERT INTO sso_sessions(user_id,session_kind,token_hash,expires_at) VALUES($1,'device',gen_random_uuid()::text,now()+interval '1 hour')",vec![f.user.into()]).await;
    let (_, _, _, _) = f.login(f.user).await;
    f.sql("UPDATE sso_sessions SET revoked_at=now() WHERE user_id=$1 AND id<>$2 AND session_kind='browser'",vec![f.user.into(),sid.into()]).await;
    // A live lease is in flight. An expired lease must re-enter both backlog counts.
    f.sql(
        "INSERT INTO notification_outbox(id,payload_enc,expires_at,next_attempt_at,attempts,user_id,kind,leased_until)
         SELECT uuidv7(),'x',now()+interval '1 hour',now()-interval '7 minutes',4,$1,'login',lease
         FROM (VALUES (now()+interval '1 minute'),(now()-interval '1 minute'),(NULL)) q(lease)",
        vec![f.user.into()],
    ).await;
    let (status, _, _) = call(
        &router,
        "",
        "/api/oauth2/token",
        Some(&[("grant_type", "refresh_token"), ("client_id", "unknown")]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(f.state.monitor.count(Stage::Token, Outcome::Rejected), 1);
    // Unknown form actions are rejected at the HTTP boundary but do not
    // represent attempts to approve or deny a device.
    for (action, expected) in [("unknown", 0), ("allow", 1)] {
        let (_, response, _) = call(
            &router,
            &admin,
            "/device",
            Some(&[("action", action), ("csrf_token", &csrf)]),
        )
        .await;
        assert_eq!(response["error"], "invalid_device_code");
        assert_eq!(
            f.state.monitor.count(Stage::Device, Outcome::Restricted),
            expected
        );
    }
    let endpoint = "/dashboard/monitor";
    let (status, response, headers) = call(&router, &admin, endpoint, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    let data = &response["data"];
    assert_eq!(data["sessions"]["browser"], 2);
    assert_eq!(data["sessions"]["device"], 1);
    assert_eq!(data["sessions"]["clients"], 1);
    assert_eq!(data["queues"]["notifications"]["pending"], 3);
    assert_eq!(data["queues"]["notifications"]["overdue"], 2);
    assert_eq!(data["queues"]["notifications"]["failing"], 2);
    assert!(data["queues"]["sync"].is_object());
    assert!(
        data["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["path"] == "/api/oauth2/token" && r["errors"].as_u64().unwrap() > 0)
    );
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    f.sql(
        "INSERT INTO admin_permissions(user_id,permission) VALUES($1,'notifications.read')",
        vec![f.admin.into()],
    )
    .await;
    let (status, response, _) = call(&router, &admin, endpoint, None).await;
    assert_eq!(status, StatusCode::OK);
    let data = &response["data"];
    assert!(data["sessions"].is_null() && data["routes"].is_null() && data["stages"].is_null());
    assert!(data["queues"]["sync"].is_null() && data["queues"]["logout"].is_null());
    assert_eq!(data["queues"]["notifications"]["pending"], 3);
    f.sql(
        "UPDATE admin_permissions SET permission='events.read' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    let (_, response, _) = call(&router, &admin, endpoint, None).await;
    assert_eq!(response["data"]["stages"].as_array().unwrap().len(), 2);
    assert!(response["data"]["queues"].is_null());
    f.sql(
        "DELETE FROM admin_permissions WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    assert_eq!(
        call(&router, &admin, endpoint, None).await.0,
        StatusCode::FORBIDDEN
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn collector_outage_cannot_block_sign_in_or_invent_empty_queues() {
    use user_center::service::{monitor::Monitor, password::PasswordIdentityService};
    let f = Fixture::new().await;
    let (admin, _) = f.admin_login().await;
    let mut state = f.state.clone();
    let offline = serde_json::from_value(json!({"url":"redis://127.0.0.1:1"})).unwrap();
    state.monitor = std::sync::Arc::new(Monitor::new("collector-outage", &offline));
    let publisher = state.monitor.start();
    let router = user_center::router::build(state.clone());
    let provider: Uuid = state
        .db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT id FROM identity_providers WHERE code='local'",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "id")
        .unwrap();
    let password = Uuid::now_v7().to_string();
    PasswordIdentityService::create(
        &state.db,
        f.user,
        provider,
        f.user.to_string(),
        &password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (jar, csrf) = state.web_security().ensure_csrf(CookieJar::new());
    let cookies = jar
        .iter()
        .map(|c| format!("{}={}", c.name(), c.value()))
        .collect::<Vec<_>>()
        .join("; ");
    let (_, response, _) = call(
        &router,
        &cookies,
        "/account/login",
        Some(&[
            ("identifier_type", "username"),
            ("identifier", "workflow_user"),
            ("password", &password),
            ("csrf_token", &csrf),
            ("redirect", "/account/applications"),
        ]),
    )
    .await;
    assert_eq!(response["redirect"], "/account/applications");
    assert_eq!(state.monitor.count(Stage::Primary, Outcome::Success), 1);
    // Fail only the notification aggregate, leaving the administrator guard operational.
    f.sql(
        "ALTER TABLE notification_outbox RENAME COLUMN next_attempt_at TO unavailable",
        vec![],
    )
    .await;
    let (_, report, _) = call(&router, &admin, "/dashboard/monitor", None).await;
    assert_eq!(report["data"]["coverage"]["shared"], false);
    assert_eq!(report["data"]["stages"][0]["success"], 1);
    assert!(report["data"]["queues"]["notifications"].is_null());
    assert!(report["data"]["queues"]["logout"].is_object());
    state.monitor.shutdown(publisher).await;
    f.sql(
        "ALTER TABLE notification_outbox RENAME COLUMN unavailable TO next_attempt_at",
        vec![],
    )
    .await;
    let recovered = user_center::router::build(f.state.clone());
    let (_, report, _) = call(&recovered, &admin, "/dashboard/monitor", None).await;
    assert_eq!(report["data"]["coverage"]["shared"], true);
    assert_eq!(report["data"]["queues"]["notifications"]["pending"], 0);
    f.cleanup().await;
}

use super::*;
use user_center::service::messaging::resync;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn resync_limits_backlog_and_rolls_back_a_failed_checkpoint() {
    let f = Fixture::new().await;
    let router = f.router();
    let (cookies, csrf) = f.admin_login().await;
    prepare(&f).await;
    f.sql("WITH accounts AS (INSERT INTO users(username) SELECT 'batch-'||i FROM generate_series(1,44) i RETURNING id) INSERT INTO user_app_access(user_id,app_id) SELECT id,$1 FROM accounts",vec![f.app.into()]).await;
    let preview = format!("/dashboard/account-sync-resync?client={}", f.client);
    let path = format!("/dashboard/clients/{}/resync", f.client);
    let read = || call(&router, &cookies, &preview, None);
    let (_, scope, _) = read().await;
    let revision = scope["revision"].to_string();
    let request = Uuid::now_v7();
    let fields = [
        ("csrf_token", csrf.as_str()),
        ("request_id", &request.to_string()),
        ("revision", &revision),
    ];
    let send = || call(&router, &cookies, &path, Some(&fields));
    let (a, b) = tokio::join!(send(), send());
    assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK));
    let db = &f.state.db;
    let audit = database::row(db, "SELECT count(*) AS n FROM audit_events WHERE actor_id=$1 AND outcome='success' AND target=$2 AND details='{}'::jsonb",[f.admin.into(),format!("{path}/{request}").into()]).await;
    assert_eq!(audit.try_get::<i64>("", "n").unwrap(), 2);
    f.sql(
        "ALTER TABLE account_resync_jobs ADD CHECK(accounts=0)",
        vec![],
    )
    .await;
    assert!(resync::advance(db).await.is_err());
    assert_eq!(read().await.1["latest"]["accounts"], 0);
    f.sql(
        "ALTER TABLE account_resync_jobs DROP CONSTRAINT account_resync_jobs_accounts_check",
        vec![],
    )
    .await;
    for _ in 0..6 {
        resync::advance(db).await.unwrap();
    }
    assert_eq!(read().await.1["latest"]["accounts"], 40);
    // A row that can no longer be sent must not consume resync capacity.
    f.sql(
        "UPDATE account_sync_deliveries SET endpoint='https://obsolete.example.test/sync'
         WHERE id=(SELECT id FROM account_sync_deliveries WHERE resync_id=$1 LIMIT 1)",
        vec![request.into()],
    )
    .await;
    resync::advance(db).await.unwrap();
    assert_eq!(read().await.1["latest"]["accounts"], 41);
    f.sql(
        "UPDATE account_sync_deliveries SET delivered_at=now() WHERE resync_id=$1
         AND id<>(SELECT id FROM account_sync_deliveries WHERE resync_id=$1
                  AND endpoint='https://rp.example.test/sync' LIMIT 1)",
        vec![request.into()],
    )
    .await;
    resync::advance(db).await.unwrap();
    assert_eq!(read().await.1["latest"]["accounts"], 45);
    // Leave five accounts pending; only 35 of the 45 memberships fit.
    for _ in 0..4 {
        resync::advance(db).await.unwrap();
    }
    assert_eq!(read().await.1["latest"]["memberships"], 35);
    f.sql(
        "UPDATE account_sync_deliveries SET delivered_at=now() WHERE id IN (
            SELECT id FROM account_sync_deliveries
            WHERE resync_id=$1 AND delivered_at IS NULL LIMIT 10)",
        vec![request.into()],
    )
    .await;
    resync::advance(db).await.unwrap();
    let completed = read().await.1;
    assert_eq!(completed["latest"]["memberships"], 45);
    assert_eq!(completed["latest"]["status"], "completed");
    f.sql(
        "UPDATE oauth_clients SET account_sync_enabled=false,account_sync_uri=NULL WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(read().await.1["latest"]["status"], "completed");
    f.sql(
        "UPDATE account_resync_jobs SET finished_at=now()-interval '31 days' WHERE id=$1",
        vec![request.into()],
    )
    .await;
    assert_eq!(
        user_center::db::helper::cleanup::clean_account_sync_deliveries(db)
            .await
            .unwrap(),
        1
    );
    assert!(read().await.1["latest"].is_null());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn full_resync_queue_can_finish_an_empty_membership_phase() {
    let f = Fixture::new().await;
    prepare(&f).await;
    f.sql(
        "DELETE FROM tenant_app_history WHERE app_id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO account_resync_jobs(id,client_id,revision,status)
         SELECT gen_random_uuid(),id,sync_revision,'memberships' FROM oauth_clients WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    f.sql(
        "INSERT INTO account_sync_deliveries(client_id,user_id,endpoint,kind,resync_id)
         SELECT client_id,$1,'https://rp.example.test/sync','sync.requested',id
         FROM account_resync_jobs CROSS JOIN generate_series(1,40)",
        vec![f.user.into()],
    )
    .await;
    resync::advance(&f.state.db).await.unwrap();
    let completed = f
        .state
        .db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT 1 FROM account_resync_jobs WHERE status='completed' AND memberships=0",
        ))
        .await
        .unwrap();
    assert!(completed.is_some());
    f.cleanup().await;
}

async fn prepare(f: &Fixture) {
    f.sql("UPDATE oauth_clients SET account_sync_enabled=true, account_sync_uri='https://rp.example.test/sync',backchannel_logout_uri='https://rp.example.test/logout' WHERE id=$1",vec![f.client.into()]).await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES ($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn delivery_history_and_atomic_retry() {
    let f = Fixture::new().await;
    let router = f.router();
    let (cookies, csrf) = f.admin_login().await;
    prepare(&f).await;
    let view = get_json(&router, &cookies, "/dashboard/notifications").await;
    assert!(view["data"].get("delivery_governance").is_none());
    assert!(view["data"].get("sync_rows").is_none());
    for (queue, table, column, value, endpoint) in [
        (
            "account-sync",
            "account_sync_deliveries",
            "kind",
            "'sync.requested'",
            "sync",
        ),
        (
            "logout",
            "backchannel_logout_deliveries",
            "session_id",
            "gen_random_uuid()",
            "logout",
        ),
    ] {
        let path = format!("/dashboard/{queue}-deliveries");
        let id = Uuid::now_v7();
        f.sql(&format!("INSERT INTO {table}(id,client_id,user_id,{column},endpoint,attempts,last_error,next_attempt_at,created_at) VALUES($1,$2,$3,{value},'https://rp.example.test/{endpoint}',3,'timeout',now()+interval '1 hour',now()-interval '2 hours')"),vec![id.into(),f.client.into(),f.user.into()]).await;
        f.sql(&format!("INSERT INTO {table}(client_id,user_id,{column},endpoint,delivered_at,created_at) SELECT $1,$2,{value},'https://rp.example.test/{endpoint}',now(),date_trunc('second',now()) + interval '123456 microseconds' FROM generate_series(1,101)"),vec![f.client.into(),f.user.into()]).await;
        let filter = format!("{path}?client={}&status=delivered", f.client);
        let mut next = filter.clone();
        let mut ids = std::collections::HashSet::new();
        loop {
            let (code, page, _) = call(&router, &cookies, &next, None).await;
            assert_eq!(code, StatusCode::OK);
            for row in page["rows"].as_array().unwrap() {
                assert_eq!(row["can_retry"], false);
                assert!(ids.insert(row["id"].as_str().unwrap().to_owned()));
            }
            let Some(cursor) = page["next"].as_str() else {
                break;
            };
            next = format!("{filter}&before={cursor}");
        }
        assert_eq!(ids.len(), 101);
        let query = format!(
            "{path}?client={}&status=retrying&from=2020-01-01T00:00:00Z",
            f.client
        );
        let page = get_json(&router, &cookies, &query).await;
        assert_eq!(page["summary"]["failing"], 1);
        assert_eq!(page["rows"][0]["id"], id.to_string());
        assert_eq!(page["rows"][0]["can_retry"], true);
        let retry = format!("{path}/{id}/retry");
        let fields = [("csrf_token", csrf.as_str())];
        let send = || call(&router, &cookies, &retry, Some(&fields));
        let (a, b) = tokio::join!(send(), send());
        assert!([a.0, b.0].contains(&StatusCode::OK));
        assert!([a.0, b.0].contains(&StatusCode::BAD_REQUEST));
        let page = get_json(&router, &cookies, &query).await;
        assert_eq!(page["rows"][0]["attempts"], 3);
        assert_eq!(page["rows"][0]["can_retry"], false);
        for (change, status) in [
            ("leased_until=now()+interval '1 minute'", "retrying"),
            (
                "leased_until=NULL,expires_at=now()-interval '1 day'",
                "expired",
            ),
            (
                "expires_at=now()+interval '1 day',delivered_at=now()",
                "delivered",
            ),
            (
                "delivered_at=NULL,endpoint='https://old.example.test/not-current'",
                "cancelled",
            ),
        ] {
            f.sql(&format!("UPDATE {table} SET next_attempt_at=now()+interval '1 hour',{change} WHERE id=$1"),vec![id.into()]).await;
            assert_eq!(send().await.0, StatusCode::BAD_REQUEST);
            if matches!(status, "expired" | "cancelled") {
                let filtered = format!("{path}?client={}&status={status}", f.client);
                let page = get_json(&router, &cookies, &filtered).await;
                assert_eq!(page["rows"][0]["id"], id.to_string());
                assert_eq!(page["rows"][0]["status"], status);
                assert_eq!(page["rows"][0]["can_retry"], false);
                assert_eq!(page["summary"]["failing"], 0);
            }
        }
        // Restoring the exact URI can resume a logout. Sync instead schedules
        // fresh projections, leaving the old deliveries permanently cancelled.
        f.sql(
            &format!(
                "UPDATE {table} SET endpoint='https://rp.example.test/{endpoint}' WHERE id=$1"
            ),
            vec![id.into()],
        )
        .await;
        let uri = if queue == "logout" {
            "backchannel_logout_uri"
        } else {
            "account_sync_uri"
        };
        for value in [None, Some(format!("https://rp.example.test/{endpoint}"))] {
            f.sql(
                &format!("UPDATE oauth_clients SET {uri}=$2 WHERE id=$1"),
                vec![f.client.into(), value.into()],
            )
            .await;
        }
        if queue == "logout" {
            assert_eq!(send().await.0, StatusCode::OK);
            continue;
        }
        assert_eq!(send().await.0, StatusCode::BAD_REQUEST);
        let cancelled = get_json(&router, &cookies, &format!("{path}?status=cancelled")).await;
        assert!(
            cancelled["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == id.to_string())
        );
        assert_eq!(cancelled["summary"]["failing"], 0);
    }
    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'admin')",
        vec![f.user.into()],
    )
    .await;
    f.sql("INSERT INTO admin_permissions(user_id,permission) VALUES($1,'notifications.read'),($1,'notifications.retry')",vec![f.user.into()]).await;
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",vec![f.user.into()]).await;
    let (ordinary, token, sid, _) = f.login(f.user).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    let (code, view, _) = call(&router, &ordinary, "/dashboard/notifications", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(view["data"].get("sync_rows").is_none());
    assert!(view["data"].get("logout_rows").is_none());
    assert!(view["data"].get("delivery_governance").is_none());
    for path in [
        "/dashboard/account-sync-deliveries",
        "/dashboard/logout-deliveries",
        "/dashboard/account-sync-resync",
    ] {
        assert_eq!(
            call(&router, &ordinary, path, None).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for path in [
        format!("/dashboard/clients/{}/resync", f.client),
        format!("/dashboard/account-sync-deliveries/{}/retry", f.client),
        format!("/dashboard/logout-deliveries/{}/retry", f.client),
    ] {
        assert_eq!(
            call(&router, &ordinary, &path, Some(&[("csrf_token", &token)]))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn application_history_merges_client_pages_after_filtering() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, _) = f.admin_login().await;
    f.sql(
        "WITH other AS (INSERT INTO apps(code,name) VALUES('other','Other') RETURNING id)
         INSERT INTO oauth_clients(app_id,identifier,secret_hash,redirect_uris)
         SELECT id,'foreign','test',ARRAY['https://other.test/callback'] FROM other
         UNION ALL SELECT $1,'sibling','test',ARRAY['https://client.test/callback']",
        vec![f.app.into()],
    )
    .await;
    // Every timestamp ties. An application page can span clients, and must
    // skip unrelated clients and later events that fail the status filter.
    for (queue, table, column, value) in [
        (
            "account-sync",
            "account_sync_deliveries",
            "kind",
            "'sync.requested'",
        ),
        (
            "logout",
            "backchannel_logout_deliveries",
            "session_id",
            "gen_random_uuid()",
        ),
    ] {
        f.sql(
            &format!(
                "INSERT INTO {table}(client_id,user_id,{column},endpoint,delivered_at)
             SELECT c.id,$1,{value},'https://client.test/event',CASE WHEN i<=25 THEN now() END
             FROM oauth_clients c CROSS JOIN generate_series(1,50) i"
            ),
            vec![f.user.into()],
        )
        .await;
        let url = format!(
            "/dashboard/apps/{}/deliveries/{queue}?status=delivered",
            f.app
        );
        let mut next = url.clone();
        let mut ids = Vec::new();
        loop {
            let page = get_json(&router, &admin, &next).await;
            for event in page["rows"].as_array().unwrap() {
                assert_ne!(event["identifier"], "foreign");
                assert_eq!(event["status"], "delivered");
                ids.push(event["id"].as_str().unwrap().to_owned());
            }
            let Some(cursor) = page["next"].as_str() else {
                break;
            };
            next = format!("{url}&before={cursor}");
        }
        assert_eq!(ids.len(), 50);
        assert!(ids.windows(2).all(|pair| pair[0] > pair[1]));
        let foreign = get_json(&router, &admin, &format!("{url}&client=foreign")).await;
        assert_eq!(foreign["rows"], json!([]));
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn resync_resumes_with_history_and_stops_on_configuration_change() {
    let f = Fixture::new().await;
    let router = f.router();
    let (cookies, csrf) = f.admin_login().await;
    prepare(&f).await;
    f.sql("WITH accounts AS (INSERT INTO users(username) SELECT 'resync-'||i FROM generate_series(1,12) i RETURNING id) INSERT INTO user_app_access(user_id,app_id) SELECT id,$1 FROM accounts",vec![f.app.into()]).await;
    f.sql(
        "UPDATE user_app_access SET status='disabled',direct_source=NULL WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    // History can outlive one of the two rows required by the membership API.
    // Such a hint could never be reconciled, unlike a disabled relationship.
    f.sql(
        "INSERT INTO tenant_app_history(app_id,tenant_id,user_id)
         SELECT $1,id,$2 FROM tenants WHERE owner_user_id=$2 AND kind='personal'",
        vec![f.app.into(), f.admin.into()],
    )
    .await;
    f.sql("UPDATE account_sync_deliveries SET expires_at=now()-interval '1 hour',created_at=now()-interval '25 hours'",vec![]).await;
    let preview = format!("/dashboard/account-sync-resync?client={}", f.client);
    let path = format!("/dashboard/clients/{}/resync", f.client);
    let read = || call(&router, &cookies, &preview, None);
    let (_, scope, _) = read().await;
    assert_eq!(scope["accounts"], 13);
    assert_eq!(scope["memberships"], 13);
    let revision = scope["revision"].to_string();
    let post = async |id: &str| {
        call(
            &router,
            &cookies,
            &path,
            Some(&[
                ("csrf_token", &csrf),
                ("request_id", id),
                ("revision", &revision),
            ]),
        )
        .await
        .0
    };
    let request = Uuid::now_v7().to_string();
    assert_eq!(post(&request).await, StatusCode::OK);
    let db = &f.state.db;
    resync::advance(db).await.unwrap();
    assert_eq!(read().await.1["latest"]["accounts"], 10);
    assert_eq!(post(&request).await, StatusCode::OK);
    for _ in 0..5 {
        resync::advance(db).await.unwrap();
    }
    assert_eq!(post(&request).await, StatusCode::OK);
    let result = read().await.1;
    assert_eq!(result["latest"]["status"], "completed");
    assert_eq!(result["latest"]["memberships"], 13);
    let counts = database::row(db, "SELECT count(*) AS total,count(DISTINCT (user_id,tenant_id)) AS distinct_events,count(*) FILTER (WHERE user_id=$1) AS revoked FROM account_sync_deliveries WHERE expires_at>now()",[f.user.into()]).await;
    assert_eq!(counts.try_get::<i64>("", "total").unwrap(), 26);
    assert_eq!(counts.try_get::<i64>("", "distinct_events").unwrap(), 26);
    assert_eq!(counts.try_get::<i64>("", "revoked").unwrap(), 2);
    assert_eq!(post(&Uuid::now_v7().to_string()).await, StatusCode::OK);
    resync::advance(db).await.unwrap();
    for endpoint in ["other", "sync"] {
        f.sql("UPDATE oauth_clients SET account_sync_uri='https://rp.example.test/' || $1 WHERE id=$2",vec![endpoint.into(),f.client.into()]).await;
    }
    resync::advance(db).await.unwrap();
    assert_eq!(read().await.1["latest"]["status"], "cancelled");
    assert_eq!(
        post(&Uuid::now_v7().to_string()).await,
        StatusCode::BAD_REQUEST
    );
    f.cleanup().await;
}

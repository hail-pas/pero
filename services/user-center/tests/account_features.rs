#[path = "support/client_examples.rs"]
mod client_examples;
#[path = "support/database.rs"]
mod database;
#[path = "support/passkey_reauth.rs"]
mod passkey_reauth;
use sea_orm::{ConnectionTrait, TransactionTrait};
use user_center::db::helper::cleanup;
use user_center::service::accounts::password::PasswordIdentityService;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn account_features() {
    let fixture = database::DatabaseFixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let cfg:user_center::config::AppConfig=serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"test-only-key","min_connections":1,"max_connections":8},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "frontend":{"static_dir":concat!(env!("CARGO_MANIFEST_DIR"),"/../../frontend/dist")},
        "sso":{"cookie_signing_secret":"test-only-cookie-secret-long-enough","base_url":base},
        "oidc":{"issuer":base},"password_reset":{"signing_key":"test-only-reset-secret-long-enough"}
    })).unwrap();
    let (db, _guard, state) = database::start(cfg).await;
    let user = Uuid::now_v7();
    let provider = Uuid::now_v7();
    let app = Uuid::now_v7();
    for (sql, args) in [
        (
            "INSERT INTO users(id,username) VALUES($1,'portal_tester')",
            vec![user.into()],
        ),
        (
            "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','https://issuer.test')",
            vec![provider.into()],
        ),
        (
            // Use an actual HTTP destination, on a distinct origin from localhost.
            "INSERT INTO apps(id,name,code,homepage_url) VALUES($1,'Notes','notes',$2)",
            vec![
                app.into(),
                format!(
                    "http://{}/health?app=notes&source=portal",
                    listener.local_addr().unwrap()
                )
                .into(),
            ],
        ),
        (
            "INSERT INTO user_app_access(user_id,app_id,explicit_until,direct_expires_at) VALUES($1,$2,now()+interval '2 hours',now()+interval '2 hours')",
            vec![user.into(), app.into()],
        ),
    ] {
        database::sql(&db, sql, args).await;
    }
    database::sql(&db, "INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,scopes,require_pkce)
         VALUES($1,'portal-client','public',ARRAY['https://notes.example.org/callback'],ARRAY['openid'],true)",[app.into()]).await;
    PasswordIdentityService::create(
        &db,
        user,
        provider,
        user.to_string(),
        "BrowserTest123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    for _ in 0..2 {
        user_center::task::access_expiry::run(&state).await.unwrap();
    }
    let count = database::row(
        &db,
        "SELECT count(*) AS n FROM account_messages WHERE current AND kind='app_access_expiring'",
        [],
    )
    .await
    .try_get::<i64>("", "n")
    .unwrap();
    assert_eq!(count, 1);
    if std::env::var("PERO_BROWSER_TEST").as_deref() == Ok("1") {
        // Use the actual queued links. No delivery worker runs in this fixture.
        let mut recovery = state.clone();
        let gateway = &mut std::sync::Arc::make_mut(&mut recovery.config).notification;
        gateway.endpoint = "https://gateway.example.test".into();
        gateway.bearer_token = "test-only".into();
        let mut links = Vec::new();
        for account in ["first_reset", "second_reset"] {
            let address = format!("{account}@example.test");
            database::sql(
                &db,
                "INSERT INTO users(username,email,email_verified_at) VALUES($1,$2,now())",
                [account.into(), address.clone().into()],
            )
            .await;
            user_center::service::accounts::recovery::request(&recovery, &address)
                .await
                .unwrap();
            let link = database::row(&db,
                "SELECT pgp_sym_decrypt(o.payload_enc,current_setting('app.encrypt_key'))::jsonb->>'link' AS link
                 FROM notification_outbox o JOIN users u ON u.id=o.user_id
                 WHERE u.username=$1::citext AND o.kind='reset_password'",
                [account.into()]).await;
            links.push(link.try_get::<String>("", "link").unwrap());
        }
        let router = user_center::router::build(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap()
        });
        let result = tokio::process::Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../frontend/tests/backend-account.cjs"
            ))
            .env("PERO_BROWSER_URL", base)
            .env("PERO_RESET_LINKS", serde_json::to_string(&links).unwrap())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        task.abort();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let changed = database::row(
            &db,
            "SELECT array_agg(username::text) AS changed FROM users u JOIN identities i ON i.user_id=u.id
             WHERE username IN ('first_reset','second_reset') AND i.kind='password'",
            [],
        )
        .await;
        assert_eq!(
            changed.try_get::<Vec<String>>("", "changed").unwrap(),
            ["second_reset"]
        );
    }
    // A new deadline should notify once. Restoring the old one must not notify again.
    for deadline in [
        "explicit_until + interval '1 hour'",
        "(SELECT min(deadline) FROM inbox_messages)",
    ] {
        db.execute_unprepared(&format!(
            "UPDATE user_app_access SET explicit_until={deadline},direct_expires_at={deadline}"
        ))
        .await
        .unwrap();
        user_center::task::access_expiry::run(&state).await.unwrap();
    }
    let reminders = database::row(&db, "SELECT count(*) AS total, count(*) FILTER (WHERE current) AS active FROM account_messages WHERE kind='app_access_expiring'", []).await;
    assert_eq!(reminders.try_get::<i64>("", "total").unwrap(), 2);
    assert_eq!(reminders.try_get::<i64>("", "active").unwrap(), 1);
    // A backup identity can disappear after enrollment. Removing the last key
    // must then roll back without signing the user out.
    let session = database::account_session(&state, user).await;
    use user_center::service::{ManagementError, authentication::passkey};
    let (first, _) = passkey::start_registration(&state, &session, "only key")
        .await
        .unwrap();
    let (retry, _) = passkey::start_registration(&state, &session, "retry")
        .await
        .unwrap();
    assert!(first["user"]["id"].is_string());
    assert_eq!(first["user"]["id"], retry["user"]["id"]);
    let key = Uuid::now_v7();
    database::sql(
        &db,
        "INSERT INTO user_passkeys(id,user_id,credential_id,credential,name)
         VALUES($1,$2,'test','{}','only key')",
        [key.into(), user.into()],
    )
    .await;
    database::sql(
        &db,
        "DELETE FROM identities WHERE user_id=$1",
        [user.into()],
    )
    .await;
    assert!(matches!(
        passkey::manage(&state, &session, key, None).await,
        Err(ManagementError::Invalid("passkey_backup_required"))
    ));
    passkey::manage(&state, &session, key, Some("retained"))
        .await
        .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn account_retention_and_device_invalidation() {
    let fixture = database::DatabaseFixture::new().await;
    let db = sea_orm::Database::connect(&fixture.url).await.unwrap();
    fixture.migrate(&db).await;
    db.execute_unprepared(
        "INSERT INTO users(username) VALUES ('owner');
         INSERT INTO apps(name,code) VALUES ('A','a'),('B','b'),('C','c');
         INSERT INTO user_app_access(user_id,app_id) SELECT u.id,a.id FROM users u CROSS JOIN apps a;
         INSERT INTO user_portal_apps(user_id,app_id,favorited_at,last_opened_at)
         SELECT user_id,app_id,CASE WHEN code='a' THEN now() END,
                CASE WHEN code='c' THEN now() ELSE now()-interval '31 days' END
         FROM user_app_access JOIN apps ON app_id=id;
         INSERT INTO inbox_messages(user_id,kind,created_at)
         SELECT id,'contact_changed',now()-interval '91 days' FROM users CROSS JOIN generate_series(1,502);
         INSERT INTO inbox_messages(user_id,kind) SELECT id,'contact_changed' FROM users;
         INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types)
         SELECT id,'device','public','{}','{urn:ietf:params:oauth:grant-type:device_code}' FROM apps WHERE code='a';
         INSERT INTO device_authorizations(client_id,app_id,client_version,scopes,device_code_hash,user_code_mac,created_at,expires_at)
         SELECT id,app_id,0,'{openid}',sha256(n::text::bytea),sha256(n::text::bytea),
                now()-interval '3 hours',now()+n*interval '1 minute'
         FROM oauth_clients CROSS JOIN unnest(ARRAY[-61,-59,5,6]) AS n;
         INSERT INTO sso_sessions(user_id,token_hash,expires_at) SELECT id,'approval',now()+interval '1 day' FROM users;
         UPDATE device_authorizations d SET status='approved',decided_at=d.created_at+interval '1 minute',
            user_id=s.user_id,approval_session_id=s.id,tenant_id=t.id,tenant_version=0,
            tenant_member_version=0,access_version=0
         FROM sso_sessions s JOIN tenants t ON t.owner_user_id=s.user_id
         WHERE device_code_hash=sha256('6');
         UPDATE apps SET status='disabled' WHERE code='a';
         INSERT INTO oauth_clients(app_id,identifier,purpose,secret_hash,redirect_uris,grant_types,scopes,require_pkce,access_token_ttl_seconds)
         SELECT id,'machine','service','test','{}','{client_credentials}','{svc.read}',false,300 FROM apps WHERE code='b';
         INSERT INTO revoked_service_tokens(jti,client_id,expires_at)
         SELECT uuidv7(),id,now()+n*interval '1 minute' FROM oauth_clients CROSS JOIN unnest(ARRAY[-1,1]) AS n
         WHERE purpose='service';"
    ).await.unwrap();
    let txn = db.begin().await.unwrap();
    txn.execute_unprepared(
        "SELECT 1 FROM user_portal_apps WHERE favorited_at IS NOT NULL FOR UPDATE;
         SELECT 1 FROM device_authorizations WHERE expires_at < now()-interval '1 hour' FOR UPDATE;
         SELECT 1 FROM revoked_service_tokens WHERE expires_at < now() FOR UPDATE;
         SELECT 1 FROM inbox_messages ORDER BY created_at LIMIT 1 FOR UPDATE",
    )
    .await
    .unwrap();
    assert_eq!(cleanup::clean_portal_history(&db).await.unwrap(), 1);
    assert_eq!(cleanup::clean_device_authorizations(&db).await.unwrap(), 0);
    assert_eq!(cleanup::clean_revoked_service_tokens(&db).await.unwrap(), 0);
    assert_eq!(cleanup::clean_inbox(&db).await.unwrap(), 501);
    txn.rollback().await.unwrap();
    assert_eq!(cleanup::clean_portal_history(&db).await.unwrap(), 1);
    assert_eq!(cleanup::clean_portal_history(&db).await.unwrap(), 0);
    assert_eq!(cleanup::clean_inbox(&db).await.unwrap(), 1);
    assert_eq!(cleanup::clean_device_authorizations(&db).await.unwrap(), 1);
    assert_eq!(cleanup::clean_revoked_service_tokens(&db).await.unwrap(), 1);
    let row = database::row(&db, "SELECT (SELECT count(*) FROM user_portal_apps) AS prefs,
                (SELECT count(*) FROM user_portal_apps WHERE last_opened_at IS NULL AND favorited_at IS NOT NULL) AS favorites,
                (SELECT count(*) FROM inbox_messages) AS messages,
                (SELECT count(*) FROM revoked_service_tokens WHERE expires_at>now()) AS revocations,
                count(*) FILTER (WHERE status='denied' AND expires_at>now() AND user_id IS NULL) AS denied,
                count(*) FILTER (WHERE status='denied' AND user_id IS NOT NULL AND decided_at=created_at+interval '1 minute') AS approved,
                count(*) FILTER (WHERE status='pending' AND expires_at<now()) AS expired
         FROM device_authorizations", []).await;
    assert_eq!(row.try_get::<i64>("", "prefs").unwrap(), 2);
    for column in [
        "favorites",
        "messages",
        "revocations",
        "denied",
        "approved",
        "expired",
    ] {
        assert_eq!(row.try_get::<i64>("", column).unwrap(), 1, "{column}");
    }
    // Natural expiry removes the favorite on A. C keeps its organization access
    // and recent history. Both grants retire their old notification deadline.
    db.execute_unprepared(
        "UPDATE apps SET tenant_mode='both',organization_auto_access=true WHERE code='c';
         INSERT INTO tenants(kind,name) VALUES('organization','Team');
         INSERT INTO tenant_members(tenant_id,user_id,role)
         SELECT t.id,u.id,'member' FROM tenants t CROSS JOIN users u WHERE t.kind='organization';
         INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types)
         SELECT id,'mixed','public','{}','{urn:ietf:params:oauth:grant-type:device_code}' FROM apps WHERE code='c';
         INSERT INTO device_authorizations(client_id,app_id,client_version,scopes,device_code_hash,user_code_mac,
            status,decided_at,user_id,approval_session_id,tenant_id,tenant_version,tenant_member_version,access_version)
         SELECT c.id,c.app_id,0,'{openid}',sha256(t.kind::bytea),sha256(t.kind::bytea),
            'approved',now(),s.user_id,s.id,t.id,t.auth_version,m.auth_version,0
         FROM oauth_clients c CROSS JOIN sso_sessions s JOIN tenant_members m ON m.user_id=s.user_id
         JOIN tenants t ON t.id=m.tenant_id WHERE c.identifier='mixed';
         UPDATE user_app_access g SET direct_granted_at=now()-interval '2 days',
            direct_expires_at=now()-interval '1 day',explicit_until=now()-interval '1 day',
            inbox_reminded_until=now()-interval '1 day',organization_activated=(a.code='c')
         FROM apps a WHERE g.app_id=a.id AND a.code IN ('a','c');
         SELECT pero_reconcile_access(user_id,app_id) FROM user_app_access WHERE explicit_until IS NOT NULL;",
    ).await.unwrap();
    let row = database::row(&db, "SELECT (SELECT count(*) FROM user_portal_apps) AS prefs,
                (SELECT count(inbox_reminded_until) FROM user_app_access) AS reminders,
                (SELECT count(*)=2 AND bool_and(d.status=CASE t.kind WHEN 'personal' THEN 'denied' ELSE 'approved' END)
                 FROM device_authorizations d JOIN tenants t ON t.id=d.tenant_id
                 JOIN apps a ON a.id=d.app_id WHERE a.code='c') AS scoped_revocation,
                EXISTS (SELECT 1 FROM user_portal_apps p JOIN effective_user_app_access u USING(user_id,app_id)
                        WHERE u.status='active' AND u.admission_origin='organization' AND p.last_opened_at IS NOT NULL) AS kept", []).await;
    assert_eq!(row.try_get::<i64>("", "prefs").unwrap(), 1);
    assert_eq!(row.try_get::<i64>("", "reminders").unwrap(), 0);
    assert!(row.try_get::<bool>("", "scoped_revocation").unwrap());
    assert!(row.try_get::<bool>("", "kept").unwrap());
    fixture.cleanup().await;
}

#[path = "support/access_diagnostics_browser.rs"]
mod access_diagnostics_browser;
#[tokio::test]
#[ignore = "requires dedicated PostgreSQL"]
async fn account_storage_rejects_invalid_grants_messages_and_device_snapshots() {
    let fixture = database::DatabaseFixture::new().await;
    let db = sea_orm::Database::connect(&fixture.url).await.unwrap();
    fixture.migrate(&db).await;
    db.execute_unprepared(
        "INSERT INTO users(username) VALUES ('owner');
         INSERT INTO apps(name,code) VALUES ('App','app');
         INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types)
         SELECT id,'device','public','{}','{urn:ietf:params:oauth:grant-type:device_code}' FROM apps;
         INSERT INTO oauth_clients(app_id,identifier,purpose,secret_hash,redirect_uris,grant_types,scopes,require_pkce,access_token_ttl_seconds)
         SELECT id,'machine','service','test','{}','{client_credentials}','{svc.read,svc.app.write-2}',false,300 FROM apps;
         INSERT INTO device_authorizations(client_id,app_id,client_version,scopes,device_code_hash,user_code_mac)
         SELECT id,app_id,0,'{openid}',sha256('device'),sha256('code') FROM oauth_clients WHERE identifier='device';",
    ).await.unwrap();
    for sql in [
        "UPDATE oauth_clients SET scopes='{openid}' WHERE purpose='service'",
        "UPDATE oauth_clients SET scopes='{svc.read,svc.read}' WHERE purpose='service'",
        "UPDATE oauth_clients SET scopes='{svc..read}' WHERE purpose='service'",
        "UPDATE oauth_clients SET login_uri='https://example.org/login' WHERE purpose='user'",
        "UPDATE oauth_clients SET redirect_uris=ARRAY[''],grant_types='{authorization_code}' WHERE purpose='user'",
        "UPDATE oauth_clients SET redirect_uris='{https://example.org/cb}',grant_types='{Authorization_code}' WHERE purpose='user'",
        "UPDATE oauth_clients SET redirect_uris='{https://example.org/cb}',grant_types='{refresh_token,refresh_token}' WHERE purpose='user'",
        "UPDATE device_authorizations SET user_id=(SELECT id FROM users)",
        "UPDATE device_authorizations SET status='denied',decided_at=now(),access_version=1",
        "UPDATE device_authorizations SET status='approved',decided_at=now()",
        "INSERT INTO inbox_messages(user_id,kind) SELECT id,'unknown' FROM users",
        "INSERT INTO inbox_messages(user_id,kind) SELECT id,'tenant_invitation' FROM users",
    ] {
        let error = db.execute_unprepared(sql).await.unwrap_err();
        assert!(error.to_string().contains("ck_"), "{sql}: {error}");
    }
    fixture.cleanup().await;
}

use super::*;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL, Redis and Chromium"]
async fn workspace_access_diagnostics() {
    if std::env::var("PERO_BROWSER_TEST").as_deref() != Ok("1") {
        return;
    }
    let fixture = database::DatabaseFixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let cfg:user_center::config::AppConfig=serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"diag-browser-test-key","min_connections":1,"max_connections":5},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "frontend":{"static_dir":concat!(env!("CARGO_MANIFEST_DIR"),"/../../frontend/dist")},
        "sso":{"cookie_signing_secret":"diag-browser-cookie-secret-long-enough","base_url":base,"cookie_secure":false},
        "oidc":{"issuer":base},"password_reset":{"signing_key":"diag-browser-reset-secret-long-enough"}
    })).unwrap();
    let (db, _guard, state) = database::start(cfg).await;
    let admin = Uuid::now_v7();
    database::sql(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'diag_admin'),(uuidv7(),'diag_reader')",
        [admin.into()],
    )
    .await;
    db.execute_unprepared("INSERT INTO apps(name,code,tenant_mode) VALUES ('Diagnostic Library','diag-lib','both');
        INSERT INTO user_app_access(user_id,app_id) SELECT u.id,a.id FROM users u CROSS JOIN apps a WHERE u.username='diag_reader';
        INSERT INTO tenants(kind,name,status) VALUES ('organization','Library North','disabled');
        INSERT INTO tenant_members(tenant_id,user_id,role) SELECT t.id,u.id,'member' FROM tenants t CROSS JOIN users u WHERE t.kind='organization' AND u.username='diag_reader';
        INSERT INTO admin_roles(user_id,role) SELECT id,'super_admin' FROM users WHERE username='diag_admin';
        INSERT INTO user_mfa(user_id,secret_enc,enabled) SELECT id,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true FROM users WHERE username='diag_admin'").await.unwrap();
    let (browser, session) = database::create_session(&state, admin).await;
    database::sql(
        &db,
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        [session.into()],
    )
    .await;
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            user_center::router::build(state)
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let result = tokio::process::Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../frontend/tests/backend-access-diagnostics.cjs"
        ))
        .env("PERO_BROWSER_URL", base)
        .env("DIAG_TEST_BROWSER", browser)
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    task.abort();
    fixture.cleanup().await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

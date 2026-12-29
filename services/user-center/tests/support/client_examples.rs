use super::database;

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde_json::json;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use user_center::{
    config::AppConfig,
    service::monitor::{Outcome, Stage},
    state::app::AppState,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL, Redis, Chromium and Python 3"]
async fn wizard_and_independent_clients() {
    if std::env::var("PERO_BROWSER_TEST").as_deref() != Ok("1") {
        return;
    }
    for key in ["PERO_TEST_DATABASE_URL", "PERO_TEST_REDIS_URL"] {
        let url = url::Url::parse(&std::env::var(key).unwrap()).unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert!(url.query().is_none() && url.fragment().is_none());
    }
    let fixture = database::DatabaseFixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let cfg: AppConfig = serde_json::from_value(json!({
        "database":{"url":fixture.url,"encrypt_key":"example-test-key","max_connections":6},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "frontend":{"static_dir":concat!(env!("CARGO_MANIFEST_DIR"),"/../../frontend/dist")},
        "sso":{"base_url":base,"cookie_signing_secret":"test-only-cookie-secret-long-enough"},
        "oidc":{"issuer":base},"password_reset":{"signing_key":"test-only-reset-secret-long-enough"}
    }))
    .unwrap();
    let (db, _guard) = user_center::db::init::init_db(&cfg).await.unwrap();
    fixture.migrate(&db).await;
    let user = Uuid::now_v7();
    let provider = Uuid::now_v7();
    let app = Uuid::now_v7();
    let org = Uuid::now_v7();
    let username = format!("example_{}", &user.simple().to_string()[16..]);
    let secret = totp_rs::Secret::generate().to_base32();
    for (sql, args) in [
        (
            "INSERT INTO users(id,username) VALUES($1,$2)",
            vec![user.into(), username.clone().into()],
        ),
        (
            "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
            vec![user.into()],
        ),
        (
            "INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",
            vec![user.into(), secret.clone().into()],
        ),
        (
            "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local',$2)",
            vec![provider.into(), base.clone().into()],
        ),
        (
            "INSERT INTO identity_provider_keys(provider_id,kid,public_key_pem,private_key_pem_enc,active) VALUES($1,'example-key',$2,armor(pgp_sym_encrypt($3,current_setting('app.encrypt_key'))),true)",
            vec![
                provider.into(),
                include_str!("../../../../tests/fixtures/rsa-public.pem").into(),
                include_str!("../../../../tests/fixtures/rsa-private.pem").into(),
            ],
        ),
        (
            "INSERT INTO apps(id,code,name,tenant_mode,organization_auto_access) VALUES($1,'examples','Examples','both',true)",
            vec![app.into()],
        ),
        (
            "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
            vec![user.into(), app.into()],
        ),
        (
            "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Client Lab')",
            vec![org.into()],
        ),
        (
            "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'member')",
            vec![org.into(), user.into()],
        ),
    ] {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            args,
        ))
        .await
        .unwrap();
    }
    let password = format!("Test!9{}", Uuid::now_v7());
    user_center::service::password::PasswordIdentityService::create(
        &db,
        user,
        provider,
        user.to_string(),
        &password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let cache = pero_cache_redis::RedisCacheStore::from_config(&cfg.redis).unwrap();
    let http = pero_http_client_reqwest::ReqwestHttpClient::from_config(&cfg.http_config).unwrap();
    let state = AppState::new(cfg, db.clone(), cache, http);
    let router = user_center::router::build(state.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let totp = user_center::service::security::totp(&secret, &username).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(90), async {
        let mut child = tokio::process::Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../frontend/tests/backend-clients.cjs"
            ))
            .env("PERO_BROWSER_URL", base)
            .env("EXAMPLE_APP", app.to_string())
            .env("EXAMPLE_USER", username)
            .env("EXAMPLE_PASSWORD", password)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut signal = child.stdin.take().unwrap();
        // Do not spend the code's lifetime waiting for Chromium or the login page.
        let mut ready = [0; 3];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .await?;
        if &ready != b"otp" {
            return Err(std::io::Error::other("unexpected browser fixture request"));
        }
        signal
            .write_all(totp.generate_current().to_string().as_bytes())
            .await?;
        let output = child.wait_with_output();
        tokio::pin!(output);
        // Observe the actual device poll, not the browser's elapsed time.
        while state.monitor.count(Stage::Device, Outcome::Pending) == 0 {
            tokio::select! {
                result = &mut output => return result,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        signal.write_all(b"pending").await?;
        drop(signal);
        output.await
    })
    .await;
    server.abort();
    let verified = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT (SELECT count(*) FROM device_authorizations d JOIN client_sessions c ON c.id=d.issued_client_session_id WHERE d.status='consumed' AND d.tenant_id=$1 AND c.revoked_at IS NOT NULL)=1
        AND (SELECT count(*) FROM device_authorizations WHERE status='denied')=1
        AND (SELECT count(*) FROM revoked_service_tokens)=1
        AND (SELECT count(*) FROM sso_sessions WHERE session_kind='device')=1
        AND (SELECT count(*) FROM sso_sessions WHERE session_kind='browser' AND revoked_at IS NULL)=1
        AND NOT EXISTS(SELECT 1 FROM refresh_tokens WHERE revoked_at IS NULL) AS ok",[org.into()])).await.unwrap().unwrap().try_get::<bool>("","ok").unwrap();
    fixture.cleanup().await;
    let output = result.unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(verified);
    assert_eq!(state.monitor.count(Stage::Device, Outcome::Success), 1);
    assert_eq!(state.monitor.count(Stage::Device, Outcome::Cancelled), 1);
    assert!(state.monitor.count(Stage::Device, Outcome::Pending) > 0);
    assert_eq!(state.monitor.count(Stage::Token, Outcome::Success), 3);
}

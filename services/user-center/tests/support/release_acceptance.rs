//! Dedicated browser, listener, RP, account and credentials. Never run against a deployed issuer.
use super::{PRIVATE, PUBLIC, database};

use sea_orm::ConnectionTrait;
use serde_json::json;
use user_center::{config::AppConfig, db::migrate::release_history, state::app::AppState};
use uuid::Uuid;

const DATABASE_KEY: &str = "release-test-key-only-for-local-acceptance";
const WRONG_KEY: &str = "wrong-test-key-only-for-local-acceptance";

async fn release_check(db: &sea_orm::DatabaseConnection, url: &str) {
    let root = std::env::temp_dir().join(format!("pero-release-{}", Uuid::now_v7()));
    std::fs::create_dir(&root).unwrap();
    let config = root.join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join("default.toml"),
        include_str!("../../config/default.toml"),
    )
    .unwrap();
    std::fs::write(
        config.join("production.toml"),
        format!(
            r#"[database]
encrypt_key = "{DATABASE_KEY}"
[oidc]
issuer = "https://release.example.test"
[sso]
base_url = "https://release.example.test"
cookie_signing_secret = "test-only-cookie-secret-long-enough"
[password_reset]
signing_key = "test-only-reset-secret-long-enough"
"#
        ),
    )
    .unwrap();
    let check = |override_setting: Option<(&str, &str)>| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_migrate"));
        command
            .current_dir(&root)
            .arg("--release-check")
            .env_clear()
            .env("PERO_RUN_MODE", "production")
            .env("PERO__DATABASE__URL", url)
            .env(
                "PERO__REDIS__URL",
                std::env::var("PERO_TEST_REDIS_URL").unwrap(),
            )
            .env(
                "PERO__FRONTEND__STATIC_DIR",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../frontend/dist"),
            );
        if let Some((key, value)) = override_setting {
            command.env(key, value);
        }
        let result = command.output().unwrap();
        for stream in [&result.stdout, &result.stderr] {
            let output = String::from_utf8_lossy(stream);
            for sensitive in [url, WRONG_KEY, DATABASE_KEY, "PRIVATE KEY"] {
                assert!(!output.contains(sensitive));
            }
        }
        result
    };
    let valid = check(None);
    assert!(valid.status.success(), "production release check failed");
    let report: serde_json::Value = serde_json::from_slice(&valid.stdout).unwrap();
    assert_eq!(
        report["jwk"],
        pero_utils::oauth::jwk::rsa_public_key_to_jwk(PUBLIC, "release-key", "RS256").unwrap()
    );
    assert_eq!(report["issuer"], "https://release.example.test");
    for setting in [
        ("PERO__DATABASE__ENCRYPT_KEY", WRONG_KEY),
        ("PERO__REDIS__URL", "redis://127.0.0.1:1"),
    ] {
        assert!(!check(Some(setting)).status.success());
    }
    // The immutable history still matches when an operational change disables a trigger.
    db.execute_unprepared("ALTER TABLE oauth_clients DISABLE TRIGGER invalidate_account_resync")
        .await
        .unwrap();
    assert!(!check(None).status.success());
    db.execute_unprepared("ALTER TABLE oauth_clients ENABLE TRIGGER invalidate_account_resync")
        .await
        .unwrap();
    assert!(check(None).status.success());
    // Still eligible for JWKS retention, but no longer eligible to issue tokens.
    db.execute_unprepared(
        "UPDATE identity_provider_keys SET expires_at=now()-interval '1 second',
         last_issued_until=now()+interval '1 day' WHERE kid='release-key'",
    )
    .await
    .unwrap();
    assert!(!check(None).status.success());
    db.execute_unprepared(
        "UPDATE identity_provider_keys SET expires_at=NULL, last_issued_until=NULL
         WHERE kid='release-key'",
    )
    .await
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL, Redis and Chromium"]
async fn browser_oauth_roundtrip() {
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
    let rp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", rp.local_addr().unwrap());
    let config: AppConfig = serde_json::from_value(json!({
        "database":{"url":fixture.url,"encrypt_key":DATABASE_KEY,"max_connections":5},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "frontend":{"static_dir":concat!(env!("CARGO_MANIFEST_DIR"),"/../../frontend/dist")},
        "sso":{"base_url":base,"cookie_signing_secret":"test-only-cookie-secret-long-enough"},
        "oidc":{"issuer":base},"password_reset":{"signing_key":"test-only-reset-secret-long-enough"}
    }))
    .unwrap();
    let (db, guard) = user_center::db::init::init_db(&config).await.unwrap();
    let history = release_history(&db).await.unwrap();
    assert_eq!(history.compiled, history.applied);
    let (secret, hash) = pero_utils::crypto::generate_client_secret();
    let user = Uuid::now_v7();
    let provider = Uuid::now_v7();
    let app = Uuid::now_v7();
    for (sql, args) in [
        ("INSERT INTO users(id,username) VALUES($1,'release_user')", vec![user.into()]),
        ("INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local',$2)", vec![provider.into(),base.clone().into()]),
        ("INSERT INTO identity_provider_keys(provider_id,kid,public_key_pem,private_key_pem_enc,active)
          VALUES($1,'release-key',$2,armor(pgp_sym_encrypt($3,current_setting('app.encrypt_key'))),true)",
         vec![provider.into(),PUBLIC.into(),PRIVATE.into()]),
        ("INSERT INTO apps(id,code,name) VALUES($1,'release-app','Release')",vec![app.into()]),
        ("INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",vec![user.into(),app.into()]),
        ("INSERT INTO oauth_clients(app_id,identifier,secret_hash,type,redirect_uris,post_logout_redirect_uris,scopes,require_pkce)
          VALUES($1,'release-client',$2,'confidential',ARRAY[$3],ARRAY[$4],ARRAY['openid'],true)",
         vec![app.into(),hash.into(),format!("{origin}/callback").into(),format!("{origin}/out").into()]),
    ] {
        database::sql(&db, sql, args).await;
    }
    release_check(&db, &fixture.url).await;
    let factor = if std::env::var_os("PERO_RP_PYTHON").is_some_and(|path| !path.is_empty()) {
        let secret = totp_rs::Secret::generate().to_base32();
        database::sql(
            &db,
            "INSERT INTO user_mfa(user_id,secret_enc,enabled)
             VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",
            [user.into(), secret.clone().into()],
        )
        .await;
        Some(user_center::service::authentication::security::totp(&secret, "release_user").unwrap())
    } else {
        None
    };
    let password = format!("Test!9{}", Uuid::now_v7());
    user_center::service::accounts::password::PasswordIdentityService::create(
        &db,
        user,
        provider,
        user.to_string(),
        &password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let cache = pero_cache_redis::RedisCacheStore::from_config(&config.redis).unwrap();
    let http =
        pero_http_client_reqwest::ReqwestHttpClient::from_config(&config.http_config).unwrap();
    let state = AppState::new(config, db, cache, http);
    let router = user_center::router::build(state);
    let service = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let client = axum::Router::new()
        .route("/callback", axum::routing::get(|| async { "RP callback" }))
        .route("/out", axum::routing::get(|| async { "Signed out" }));
    let callbacks = tokio::spawn(async move { axum::serve(rp, client).await.unwrap() });
    let result = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut child = tokio::process::Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../frontend/tests/backend-release.cjs"
            ))
            .env("PERO_BROWSER_URL", base)
            .env("RP_ORIGIN", origin)
            .env("RP_SECRET", secret)
            .env("RP_PASSWORD", password)
            .env("RP_USER", user.to_string())
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(factor) = factor {
            let mut signal = [0; 3];
            child
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut signal)
                .await?;
            if &signal != b"otp" {
                return Err(std::io::Error::other("browser did not reach step-up"));
            }
            child
                .stdin
                .take()
                .unwrap()
                .write_all(factor.generate_current().to_string().as_bytes())
                .await?;
        }
        child.wait_with_output().await
    })
    .await;
    callbacks.abort();
    service.abort();
    guard.shutdown().await;
    fixture.cleanup().await;
    let output = result.expect("browser timed out").expect("run browser");
    assert!(
        output.status.success(),
        "release failed at stage {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

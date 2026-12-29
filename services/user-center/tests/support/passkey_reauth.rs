use super::database;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use user_center::{
    service::{
        monitor::{Outcome, Stage},
        password::PasswordIdentityService,
        security, user,
    },
    state::app::AppState,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL, Redis and Chromium"]
async fn passkey_sensitive_actions() {
    if std::env::var("PERO_BROWSER_TEST").as_deref() != Ok("1") {
        return;
    }
    let fixture = database::DatabaseFixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let cfg:user_center::config::AppConfig=serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"test-only-key","min_connections":1,"max_connections":8},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "frontend":{"static_dir":concat!(env!("CARGO_MANIFEST_DIR"),"/../../frontend/dist")},
        "sso":{"cookie_signing_secret":"test-only-cookie-secret-long-enough","base_url":base,"mfa_challenge_ttl_seconds":5},
        "oidc":{"issuer":base},"password_reset":{"signing_key":"test-only-reset-secret-long-enough"}
    })).unwrap();
    let (db, _guard) = user_center::db::init::init_db(&cfg).await.unwrap();
    fixture.migrate(&db).await;
    let cache = pero_cache_redis::RedisCacheStore::from_config(&cfg.redis).unwrap();
    let http = pero_http_client_reqwest::ReqwestHttpClient::from_config(&cfg.http_config).unwrap();
    let state = AppState::new(cfg, db.clone(), cache, http);
    let provider = Uuid::now_v7();
    let owner = Uuid::now_v7();
    let app = Uuid::now_v7();
    let client = Uuid::now_v7();
    db.execute_unprepared(&format!("INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES('{provider}','local','Local','local','https://issuer.test');
        INSERT INTO apps(id,name,code) VALUES('{app}','Reauth','reauth');
        INSERT INTO oauth_clients(id,app_id,identifier,type,redirect_uris,scopes,require_pkce) VALUES('{client}','{app}','reauth-client','public',ARRAY['https://client.test/callback'],ARRAY['openid'],true)")).await.unwrap();
    for (id, name) in [(owner, "key_owner"), (Uuid::now_v7(), "key_other")] {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO users(id,username) VALUES($1,$2)",
            [id.into(), name.into()],
        ))
        .await
        .unwrap();
        PasswordIdentityService::create(
            &db,
            id,
            provider,
            id.to_string(),
            "BrowserTest123!",
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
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
    // Fixed fixture commands travel through a private pipe, never a test HTTP endpoint.
    let mut child = tokio::process::Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../frontend/tests/backend-passkey-reauth.cjs"
        ))
        .env("PERO_BROWSER_URL", base)
        .env("PERO_BROWSER_APP", app.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut commands = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut replies = child.stdin.take().unwrap();
    let secret = totp_rs::Secret::generate().to_base32();
    let mut primary = 0;
    let mut denied = 0;
    let mut completed = false;
    while let Some(cmd) = commands.next_line().await.unwrap() {
        let mut reply = String::new();
        let sql = match cmd.as_str() {
            "stale" => {
                let session = db
                    .query_one_raw(Statement::from_sql_and_values(
                        DbBackend::Postgres,
                        "SELECT id FROM sso_sessions WHERE user_id=$1 AND revoked_at IS NULL",
                        [owner.into()],
                    ))
                    .await
                    .unwrap()
                    .unwrap()
                    .try_get("", "id")
                    .unwrap();
                database::client_session(&db, owner, app, client, session, None).await;
                "UPDATE sso_sessions SET reauthenticated_at=NULL"
            }
            // Renaming the relation would silently fall through to public.user_passkeys.
            "key-store-off" => {
                "ALTER TABLE user_passkeys RENAME COLUMN user_id TO unavailable_owner"
            }
            "key-store-on" => {
                "ALTER TABLE user_passkeys RENAME COLUMN unavailable_owner TO user_id"
            }
            "short-session" => {
                db.execute_unprepared("CREATE SEQUENCE reached_rotation;
                    CREATE FUNCTION delay_reauth() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        PERFORM nextval('reached_rotation');
                        PERFORM pg_sleep(TG_ARGV[0]::float);
                        RETURN NEW;
                    END; $$;
                    CREATE TRIGGER slow_rotation BEFORE INSERT ON audit_events
                    FOR EACH ROW WHEN (NEW.action='security:reauth') EXECUTE FUNCTION delay_reauth('1.1');
                    CREATE TABLE original_lifetime AS SELECT id,expires_at FROM sso_sessions;
                    UPDATE sso_sessions SET expires_at=now()+interval '1 second' WHERE revoked_at IS NULL").await.unwrap();
                ""
            }
            "restore-session" => {
                check(&db,"(SELECT is_called FROM reached_rotation) AND NOT EXISTS(SELECT FROM audit_events WHERE action='security:reauth') AND NOT EXISTS(SELECT FROM user_passkeys WHERE last_used_at IS NOT NULL)").await;
                "DROP TRIGGER slow_rotation ON audit_events; UPDATE sso_sessions s SET expires_at=o.expires_at FROM original_lifetime o WHERE s.id=o.id"
            }
            "slow-mfa" => {
                "CREATE TRIGGER slow_rotation BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.action='security:reauth') EXECUTE FUNCTION delay_reauth('5.1')"
            }
            "restore-mfa" => {
                check(&db,"(SELECT last_value=2 FROM reached_rotation) AND EXISTS(SELECT FROM user_mfa WHERE last_step=-1) AND EXISTS(SELECT FROM user_passkeys k JOIN before_attempt b USING(last_used_at,credential))").await;
                "DROP TRIGGER slow_rotation ON audit_events"
            }
            "audit-off" => {
                "ALTER TABLE audit_events ADD CONSTRAINT reject_reauth CHECK(action <> 'security:reauth') NOT VALID"
            }
            "audit-on" => {
                check(&db,"NOT EXISTS(SELECT FROM user_passkeys WHERE last_used_at IS NOT NULL) AND EXISTS(SELECT FROM client_sessions WHERE revoked_at IS NULL)").await;
                "ALTER TABLE audit_events DROP CONSTRAINT reject_reauth"
            }
            "recovery" => "UPDATE sso_sessions SET recovery_pending=true WHERE revoked_at IS NULL",
            "resume" => "UPDATE sso_sessions SET recovery_pending=false WHERE revoked_at IS NULL",
            "personal-ok" => {
                check(&db,"(SELECT count(*)=1 FROM audit_events WHERE action='security:reauth') AND EXISTS(SELECT FROM user_passkeys WHERE last_used_at IS NOT NULL) AND EXISTS(SELECT FROM sso_sessions WHERE revoked_at IS NULL AND reauthenticated_at IS NOT NULL AND mfa_verified_at IS NULL AND oidc_reauthenticated_at IS NULL) AND EXISTS(SELECT FROM client_sessions WHERE revoked_at IS NOT NULL)").await;
                db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,"INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",[owner.into(),secret.clone().into()])).await.unwrap();
                db.execute_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
                    [owner.into()],
                ))
                .await
                .unwrap();
                "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now()-interval '2 hours' WHERE revoked_at IS NULL"
            }
            "both" => {
                primary = state.monitor.count(Stage::Primary, Outcome::Success);
                denied = state.monitor.count(Stage::Mfa, Outcome::Rejected);
                "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE revoked_at IS NULL; CREATE TABLE before_attempt AS SELECT last_used_at,credential FROM user_passkeys"
            }
            "wrong-code" => {
                assert_eq!(
                    state.monitor.count(Stage::Primary, Outcome::Success),
                    primary + 1
                );
                assert_eq!(
                    state.monitor.count(Stage::Mfa, Outcome::Rejected),
                    denied + 1
                );
                check(&db,"EXISTS(SELECT FROM user_passkeys k JOIN before_attempt b USING(last_used_at,credential)) AND EXISTS(SELECT FROM user_mfa WHERE last_step=-1) AND EXISTS(SELECT FROM sso_sessions WHERE revoked_at IS NULL AND reauthenticated_at IS NULL)").await;
                "UPDATE sso_sessions SET oidc_reauthenticated_at=now() WHERE revoked_at IS NULL"
            }
            "otp" => {
                reply = security::totp(&secret, "key_owner")
                    .unwrap()
                    .generate_current()
                    .to_string();
                ""
            }
            "admin-ok" => {
                check(&db,"EXISTS(SELECT FROM apps WHERE code='reauth' AND status='active') AND EXISTS(SELECT FROM sso_sessions WHERE revoked_at IS NULL AND reauthenticated_at IS NOT NULL AND mfa_verified_at>now()-interval '1 minute' AND oidc_reauthenticated_at IS NULL) AND (SELECT count(*)=2 FROM audit_events WHERE action='security:reauth')").await;
                ""
            }
            "expiring-oidc" => {
                let age = state.config.sso.primary_auth_max_age_seconds - 2;
                db.execute_unprepared(&format!("CREATE TRIGGER slow_rotation BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.action='security:reauth') EXECUTE FUNCTION delay_reauth('2.1');
                    UPDATE sso_sessions SET reauthenticated_at=NULL,oidc_reauthenticated_at=now()-interval '{age} seconds' WHERE revoked_at IS NULL")).await.unwrap();
                ""
            }
            "pending" => {
                check(&db,"(SELECT last_value=3 FROM reached_rotation) AND (SELECT count(*)=2 FROM audit_events WHERE action='security:reauth') AND NOT EXISTS(SELECT FROM sso_sessions WHERE revoked_at IS NULL AND reauthenticated_at IS NOT NULL)").await;
                "DROP TRIGGER slow_rotation ON audit_events; UPDATE sso_sessions SET reauthenticated_at=NULL,mfa_verified_at=NULL,oidc_reauthenticated_at=NULL WHERE revoked_at IS NULL"
            }
            "fresh-mfa" => "UPDATE sso_sessions SET mfa_verified_at=now() WHERE revoked_at IS NULL",
            "remove" => {
                "CREATE TABLE removed_key AS TABLE user_passkeys; DELETE FROM user_passkeys"
            }
            "restore" => "INSERT INTO user_passkeys SELECT * FROM removed_key",
            "reset" => {
                let actor = database::management_actor(&db).await;
                user::reset_password(
                    &db,
                    &actor,
                    &state.config.password,
                    owner,
                    "DifferentPass123!",
                )
                .await
                .unwrap();
                check(&db,"NOT EXISTS(SELECT FROM user_passkeys) AND EXISTS(SELECT FROM apps WHERE code='reauth' AND status<>'active')").await;
                completed = true;
                ""
            }
            _ => panic!("unknown fixture step"),
        };
        if !sql.is_empty() {
            db.execute_unprepared(sql).await.unwrap();
        }
        reply.push('\n');
        replies.write_all(reply.as_bytes()).await.unwrap();
    }
    let status = child.wait().await.unwrap();
    task.abort();
    fixture.cleanup().await;
    assert!(status.success() && completed);
}

async fn check(db: &sea_orm::DatabaseConnection, condition: &str) {
    assert!(
        db.query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            format!("SELECT {condition} AS ok")
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<bool>("", "ok")
        .unwrap()
    );
}

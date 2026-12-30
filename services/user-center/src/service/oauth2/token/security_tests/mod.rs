use crate::{
    config::AppConfig,
    db::entity::{oauth_clients, refresh_tokens},
    service::accounts::{
        account::AccountService,
        contact::{ContactChannel, ContactVerificationService},
        password::PasswordIdentityService,
        verification,
    },
};
mod account_security;
mod account_sync;
mod consent;
mod enrollment;
mod grants;
mod identity;
mod notifications;
mod revocation;
mod sessions;
mod tenants;

const TEST_PRIVATE_KEY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/rsa-private.pem"
));
const TEST_PUBLIC_KEY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/rsa-public.pem"
));

mod database {
    use crate as user_center;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/database.rs"
    ));
}
// Run against a fresh, dedicated PostgreSQL 18 database with migrations applied.
use super::*;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Statement, TransactionTrait,
};
use uuid::Uuid;

use database::sql;

// Bind hand-built protocol fixtures to the same personal tenant as issued grants.
async fn bind_test_grants(db: &sea_orm::DatabaseConnection, user: Uuid, app: Uuid) {
    let ctx = crate::service::organizations::tenant_context::resolve(db, user, app, None)
        .await
        .unwrap()
        .expect("personal tenant");
    sql(
        db,
        "UPDATE authorization_requests SET tenant_id=$2 WHERE app_id=$1 AND tenant_id IS NULL",
        vec![app.into(), ctx.tenant_id.into()],
    )
    .await;
    for table in ["authorization_codes", "refresh_tokens"] {
        let statement = format!(
            "UPDATE {table} SET tenant_id=$3,tenant_version=$4,tenant_member_version=$5 WHERE user_id=$1 AND app_id=$2 AND tenant_id IS NULL"
        );
        sql(
            db,
            &statement,
            vec![
                user.into(),
                app.into(),
                ctx.tenant_id.into(),
                ctx.tenant_version.into(),
                ctx.tenant_member_version.into(),
            ],
        )
        .await;
    }
    // Direct SQL fixtures bypass token issuance: give pending refresh grants their
    // own RP session and snapshot the device for unconsumed authorization codes.
    sql(db, "INSERT INTO app_sessions(user_id,app_id,sso_session_id) SELECT DISTINCT r.user_id,r.app_id,r.session_id FROM refresh_tokens r WHERE r.user_id=$1 AND r.app_id=$2 AND r.session_id IS NOT NULL AND r.client_session_id IS NULL AND r.revoked_at IS NULL ON CONFLICT(user_id,app_id,sso_session_id) WHERE revoked_at IS NULL DO NOTHING", vec![user.into(),app.into()]).await;
    sql(db, "INSERT INTO client_sessions(app_session_id,client_id,tenant_id) SELECT DISTINCT a.id,r.client_id,r.tenant_id FROM refresh_tokens r JOIN app_sessions a ON a.user_id=r.user_id AND a.app_id=r.app_id AND a.sso_session_id=r.session_id AND a.revoked_at IS NULL WHERE r.user_id=$1 AND r.app_id=$2 AND r.client_session_id IS NULL AND r.revoked_at IS NULL ON CONFLICT(app_session_id,client_id,tenant_id) WHERE revoked_at IS NULL DO NOTHING", vec![user.into(),app.into()]).await;
    sql(db, "UPDATE refresh_tokens r SET client_session_id=c.id FROM app_sessions a JOIN client_sessions c ON c.app_session_id=a.id WHERE r.user_id=$1 AND r.app_id=$2 AND r.user_id=a.user_id AND r.app_id=a.app_id AND r.session_id=a.sso_session_id AND r.client_id=c.client_id AND r.tenant_id IS NOT DISTINCT FROM c.tenant_id AND r.client_session_id IS NULL AND r.revoked_at IS NULL AND a.revoked_at IS NULL AND c.revoked_at IS NULL", vec![user.into(),app.into()]).await;
    sql(db, "UPDATE authorization_codes k SET admission_session_id=a.id,admission_revoked=a.revoked_at IS NOT NULL,takeover_allowed=true FROM (SELECT DISTINCT ON (user_id,app_id,sso_session_id) id,user_id,app_id,sso_session_id,revoked_at FROM app_sessions ORDER BY user_id,app_id,sso_session_id,created_at DESC,id DESC) a WHERE k.user_id=$1 AND k.app_id=$2 AND k.user_id=a.user_id AND k.app_id=a.app_id AND k.session_id=a.sso_session_id AND k.consumed_at IS NULL AND k.admission_session_id IS NULL", vec![user.into(),app.into()]).await;
}

struct SecurityFixture {
    fixture: database::DatabaseFixture,
    guard: pero_db_seaorm::DatabaseGuard,
    state: AppState,
    user: Uuid,
    app: Uuid,
    client: Uuid,
    provider: Uuid,
}

impl SecurityFixture {
    async fn new() -> Self {
        let fixture = database::DatabaseFixture::new().await;
        let config: AppConfig = serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"test-only-database-key","min_connections":1,"max_connections":8},
        "redis":{"url":"redis://127.0.0.1:1","connect_timeout_secs":1,"command_timeout_secs":1},
        "sso":{"cookie_signing_secret":"test-only-cookie-signing-key-long-enough","session_idle_ttl_seconds":60},
        "oidc":{"issuer":"https://issuer.example.test"},
        "notification":{"bearer_token":"test-gateway-secret"},
        "password_reset":{"signing_key":"test-only-recovery-signing-key-long-enough"}
    })).unwrap();
        let (db, guard, state) = database::start(config).await;
        let (user, app, client, provider) = (
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
        );
        sql(
            &db,
            "INSERT INTO users(id,username) VALUES ($1,$2)",
            vec![user.into(), user.to_string().into()],
        )
        .await;
        sql(
            &db,
            "INSERT INTO apps(id,code,name) VALUES ($1,$2,'Test')",
            vec![app.into(), app.to_string().into()],
        )
        .await;
        sql(
            &db,
            "INSERT INTO user_app_access(user_id,app_id) VALUES ($1,$2)",
            vec![user.into(), app.into()],
        )
        .await;
        sql(&db,"INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce) VALUES ($1,$2,$3,'test-hash','confidential',ARRAY['https://client.example.test/callback'],ARRAY['openid']::text[],false)",vec![client.into(),app.into(),client.to_string().into()]).await;
        sql(&db,"INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES ($1,'local','Local','local','https://issuer.example.test')",vec![provider.into()]).await;
        let key_id = Uuid::now_v7();
        sql(&db,"INSERT INTO identity_provider_keys(id,provider_id,kid,public_key_pem,active) VALUES ($1,$2,'old',$3,true)",vec![key_id.into(),provider.into(),TEST_PUBLIC_KEY.into()]).await;
        crate::db::crypto_expr::update_signing_key_private_key(&db, TEST_PRIVATE_KEY, key_id)
            .await
            .unwrap();
        Self {
            fixture,
            guard,
            state,
            user,
            app,
            client,
            provider,
        }
    }
    async fn cleanup(self) {
        self.guard.shutdown().await;
        self.fixture.cleanup().await;
    }
}

fn refresh_form(client: Uuid, raw: &str) -> TokenRequest {
    TokenRequest {
        device_code: None,
        grant_type: "refresh_token".into(),
        code: None,
        redirect_uri: None,
        code_verifier: None,
        refresh_token: Some(raw.into()),
        scope: None,
        client_id: client.to_string(),
        client_secret: None,
    }
}

fn authorization_form(client: Uuid, code: String) -> TokenRequest {
    TokenRequest {
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some("https://client.example.test/callback".into()),
        refresh_token: None,
        ..refresh_form(client, "")
    }
}

fn verification_notice(nonce: &str) -> verification::VerificationCode {
    let code = "123456";
    verification::VerificationCode {
        code: code.into(),
        nonce: nonce.into(),
    }
}

fn use_test_redis(state: &mut AppState) {
    let config = &mut std::sync::Arc::make_mut(&mut state.config).redis;
    config.url = std::env::var("PERO_TEST_REDIS_URL")
        .unwrap()
        .parse()
        .unwrap();
    state.cache =
        std::sync::Arc::new(pero_cache_redis::RedisCacheStore::from_config(config).unwrap());
}

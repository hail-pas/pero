use sea_orm::{ConnectionTrait, Database, DatabaseConnection};
use user_center::{config::AppConfig, state::app::AppState};
use uuid::Uuid;

#[allow(dead_code)]
pub fn link_token(link: &url::Url) -> &str {
    assert!(link.query_pairs().all(|(key, _)| key == "entry"));
    link.fragment().unwrap().strip_prefix("token=").unwrap()
}

#[allow(dead_code)]
pub async fn sql(
    db: &impl ConnectionTrait,
    query: impl Into<String>,
    values: impl IntoIterator<Item = sea_orm::Value>,
) {
    db.execute_raw(sea_orm::Statement::from_sql_and_values(
        sea_orm::DbBackend::Postgres,
        query,
        values,
    ))
    .await
    .unwrap();
}

#[allow(dead_code)]
pub async fn row(
    db: &impl ConnectionTrait,
    query: impl Into<String>,
    values: impl IntoIterator<Item = sea_orm::Value>,
) -> sea_orm::QueryResult {
    db.query_one_raw(sea_orm::Statement::from_sql_and_values(
        sea_orm::DbBackend::Postgres,
        query,
        values,
    ))
    .await
    .unwrap()
    .expect("expected a fixture row")
}

/// Synchronize on the lock itself so concurrency tests need no timing assumptions.
#[allow(dead_code)]
pub async fn wait_for_lock(db: &DatabaseConnection, blocker: i32) -> i32 {
    use std::time::Duration;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(row) = db
                .query_one_raw(sea_orm::Statement::from_sql_and_values(
                    sea_orm::DbBackend::Postgres,
                    "SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) LIMIT 1",
                    [blocker.into()],
                ))
                .await
                .unwrap()
            {
                return row.try_get("", "pid").unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transaction waited for the expected database lock")
}

/// Every scenario owns a schema; concurrent runs never share providers or credentials.
pub struct DatabaseFixture {
    pub url: String,
    bootstrap: DatabaseConnection,
    schema: String,
}

impl DatabaseFixture {
    pub async fn new() -> Self {
        let mut url = url::Url::parse(
            &std::env::var("PERO_TEST_DATABASE_URL").expect("dedicated test database URL"),
        )
        .unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(
            url.path(),
            "/pero_security_test",
            "never run against application data"
        );
        let bootstrap = Database::connect(url.as_str()).await.unwrap();
        let schema = format!("test_{}", Uuid::now_v7().simple());
        bootstrap
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        url.query_pairs_mut()
            .append_pair("options", &format!("-csearch_path={schema},public"));
        Self {
            url: url.into(),
            bootstrap,
            schema,
        }
    }

    #[allow(dead_code)]
    pub async fn start(&self) -> (DatabaseConnection, pero_db_seaorm::DatabaseGuard, AppState) {
        let config = serde_json::from_value(serde_json::json!({
            "database": {"url":self.url, "encrypt_key":"test-only-key", "min_connections":1},
            "redis": {"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
            "sso": {"cookie_signing_secret":"test-only-signing-secret-long-enough"},
            "password_reset": {"signing_key":"test-only-reset-secret-long-enough"}
        }))
        .unwrap();
        start(config).await
    }

    #[allow(dead_code)]
    pub async fn migrate(&self, db: &DatabaseConnection) {
        user_center::db::migrate::migrate(db).await.unwrap();
    }

    pub async fn cleanup(self) {
        self.bootstrap
            .execute_unprepared(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .unwrap();
        self.bootstrap.close().await.unwrap();
    }
}

/// init_db applies and verifies the migrations before returning the pool.
#[allow(dead_code)]
pub async fn start(
    config: AppConfig,
) -> (DatabaseConnection, pero_db_seaorm::DatabaseGuard, AppState) {
    let (db, guard) = user_center::db::init::init_db(&config).await.unwrap();
    let cache = pero_cache_redis::RedisCacheStore::from_config(&config.redis).unwrap();
    let http =
        pero_http_client_reqwest::ReqwestHttpClient::from_config(&config.http_config).unwrap();
    let state = AppState::new(config, db.clone(), cache, http);
    (db, guard, state)
}

/// Use the random half of a v7 UUID as a distinct /64 for each browser fixture.
#[allow(dead_code)]
pub fn browser(state: &AppState, user: Uuid) -> axum::Router {
    use std::net::{Ipv6Addr, SocketAddr};
    let source = SocketAddr::from((Ipv6Addr::from(user.as_u128().rotate_left(64)), 0));
    user_center::router::build(state.clone())
        .layer(axum::Extension(axum::extract::ConnectInfo(source)))
}

#[allow(dead_code)]
pub async fn create_session(state: &AppState, user: Uuid) -> (String, Uuid) {
    state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap()
}

#[allow(dead_code)]
pub async fn account_session(
    state: &AppState,
    user: Uuid,
) -> user_center::state::session::SsoSession {
    let (raw, _) = create_session(state, user).await;
    state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap()
}

/// Real authenticated administrator for service-level mutation tests.
#[allow(dead_code)]
pub async fn management_actor(
    db: &DatabaseConnection,
) -> user_center::service::administration::permissions::Actor {
    let user = Uuid::now_v7();
    let id = Uuid::now_v7();
    for (query, values) in [
        (
            "INSERT INTO users(id,username) VALUES($1,$2)",
            vec![user.into(), user.to_string().into()],
        ),
        (
            "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
            vec![user.into()],
        ),
        (
            "INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)",
            vec![user.into()],
        ),
        (
            "INSERT INTO sso_sessions(id,user_id,token_hash,expires_at,mfa_required,mfa_verified_at,reauthenticated_at) VALUES($1,$2,$3,now()+interval '1 day',true,now(),now())",
            vec![id.into(), user.into(), id.to_string().into()],
        ),
    ] {
        sql(db, query, values).await;
    }
    user_center::service::administration::permissions::Actor {
        session: user_center::state::session::SsoSession {
            id,
            user_id: user,
            identity_id: None,
            created_at: time::OffsetDateTime::now_utc(),
            reauthenticated_at: Some(time::OffsetDateTime::now_utc()),
        },
        recent_auth: (&user_center::config::SsoConfig {
            session_idle_ttl_seconds: 3600,
            ..Default::default()
        })
            .into(),
    }
}

#[allow(dead_code)]
pub async fn management_context(
    db: &DatabaseConnection,
) -> user_center::web::dashboard::guard::AdminContext {
    use sea_orm::EntityTrait;
    let actor = management_actor(db).await;
    user_center::web::dashboard::guard::AdminContext {
        user: user_center::db::entity::users::Entity::find_by_id(actor.session.user_id)
            .one(db)
            .await
            .unwrap()
            .unwrap(),
        session: actor.session,
        access: user_center::service::administration::permissions::Access {
            super_admin: true,
            ..Default::default()
        },
    }
}

#[allow(dead_code)]
pub async fn client_session(
    db: &DatabaseConnection,
    user: Uuid,
    app: Uuid,
    client: Uuid,
    sso: Uuid,
    tenant: Option<Uuid>,
) -> Uuid {
    let parent: Uuid = row(
        db,
        "INSERT INTO app_sessions(user_id,app_id,sso_session_id) VALUES($1,$2,$3)
         ON CONFLICT(user_id,app_id,sso_session_id) WHERE revoked_at IS NULL
         DO UPDATE SET user_id=EXCLUDED.user_id RETURNING id",
        [user.into(), app.into(), sso.into()],
    )
    .await
    .try_get("", "id")
    .unwrap();
    row(
        db,
        "INSERT INTO client_sessions(app_session_id,client_id,tenant_id) VALUES($1,$2,$3)
         ON CONFLICT(app_session_id,client_id,tenant_id) WHERE revoked_at IS NULL
         DO UPDATE SET client_id=EXCLUDED.client_id RETURNING id",
        [parent.into(), client.into(), tenant.into()],
    )
    .await
    .try_get("", "id")
    .unwrap()
}

//! A populated 002 upgrade followed by a real diagnostic, revocation and reconciliation.
use super::*;
use sea_orm::{DatabaseConnection, TransactionTrait};
use user_center::{db::migrate::release_history, service::token_status::active_access};

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

// The production startup path always migrates before returning a connection.
// Construct the historical database only in the fixture's fresh, private schema.
pub(super) async fn previous_release(
    config: &AppConfig,
    version: usize,
) -> (DatabaseConnection, pero_db_seaorm::DatabaseGuard) {
    let (db, guard) = config
        .database
        .connect(|options, _| {
            options.max_connections(1).sqlx_logging(false);
        })
        .await
        .unwrap();
    let tx = db.begin().await.unwrap();
    tx.execute_unprepared("CREATE TABLE schema_migrations(version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())").await.unwrap();
    for (name, sql) in &MIGRATIONS[..version] {
        tx.execute_unprepared(sql).await.unwrap();
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO schema_migrations(version,checksum) VALUES($1,$2)",
            [(*name).into(), pero_utils::crypto::sha256_hex(sql).into()],
        ))
        .await
        .unwrap();
    }
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT set_config('app.encrypt_key',$1,false)",
        [config
            .database
            .extras
            .encrypt_key
            .expose_secret()
            .to_owned()
            .into()],
    ))
    .await
    .unwrap();
    tx.commit().await.unwrap();
    (db, guard)
}

const CALLBACK: &str = "https://client.example.test/callback";

async fn old_code(f: &Fixture, sid: Uuid, x: Uuid) -> String {
    let raw = pero_utils::crypto::generate_token();
    // Seed the 002 format without relying on the current authorization code model.
    f.sql(
        "INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,admission_session_id,
             tenant_id,tenant_version,tenant_member_version,redirect_uri,scopes,expires_at)
         SELECT $1,user_id,app_id,$2,sso_session_id,id,$3,7,3,$4,'{openid}',now()+interval '5 minutes'
         FROM app_sessions WHERE sso_session_id=$5 AND app_id=$6 AND revoked_at IS NULL",
        vec![
            pero_utils::crypto::sha256_hex(&raw).into(), f.client.into(), x.into(),
            CALLBACK.into(), sid.into(), f.app.into(),
        ],
    )
    .await;
    raw
}

async fn pending(f: &Fixture) -> Vec<(Uuid, time::OffsetDateTime)> {
    f.state.db.query_all_raw(Statement::from_string(DbBackend::Postgres,
        "SELECT id,expires_at FROM account_sync_deliveries WHERE delivered_at IS NULL
         UNION ALL SELECT id,expires_at FROM backchannel_logout_deliveries WHERE delivered_at IS NULL ORDER BY id"))
        .await.unwrap().iter().map(|r|(r.try_get("","id").unwrap(),r.try_get("","expires_at").unwrap())).collect()
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn from_002_through_diagnostic_revocation_and_release_gate() {
    let f = Fixture::build(Some(2)).await;
    // A populated fallback schema is not the service's migration target.
    f.sql(
        "SELECT set_config('search_path','pg_catalog,' || current_setting('search_path'),false)",
        vec![],
    )
    .await;
    assert!(release_history(&f.state.db).await.is_err());
    f.sql("RESET search_path", vec![]).await;
    let old = release_history(&f.state.db).await.unwrap();
    assert_eq!(old.applied.len(), 2);
    let x = Uuid::now_v7();
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_access='restricted' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenants(id,kind,name,auth_version) VALUES($1,'organization','Upgrade',7)",
        vec![x.into()],
    )
    .await;
    f.sql("INSERT INTO tenant_members(tenant_id,user_id,role,auth_version) VALUES($1,$2,'owner',3),($1,$3,'member',3)",vec![x.into(),f.user.into(),f.admin.into()]).await;
    f.sql(
        "INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES($1,$2)",
        vec![x.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$3),($2,$3)",
        vec![f.user.into(), f.admin.into(), f.app.into()],
    )
    .await;
    f.sql("UPDATE oauth_clients SET redirect_uris=array_append(redirect_uris,'https://issuer.example.test/oauth2/diagnostic/callback'),
        account_sync_enabled=true,account_sync_uri='https://rp.example.test/sync',backchannel_logout_uri='https://rp.example.test/logout' WHERE id=$1",vec![f.client.into()]).await;
    let key = user_center::db::helper::signing_key::find_active_signing_key(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    user_center::db::crypto_expr::update_signing_key_private_key(
        &f.state.db,
        include_str!("../../../../tests/fixtures/rsa-private.pem"),
        key.key.id,
    )
    .await
    .unwrap();
    let seed = async || {
        let (_, _, sid, cookie) = f.login(f.user).await;
        let rp = database::client_session(&f.state.db, f.user, f.app, f.client, sid, Some(x)).await;
        let refresh = pero_utils::crypto::generate_token();
        f.sql("INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,client_session_id,scopes,expires_at,tenant_id,tenant_version,tenant_member_version)
               VALUES($1,$2,$3,$4,$5,$6,'{openid}',now()+interval '1 hour',$7,7,3)",
              vec![pero_utils::crypto::sha256_hex(&refresh).into(),f.user.into(),f.app.into(),f.client.into(),sid.into(),rp.into(),x.into()]).await;
        let code = old_code(&f, sid, x).await;
        (sid, cookie, rp, refresh, code)
    };
    let (ended, ended_cookie, _, invalid_refresh, invalid_code) = seed().await;
    f.sql(
        "UPDATE sso_sessions SET revoked_at=now(), revoke_reason='logout' WHERE id=$1",
        vec![ended.into()],
    )
    .await;
    let (sid, cookie, rp, refresh, code) = seed().await;
    let saved_code = old_code(&f, sid, x).await;
    let issued = time::OffsetDateTime::now_utc().unix_timestamp();
    let access = pero_utils::oauth::jwt::sign_access_token_with_key(
        &pero_utils::oauth::jwt::AccessTokenParams {
            issued_at: issued,
            issuer: &f.state.config.oidc.issuer,
            user_id: &f.user.to_string(),
            client_identifier: &f.client.to_string(),
            scopes: "openid",
            client_version: 0,
            access_version: 0,
            tenant_id: Some(&x.to_string()),
            tenant_kind: Some("organization".into()),
            tenant_version: Some(7),
            tenant_member_version: Some(3),
            ttl_seconds: 3600,
            session_id: Some(&rp.to_string()),
            kid: Some("workflow-key"),
        },
        &jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
            "../../../../tests/fixtures/rsa-private.pem"
        ))
        .unwrap(),
    )
    .unwrap();
    let before = pending(&f).await;
    assert!(before.len() > 1);
    let expiry = async || {
        f.state.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT ARRAY[s.expires_at,r.expires_at,k.expires_at] AS deadlines FROM sso_sessions s
         JOIN refresh_tokens r ON r.session_id=s.id JOIN authorization_codes k ON k.session_id=s.id WHERE s.id=$1 AND k.code_hash=$2",
        [sid.into(),pero_utils::crypto::sha256_hex(&code).into()])).await.unwrap().unwrap().try_get::<Vec<time::OffsetDateTime>>("","deadlines").unwrap()
    };
    let deadlines = expiry().await;
    f.database.migrate(&f.state.db).await;
    f.database.migrate(&f.state.db).await;
    let new = release_history(&f.state.db).await.unwrap();
    assert_eq!(new.compiled, new.applied);
    assert!(new.applied.starts_with(&old.applied));
    assert_ne!(
        new.applied, old.applied,
        "002 cannot be a safe rollback target"
    );
    assert_eq!(before, pending(&f).await);
    assert_eq!(deadlines, expiry().await);
    assert!(
        f.state
            .session_service()
            .validate(&ended_cookie)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        active_access(&f.state, &access)
            .await
            .unwrap()
            .unwrap()
            .claims
            .exp,
        issued + 3600
    );
    let router = user_center::router::build(f.state.clone());
    let exchange = async |kind: &str, value: &str| {
        let client = f.client.to_string();
        let mut fields = vec![
            ("client_id", client.as_str()),
            ("client_secret", f.secret.as_str()),
            ("grant_type", kind),
        ];
        if kind == "refresh_token" {
            fields.push((kind, value));
        } else {
            fields.extend([("code", value), ("redirect_uri", CALLBACK)]);
        }
        call(&router, "", "/api/oauth2/token", Some(&fields))
            .await
            .1
    };
    assert_eq!(
        exchange("authorization_code", &invalid_code).await["error"],
        "invalid_grant"
    );
    assert_eq!(
        exchange("refresh_token", &invalid_refresh).await["error"],
        "invalid_grant"
    );
    assert!(exchange("authorization_code", &code).await["access_token"].is_string());
    let rotated = exchange("refresh_token", &refresh).await;
    let rotated = rotated["refresh_token"].as_str().unwrap();
    let personal = user_center::service::tenant_context::choices(&f.state.db, f.user, f.app)
        .await
        .unwrap()[0]
        .id;
    let personal_access = f
        .token_for_workspace(sid, &f.client.to_string(), Some(personal), "openid")
        .await;
    let (cookies, csrf) = f.admin_login().await;
    diagnostics::roundtrip(&f, &cookies, &csrf, Some(x)).await;
    assert!(active_access(&f.state, &access).await.unwrap().is_some());
    assert_eq!(before, pending(&f).await);
    for action in ["revoke", "grant"] {
        assert_eq!(
            call(
                &router,
                &cookies,
                &format!("/dashboard/tenants/{x}/apps/{}", f.app),
                Some(&[("csrf_token", &csrf), ("action", action)])
            )
            .await
            .0,
            200
        );
        assert!(active_access(&f.state, &access).await.unwrap().is_none());
        assert!(
            active_access(&f.state, &personal_access)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            f.state
                .session_service()
                .validate(&cookie)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            exchange("refresh_token", rotated).await["error"],
            "invalid_grant"
        );
        assert_eq!(
            exchange("authorization_code", &saved_code).await["error"],
            "invalid_grant"
        );
        let (_, view, _) = call(
            &router,
            &cookies,
            &format!("/dashboard/apps/{}/integration", f.app),
            None,
        )
        .await;
        let expected = x.to_string();
        assert_eq!(
            view["data"]["diagnostic_tenants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == expected),
            action == "grant"
        );
    }
    let after = pending(&f).await;
    assert!(before.iter().all(|e| after.contains(e)));
    let (_, events, _) = call(&router, &cookies, "/dashboard/notifications", None).await;
    assert_eq!(events["data"]["logout_rows"].as_array().unwrap().len(), 2);
    // Existing personal + organization snapshots, then two members per transition.
    assert_eq!(
        events["data"]["sync_rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["kind"] == "tenant.membership.changed")
            .count(),
        8
    );
    f.cleanup().await;
}

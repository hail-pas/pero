#[path = "support/database.rs"]
mod database;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use sea_orm::ConnectionTrait;
use tower::ServiceExt;
use uuid::Uuid;

async fn get(app: &Router, token: &str, path: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("accept", "application/json")
                .header("cookie", format!("pero_sso={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL and PERO_TEST_REDIS_URL"]
async fn navigation_and_dashboard_share_live_administrator_entitlement() {
    let fixture = database::DatabaseFixture::new().await;
    let (db, guard, mut state) = fixture.start().await;
    std::sync::Arc::make_mut(&mut state.config)
        .frontend
        .static_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../frontend").into();
    let app = user_center::router::build(state.clone());
    let (status, value) = get(&app, "", "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(value["data"]["layout"].is_null());

    let mut admin_token = String::new();
    for (username, role, allowed) in [
        ("super", Some("super_admin"), true),
        ("admin", Some("admin"), true),
        ("member", None, false),
    ] {
        let user = Uuid::now_v7();
        database::sql(
            &db,
            "INSERT INTO users(id,username) VALUES($1,$2)",
            vec![user.into(), username.into()],
        )
        .await;
        if let Some(role) = role {
            database::sql(
                &db,
                "INSERT INTO admin_roles(user_id,role) VALUES($1,$2)",
                vec![user.into(), role.into()],
            )
            .await;
        }
        let (token, session) = database::create_session(&state, user).await;
        database::sql(&db, "INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true)", vec![user.into()]).await;
        database::sql(
            &db,
            "UPDATE sso_sessions SET mfa_verified_at=now() WHERE id=$1",
            vec![session.into()],
        )
        .await;
        for path in ["/", "/account/profile", "/account/security"] {
            let (status, value) = get(&app, &token, path).await;
            assert_eq!(status, StatusCode::OK, "{username} {path}: {value}");
            assert_eq!(
                value["data"]["layout"]["can_access_dashboard"], allowed,
                "{username} {path}"
            );
        }
        let (status, value) = get(&app, &token, "/dashboard/apps").await;
        assert_eq!(
            status,
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        if allowed {
            assert_eq!(value["data"]["layout"]["can_access_dashboard"], true);
            // MFA remains mandatory for both administrator roles.
            database::sql(
                &db,
                "UPDATE user_mfa SET enabled=false WHERE user_id=$1",
                vec![user.into()],
            )
            .await;
            let (_, challenge) = get(&app, &token, "/dashboard/apps").await;
            assert_eq!(
                challenge["redirect"],
                "/account/security?redirect=%2Fdashboard%2Fapps"
            );
            database::sql(
                &db,
                "UPDATE user_mfa SET enabled=true WHERE user_id=$1",
                vec![user.into()],
            )
            .await;
        }
        if username == "admin" {
            admin_token = token;
        } else if username == "member" {
            let (status, summary) = get(&app, &token, "/account/messages/summary").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(summary["data"]["unread_count"], 0);
        }
    }

    // An already-open browser session must use the current role, not a token snapshot.
    db.execute_unprepared(
        "DELETE FROM admin_roles WHERE user_id=(SELECT id FROM users WHERE username='admin')",
    )
    .await
    .unwrap();
    for path in ["/", "/account/profile"] {
        let (status, value) = get(&app, &admin_token, path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["data"]["layout"]["can_access_dashboard"], false);
    }
    assert_eq!(
        get(&app, &admin_token, "/dashboard/apps").await.0,
        StatusCode::FORBIDDEN
    );

    // Failed permission lookup is an unavailable service, never an ordinary-user result.
    // Shadow the fallback public schema with a broken relation in this test schema.
    // RENAME or DROP alone can resolve to public.admin_roles through search_path.
    db.execute_unprepared(
        "DROP TABLE admin_roles CASCADE;
         CREATE FUNCTION test_admin_role_unavailable() RETURNS text LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'administrative role store unavailable'; END $$;
         CREATE VIEW admin_roles AS
         SELECT id AS user_id, test_admin_role_unavailable() AS role FROM users",
    )
    .await
    .unwrap();
    for path in ["/", "/account/profile", "/dashboard/apps"] {
        assert_eq!(
            get(&app, &admin_token, path).await.0,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
    }
    guard.shutdown().await;
    // A document request only serves index.html. The follow-up data request
    // must still validate the same cookie, even for a previously active user.
    let html = app
        .clone()
        .oneshot(
            Request::get("/dashboard/apps")
                .header("accept", "text/html")
                .header("cookie", format!("pero_sso={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html.status(), StatusCode::OK);
    assert_eq!(html.headers()["cache-control"], "no-store");
    assert_eq!(html.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        get(&app, &admin_token, "/dashboard/apps").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    fixture.cleanup().await;
}

use super::*;
use user_center::{db::helper::auth_code, service::organizations::tenant_context};

const CALLBACK: &str = "https://client.example.test/callback";
const DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";

async fn code(f: &Fixture, sid: Uuid, client: Uuid, app: Uuid, tenant: Uuid) -> String {
    let raw = pero_utils::crypto::generate_token();
    let context = tenant_context::active(&f.state.db, f.user, app, tenant)
        .await
        .unwrap()
        .unwrap();
    auth_code::create(
        &f.state.db,
        auth_code::CreateParams {
            code_hash: pero_utils::crypto::sha256_hex(&raw),
            request: None,
            user_id: f.user,
            app_id: app,
            tenant: Some(context),
            client_id: client,
            session_id: sid,
            redirect_uri: CALLBACK.into(),
            scopes: vec!["openid".into()],
            nonce: None,
            code_challenge: None,
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::minutes(5),
            takeover_allowed: false,
        },
    )
    .await
    .unwrap();
    raw
}

async fn count(f: &Fixture, table: &str) -> i64 {
    f.row(format!("SELECT count(*) AS n FROM {table}"), [])
        .await
        .try_get("", "n")
        .unwrap()
}

async fn approve_device(router: &Router, cookies: &str, csrf: &str, x: Uuid) -> String {
    let start = post_form(
        router,
        "",
        "/api/oauth2/device_authorization",
        &[("client_id", "console")],
    )
    .await;
    let page = post_form(
        router,
        cookies,
        "/device",
        &[
            ("action", "lookup"),
            ("csrf_token", csrf),
            ("user_code", start["user_code"].as_str().unwrap()),
        ],
    )
    .await;
    let approved = post_form(
        router,
        cookies,
        "/device",
        &[
            ("action", "allow"),
            ("csrf_token", csrf),
            ("token", page["data"]["preview"]["token"].as_str().unwrap()),
            ("tenant_id", &x.to_string()),
        ],
    )
    .await;
    assert_eq!(approved["data"]["result"], "allow");
    start["device_code"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn admission_isolated_across_spaces_clients_and_policy_changes() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, csrf) = f.admin_login().await;
    let (cookies, user_csrf, sid, raw) = f.login(f.user).await;
    let [x, y, b, second, other, past, automatic] = std::array::from_fn(|_| Uuid::now_v7());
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
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'b','Other')",
        vec![b.into()],
    )
    .await;
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_access='restricted',
         organization_auto_access=true,max_sessions=0",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO users(id,username) VALUES($1,'past'),($2,'automatic')",
        vec![past.into(), automatic.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','X'),($2,'organization','Y')",
        vec![x.into(), y.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES
         ($1,$3,'owner'),($2,$3,'owner'),($1,$4,'member'),($1,$5,'member'),($2,$6,'owner')",
        vec![
            x.into(),
            y.into(),
            f.user.into(),
            past.into(),
            automatic.into(),
            f.admin.into(),
        ],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2),($1,$3),($4,$2)",
        vec![f.user.into(), f.app.into(), b.into(), past.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,admission_origin,direct_source,organization_activated)
         VALUES($1,$2,'organization',NULL,true)",
        vec![automatic.into(), f.app.into()],
    )
    .await;
    for (id, app) in [(second, f.app), (other, b)] {
        f.sql(
            "INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce)
             SELECT $1,$2,$3,secret_hash,type,redirect_uris,scopes,require_pkce FROM oauth_clients WHERE id=$4",
            vec![id.into(), app.into(), id.to_string().into(), f.client.into()],
        )
        .await;
    }
    f.sql(
        "UPDATE oauth_clients SET account_sync_enabled=true,account_sync_uri='https://rp.example.test/sync',
         backchannel_logout_uri='https://rp.example.test/logout'",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types)
         VALUES($1,'console','public','{}',ARRAY[$2::text,'refresh_token']::text[])",
        vec![f.app.into(), DEVICE.into()],
    )
    .await;
    let personal = tenant_context::resolve(&f.state.db, f.user, f.app, None)
        .await
        .unwrap()
        .unwrap()
        .tenant_id;
    let change = async |tenant: Uuid, app: Uuid, action: &str| {
        call(
            &router,
            &admin,
            &format!("/dashboard/tenants/{tenant}/apps/{app}"),
            Some(&[("csrf_token", &csrf), ("action", action)]),
        )
        .await
        .0
    };
    let exchange = async |client: Uuid, grant: &str, value: &str| {
        let id = client.to_string();
        let mut fields = vec![
            ("client_id", id.as_str()),
            ("client_secret", f.secret.as_str()),
            ("grant_type", grant),
        ];
        if grant == "authorization_code" {
            fields.extend([("code", value), ("redirect_uri", CALLBACK)]);
        } else {
            fields.push(("refresh_token", value));
        }
        post_form(&router, "", "/api/oauth2/token", &fields).await
    };
    let active = async |client: Uuid, token: &str| {
        let (status, data, _) = call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &client.to_string()),
                ("client_secret", &f.secret),
                ("token", token),
            ]),
        )
        .await;
        assert_eq!(status, 200);
        data["active"].as_bool().unwrap()
    };
    let projection = async |client: Uuid, user: Uuid| {
        let (status, data, _) = call(
            &router,
            "",
            "/api/tenants/membership/sync",
            Some(&[
                ("client_id", &client.to_string()),
                ("client_secret", &f.secret),
                ("sub", &user.to_string()),
                ("tenant_id", &x.to_string()),
            ]),
        )
        .await;
        assert_eq!(status, 200);
        data
    };
    let userinfo = async |token: &str| {
        router
            .clone()
            .oneshot(
                Request::get("/api/oauth2/userinfo")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    };
    let issue = async |client: Uuid, app: Uuid, tenant: Uuid| {
        let raw = code(&f, sid, client, app, tenant).await;
        let data = exchange(client, "authorization_code", &raw).await;
        assert!(data["access_token"].is_string(), "{}", data["error"]);
        (
            data["access_token"].as_str().unwrap().to_owned(),
            data["refresh_token"].as_str().unwrap().to_owned(),
            raw,
        )
    };
    assert_eq!(change(x, b, "grant").await, 200);
    assert_eq!(change(y, f.app, "grant").await, 200);
    let xb = issue(other, b, x).await;
    let ya = issue(f.client, f.app, y).await;
    let pa = issue(f.client, f.app, personal).await;
    assert_eq!(change(x, f.app, "grant").await, 200);
    assert!(active(other, &xb.0).await);
    let xa = issue(f.client, f.app, x).await;
    let xa2 = issue(second, f.app, x).await;
    assert_eq!(userinfo(&xa.0).await, 200);
    assert_eq!(projection(f.client, f.user).await["tenant_version"], 1);
    let unused = code(&f, sid, f.client, f.app, x).await;
    let device = approve_device(&router, &cookies, &user_csrf, x).await;
    let detail = format!("/dashboard/tenants/{x}");
    let page = get_json(&router, &admin, &detail).await;
    let impact = page["data"]["apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.app.to_string())
        .unwrap();
    assert_eq!(impact["sessions"], 2);
    assert_eq!(impact["clients"], 3);
    // A second device has only X/A. A pending personal code on it cannot
    // silently revive the device after its last client session is retired.
    let (_, _, single, _) = f.login(f.user).await;
    database::client_session(&f.state.db, f.user, f.app, f.client, single, Some(x)).await;
    let pending = code(&f, single, f.client, f.app, personal).await;
    assert_eq!(
        call(
            &router,
            &cookies,
            &format!("/account/tenants/{x}/members/{past}"),
            Some(&[("csrf_token", &user_csrf), ("action", "remove")]),
        )
        .await
        .0,
        200
    );
    f.sql("DELETE FROM account_sync_deliveries", vec![]).await;
    f.sql(
        "ALTER TABLE account_sync_deliveries ADD CONSTRAINT fail_sync CHECK(false) NOT VALID",
        vec![],
    )
    .await;
    assert_eq!(change(x, f.app, "revoke").await, 503);
    assert!(active(f.client, &xa.0).await);
    assert_eq!(count(&f, "backchannel_logout_deliveries").await, 0);
    f.sql(
        "ALTER TABLE account_sync_deliveries DROP CONSTRAINT fail_sync",
        vec![],
    )
    .await;
    let (race, first, retry) = tokio::join!(
        exchange(f.client, "refresh_token", &xa.1),
        change(x, f.app, "revoke"),
        change(x, f.app, "revoke"),
    );
    assert_eq!((first, retry), (StatusCode::OK, StatusCode::OK));
    if let Some(rotated) = race["refresh_token"].as_str() {
        assert!(!active(f.client, rotated).await);
    } else {
        assert_eq!(race["error"], "invalid_grant");
    }
    assert_eq!(count(&f, "backchannel_logout_deliveries").await, 3);
    assert_eq!(
        exchange(f.client, "authorization_code", &pending).await["error"],
        "invalid_grant"
    );
    assert!(active(f.client, &pa.0).await);
    assert_eq!(count(&f, "account_sync_deliveries").await, 8);
    for client in [f.client, second] {
        let events = f.state.db.query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT user_id FROM account_sync_deliveries WHERE client_id=$1 AND
             ((tenant_id=$2 AND kind='tenant.membership.changed') OR (user_id=$3 AND kind='sync.requested'))",
            [client.into(), x.into(), automatic.into()],
        )).await.unwrap();
        let mut ids: Vec<Uuid> = events
            .iter()
            .map(|r| r.try_get("", "user_id").unwrap())
            .collect();
        ids.sort();
        let mut expected = [automatic, automatic, f.user, past];
        expected.sort();
        assert_eq!(ids, expected);
    }
    for (client, tokens) in [(f.client, &xa), (second, &xa2)] {
        assert!(!active(client, &tokens.0).await);
        assert!(!active(client, &tokens.1).await);
    }
    assert_eq!(projection(second, past).await["active"], false);
    assert_eq!(projection(second, automatic).await["app_allowed"], false);
    assert_eq!(projection(second, f.user).await["tenant_version"], 2);
    assert_eq!(projection(other, f.user).await["tenant_version"], 1);
    assert_eq!(userinfo(&xa.0).await, 401);
    let request = format!("/account/tenants/{x}/applications/{}", f.app);
    assert_eq!(
        call(
            &router,
            &cookies,
            &request,
            Some(&[("csrf_token", &user_csrf), ("action", "request")]),
        )
        .await
        .0,
        200
    );
    let page = get_json(&router, &admin, &detail).await;
    let id = page["data"]["apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == f.app.to_string())
        .unwrap()["request_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        call(
            &router,
            &admin,
            &format!("{detail}/applications/{}", f.app),
            Some(&[
                ("csrf_token", &csrf),
                ("action", "approve"),
                ("request_id", id)
            ]),
        )
        .await
        .0,
        200
    );
    assert_eq!(change(x, f.app, "grant").await, 200);
    assert_eq!(count(&f, "account_sync_deliveries").await, 16);
    let fresh = issue(f.client, f.app, x).await;
    assert_eq!(userinfo(&xa.0).await, 401);
    assert_eq!(userinfo(&fresh.0).await, 200);
    assert_eq!(projection(f.client, f.user).await["tenant_version"], 3);
    assert_eq!(projection(f.client, automatic).await["active"], true);
    assert_eq!(projection(second, past).await["active"], false);
    for old in [&unused, &xa.2] {
        assert_eq!(
            exchange(f.client, "authorization_code", old).await["error"],
            "invalid_grant"
        );
    }
    f.sql(
        "UPDATE device_authorizations SET next_poll_at=now()",
        vec![],
    )
    .await;
    assert_eq!(
        post_form(
            &router,
            "",
            "/api/oauth2/token",
            &[
                ("client_id", "console"),
                ("grant_type", DEVICE),
                ("device_code", &device)
            ]
        )
        .await["error"],
        "access_denied"
    );
    assert_eq!(
        exchange(f.client, "refresh_token", &xa.1).await["error"],
        "invalid_grant"
    );
    for old in [&xa.0, &xa.1] {
        assert!(!active(f.client, old).await);
        assert_eq!(
            call(
                &router,
                "",
                "/api/oauth2/revoke",
                Some(&[
                    ("client_id", &f.client.to_string()),
                    ("client_secret", &f.secret),
                    ("token", old)
                ]),
            )
            .await
            .0,
            200
        );
    }
    assert!(active(f.client, &fresh.0).await);
    for (client, tokens) in [(other, &xb), (f.client, &ya), (f.client, &pa)] {
        assert!(active(client, &tokens.0).await);
        assert!(exchange(client, "refresh_token", &tokens.1).await["access_token"].is_string());
    }
    assert_eq!(
        call(
            &router,
            &admin,
            &format!("/account/tenants/{y}/members/{}", f.user),
            Some(&[("csrf_token", &csrf), ("action", "remove")]),
        )
        .await
        .0,
        200
    );
    assert!(!active(f.client, &ya.0).await);
    assert!(active(f.client, &fresh.0).await);
    assert_eq!(
        call(
            &router,
            &admin,
            &format!("{detail}/status"),
            Some(&[("csrf_token", &csrf), ("status", "disabled")])
        )
        .await
        .0,
        200
    );
    assert!(!active(other, &xb.0).await);
    assert!(!active(f.client, &fresh.0).await);
    assert!(active(f.client, &pa.0).await);
    f.sql("DELETE FROM account_sync_deliveries", vec![]).await;
    assert_eq!(
        call(
            &router,
            &admin,
            &format!("/dashboard/apps/{}/edit", f.app),
            Some(&[
                ("csrf_token", &csrf),
                ("code", "workflow-app"),
                ("name", "Before"),
                ("description", ""),
                ("homepage_url", ""),
                ("logo_url", ""),
                ("tenant_mode", "both"),
                ("organization_access", "open"),
                ("organization_auto_access", "true"),
                ("max_sessions", "1"),
                ("portal_revision", "0"),
            ]),
        )
        .await
        .0,
        200
    );
    assert!(!active(f.client, &pa.0).await);
    assert_eq!(count(&f, "tenant_app_grants").await, 1);
    assert_eq!(
        count(&f, "account_sync_deliveries WHERE kind='sync.requested'").await,
        6
    );
    assert_eq!(
        count(
            &f,
            "account_sync_deliveries WHERE kind='tenant.membership.changed'"
        )
        .await,
        2 * count(&f, &format!("tenant_app_history WHERE app_id='{}'", f.app)).await
    );
    assert!(
        f.state
            .session_service()
            .validate(&raw)
            .await
            .unwrap()
            .is_some()
    );
    f.cleanup().await;
}

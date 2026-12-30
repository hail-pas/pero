use super::*;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn scheduled_portal_reads_observe_database_time_without_touching_idle_sessions() {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    let f = Fixture::new().await;
    let router = f.router();
    let (cookies, csrf, sid, _) = f.login(f.user).await;
    let refresh = |path: &str| {
        let request = Request::get(path)
            .header("accept", "application/json")
            .header("cookie", cookies.as_str())
            .header("X-Pero-Portal-Refresh", "1")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request);
        async move {
            let response = response.await.unwrap();
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&body).unwrap()
        }
    };
    let times = || async {
        let row = f
            .row(
                "SELECT last_seen_at,statement_timestamp() AS db_now FROM sso_sessions WHERE id=$1",
                [sid.into()],
            )
            .await;
        (
            row.try_get::<OffsetDateTime>("", "last_seen_at").unwrap(),
            row.try_get::<OffsetDateTime>("", "db_now").unwrap(),
        )
    };
    let age = "UPDATE sso_sessions SET last_seen_at=now()-interval '2 minutes' WHERE id=$1";
    f.sql(age, vec![sid.into()]).await;
    let empty = "/account/applications?q=absent";
    let detail = format!("{empty}&app={}", f.app);
    for path in [empty, detail.as_str()] {
        let (seen, before) = times().await;
        let page = refresh(path).await;
        let (after_seen, after) = times().await;
        assert_eq!(seen, after_seen);
        let data = &page["data"];
        assert_eq!(data["rows"], json!([]));
        let observed =
            OffsetDateTime::parse(data["observed_at"].as_str().unwrap(), &Rfc3339).unwrap();
        assert!((before..=after).contains(&observed));
        if path == detail {
            assert_eq!(data["selected_app"]["id"], f.app.to_string());
        }
    }
    let (seen, _) = times().await;
    assert_eq!(call(&router, &cookies, empty, None).await.0, StatusCode::OK);
    assert!(times().await.0 > seen);
    f.sql(age, vec![sid.into()]).await;
    let (seen, _) = times().await;
    let requests = refresh("/account/requests").await;
    assert!(requests["data"]["progress"].is_object());
    assert!(times().await.0 > seen);

    let submit = format!("/account/applications/{}", f.app);
    let form = [("csrf_token", csrf.as_str()), ("action", "join")];
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id,status)
         VALUES(uuidv7(),$1,$2,'closed')",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let page = refresh(&detail).await;
    let selected = &page["data"]["selected_app"];
    assert_eq!(selected["self_service_open"], false);
    let retry =
        OffsetDateTime::parse(selected["request_retry_at"].as_str().unwrap(), &Rfc3339).unwrap();
    let now = times().await.1;
    assert!(retry > now && retry <= now + time::Duration::seconds(10));
    assert_eq!(
        call(&router, &cookies, &submit, Some(&form)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    f.sql(
        "UPDATE application_access_requests SET updated_at=now()-interval '10 seconds'",
        vec![],
    )
    .await;
    let page = refresh(&detail).await;
    let selected = &page["data"]["selected_app"];
    assert_eq!(selected["self_service_open"], true);
    assert!(selected["request_retry_at"].is_null());
    assert_eq!(
        call(&router, &cookies, &submit, Some(&form)).await.0,
        StatusCode::OK
    );

    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '10 days' WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    let (seen, _) = times().await;
    let expired = refresh(&detail).await;
    let redirect = expired["redirect"].as_str().unwrap();
    let (login, query) = redirect.split_once('?').unwrap();
    assert_eq!(login, "/account/login");
    assert!(
        url::form_urlencoded::parse(query.as_bytes())
            .any(|(key, value)| key == "redirect" && value == detail.as_str())
    );
    assert_eq!(times().await.0, seen);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn concurrent_settings_and_disabled_grant_cleanup() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, proof) = f.admin_login().await;
    let settings = format!("/dashboard/apps/{}/portal", f.app);
    let invalid_notice = [
        ("csrf_token", proof.as_str()),
        ("revision", "0"),
        ("notice", "Maintenance"),
        ("notice_from", "2030-01-01T00:00:00.0000001Z"),
        ("notice_until", "2030-01-01T00:00:00.0000002Z"),
    ];
    assert_eq!(
        post_form(&router, &admin, &settings, &invalid_notice).await["error"],
        "portal_notice_invalid"
    );
    for revision in ["0", "1"] {
        let form = [
            ("csrf_token", proof.as_str()),
            ("revision", revision),
            ("notice", ""),
            ("notice_from", ""),
            ("notice_until", ""),
        ];
        let (left, right) = tokio::join!(
            call(&router, &admin, &settings, Some(&form)),
            call(&router, &admin, &settings, Some(&form))
        );
        let mut statuses = [left.0, right.0];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    }
    let (cookies, csrf, _, _) = f.login(f.user).await;
    f.sql("INSERT INTO user_app_access(user_id,app_id,status,direct_source) VALUES($1,$2,'disabled',NULL)",vec![f.user.into(),f.app.into()]).await;
    for (path, action) in [
        (format!("/account/applications/{}", f.app), "leave"),
        ("/account/close".to_owned(), "close"),
    ] {
        // A removed workspace is represented by a surviving row with a NULL tenant.
        f.sql(
            "WITH preference AS (
               INSERT INTO user_portal_apps(user_id,app_id,favorited_at,last_opened_at) VALUES($1,$2,now(),now())
             )
             INSERT INTO user_portal_spaces(user_id,app_id) VALUES($1,$2)",
            vec![f.user.into(), f.app.into()],
        )
        .await;
        let (status, result, _) = call(
            &router,
            &cookies,
            &path,
            Some(&[
                ("csrf_token", &csrf),
                if action == "close" {
                    ("confirmation", "workflow_user")
                } else {
                    ("action", action)
                },
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        if action == "close" {
            assert_eq!(result["redirect"], "/account/login?closed=1");
        }
        assert!(
            f.state
                .db
                .query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT 1 FROM user_portal_spaces WHERE user_id=$1
                     UNION ALL SELECT 1 FROM user_portal_apps WHERE user_id=$1",
                    [f.user.into()]
                ))
                .await
                .unwrap()
                .is_none()
        );
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn portal_scope_redaction_and_independent_history() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, proof) = f.admin_login().await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let path = format!("/account/applications/{}", f.app);
    let open = format!("{path}/open");
    let pref = format!("{path}/preferences");
    let settings = format!("/dashboard/apps/{}/portal", f.app);
    let post = [("csrf_token", csrf.as_str())];
    let other = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'another-portal','Another')",
        vec![other.into()],
    )
    .await;
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://portal.example.org/login' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    let id = f.client.to_string();
    let bind = [
        ("csrf_token", proof.as_str()),
        ("revision", "0"),
        ("launch_client_id", id.as_str()),
        ("notice", ""),
        ("notice_from", ""),
        ("notice_until", ""),
    ];
    assert_eq!(
        call(
            &router,
            &admin,
            &format!("/dashboard/apps/{other}/portal"),
            Some(&bind)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    f.sql("INSERT INTO admin_app_permissions(user_id,app_id,permission) VALUES($1,$2,'apps.read'),($1,$2,'apps.manage')",vec![f.admin.into(),f.app.into()]).await;
    assert_eq!(
        call(&router, &admin, "/dashboard/portal/categories", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&router, &admin, &settings, Some(&bind)).await.0,
        StatusCode::FORBIDDEN
    );
    let page = get_json(&router, &admin, &settings).await;
    assert!(page["data"]["settings"].get("clients").is_none());
    let update = [
        ("csrf_token", proof.as_str()),
        ("revision", "0"),
        ("notice", "scheduled"),
        ("notice_from", "2098-01-01T00:00:00Z"),
        ("notice_until", "2099-01-01T00:00:00Z"),
    ];
    assert_eq!(
        call(&router, &admin, &settings, Some(&update)).await.0,
        StatusCode::OK
    );
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "UPDATE apps SET homepage_url='https://portal.example.org/?code=private-value' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let detail = format!("/account/applications?app={}", f.app);
    for path in ["/account/applications", detail.as_str()] {
        let (status, page, _) = call(&router, &cookies, path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!page.to_string().contains("private-value"));
        assert!(page["data"]["selected_app"]["entry_host"].is_null());
    }
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::CONFLICT
    );
    f.sql(
        "UPDATE apps SET homepage_url='https://portal.example.org/首页?ref=门户' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    f.sql(
        "ALTER TABLE user_portal_apps ADD CONSTRAINT denied_history CHECK(last_opened_at IS NULL)",
        vec![],
    )
    .await;
    assert_eq!(
        post_form(&router, &cookies, &open, &post).await["redirect"],
        "https://portal.example.org/%E9%A6%96%E9%A1%B5?ref=%E9%97%A8%E6%88%B7"
    );
    let page = get_json(&router, &cookies, &detail).await;
    assert_eq!(page["data"]["selected_app"]["notice"], Value::Null);
    assert_eq!(
        page["data"]["selected_app"]["entry_host"],
        "portal.example.org"
    );
    assert!(!page.to_string().contains("portal.example.org/"));
    // A delegated client editor must not redirect portal tenant IDs to a new destination.
    f.sql(
        "INSERT INTO admin_app_permissions(user_id,app_id,permission)
         VALUES ($1,$2,'clients.read'),($1,$2,'clients.manage')",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    f.sql(
        "UPDATE app_portal_settings SET launch_client_id=$1 WHERE app_id=$2",
        vec![f.client.into(), f.app.into()],
    )
    .await;
    let edit = format!("/dashboard/clients/{}/edit", f.client);
    for (uri, status) in [
        ("https://other.example.org/login", StatusCode::FORBIDDEN),
        ("https://portal.example.org/login", StatusCode::OK),
    ] {
        let form = [
            ("csrf_token", proof.as_str()),
            ("client_type", "confidential"),
            ("name", "Updated"),
            ("login_uri", uri),
            ("redirect_uris", "https://client.example.test/callback"),
            ("post_logout_redirect_uris", ""),
            ("scopes", "openid"),
            ("grant_types", "authorization_code"),
            ("require_pkce", "false"),
            ("access_token_ttl", "7200"),
            ("refresh_token_ttl", "2592000"),
            ("id_token_ttl", "7200"),
        ];
        assert_eq!(call(&router, &admin, &edit, Some(&form)).await.0, status);
    }
    f.sql(
        "UPDATE user_app_access SET status='disabled' WHERE user_id=$1",
        vec![f.user.into()],
    )
    .await;
    let page = get_json(&router, &cookies, &detail).await;
    assert_eq!(page["data"]["selected_app"]["status"], "disabled");
    assert!(!page.to_string().contains("portal.example.org"));
    assert_eq!(
        call(
            &router,
            &cookies,
            &pref,
            Some(&[("csrf_token", &csrf), ("action", "favorite")])
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::NOT_FOUND
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn app_forms_assign_categories_atomically() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, csrf) = f.admin_login().await;
    let (enabled, disabled) = (Uuid::now_v7(), Uuid::now_v7());
    f.sql(
        "INSERT INTO portal_categories(id,name,enabled) VALUES($1,'Tools',true),($2,'Old',false)",
        vec![enabled.into(), disabled.into()],
    )
    .await;
    let (enabled, disabled) = (enabled.to_string(), disabled.to_string());
    let new = "/dashboard/apps/new";
    let page = get_json(&router, &admin, new).await;
    let options = page["data"]["categories"].as_array().unwrap();
    assert_eq!(options.len(), 1);
    assert_eq!(options[0]["id"], enabled);
    let form = |category, revision| {
        [
            ("csrf_token", csrf.as_str()),
            ("code", "test-category"),
            ("name", "App"),
            ("description", ""),
            ("homepage_url", ""),
            ("logo_url", ""),
            ("category_id", category),
            ("portal_revision", revision),
            ("tenant_mode", "personal"),
            ("organization_access", "open"),
            ("organization_auto_access", "false"),
            ("max_sessions", "1"),
        ]
    };
    // Retrying with the same code proves a rejected category rolled back creation.
    for (id, expected) in [
        (&disabled, StatusCode::CONFLICT),
        (&enabled, StatusCode::OK),
    ] {
        assert_eq!(
            call(&router, &admin, new, Some(&form(id, "0"))).await.0,
            expected
        );
    }
    let list = get_json(&router, &admin, "/dashboard/apps?q=test-category").await;
    let row = &list["data"]["apps"][0];
    assert_eq!(row["category"], "Tools");
    let id = Uuid::parse_str(row["id"].as_str().unwrap()).unwrap();
    f.sql(
        "UPDATE apps SET homepage_url='https://old.example.org/?token=private-query-value' WHERE id=$1",
        vec![id.into()],
    )
    .await;
    let list = get_json(&router, &admin, "/dashboard/apps?q=test-category").await;
    assert!(list["data"]["apps"][0]["homepage_url"].is_null());
    f.sql(
        "UPDATE app_portal_settings SET notice='Planned', notice_from=now(),
         notice_until=now()+interval '1 hour' WHERE app_id=$1",
        vec![id.into()],
    )
    .await;
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    f.sql(
        "INSERT INTO admin_app_permissions(user_id,app_id,permission)
           VALUES($1,$2,'apps.read'),($1,$2,'apps.manage')",
        vec![f.admin.into(), id.into()],
    )
    .await;
    let edit = format!("/dashboard/apps/{id}/edit");
    let page = get_json(&router, &admin, &edit).await;
    assert_eq!(page["data"]["form"]["category_id"], enabled);
    assert_eq!(page["data"]["form"]["portal_revision"], 1);
    for (revision, expected) in [("0", StatusCode::CONFLICT), ("1", StatusCode::OK)] {
        assert_eq!(
            call(&router, &admin, &edit, Some(&form("", revision)))
                .await
                .0,
            expected
        );
    }
    let page = get_json(&router, &admin, &format!("/dashboard/apps/{id}/portal")).await;
    let saved = &page["data"]["settings"];
    assert!(saved.get("category_id").is_none());
    assert!(get_json(&router, &admin, &edit).await["data"]["form"]["category_id"].is_null());
    assert_eq!(saved["revision"], 2);
    assert_eq!(saved["notice"], "Planned");
    let audit = f
        .row(
            "SELECT details FROM audit_events WHERE target=$1 AND outcome='success'",
            [edit.into()],
        )
        .await
        .try_get::<Value>("", "details")
        .unwrap();
    assert_eq!(audit["homepage_url"]["before"], "https://old.example.org/");
    assert!(!audit.to_string().contains("private-query-value"));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn disabled_category_survives_notice_edits_until_explicitly_cleared() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, csrf) = f.admin_login().await;
    let (cookies, _, _, _) = f.login(f.user).await;
    let category = Uuid::now_v7();
    f.sql(
        "INSERT INTO portal_categories(id,name,enabled) VALUES($1,'Tools',false),(uuidv7(),'News',true)",
        vec![category.into()],
    )
    .await;
    f.sql(
        "INSERT INTO app_portal_settings(app_id,category_id) VALUES($1,$2)",
        vec![f.app.into(), category.into()],
    )
    .await;
    let category = category.to_string();
    let settings = format!("/dashboard/apps/{}/portal", f.app);
    let categories = "/dashboard/portal/categories";
    for (revision, id, expected) in [
        ("0", None, "portal_category_name_exists"),
        ("1", Some(category.as_str()), "portal_category_name_exists"),
        ("0", Some(category.as_str()), "portal_revision_conflict"),
    ] {
        let mut form = vec![
            ("csrf_token", csrf.as_str()),
            ("action", "save"),
            ("revision", revision),
            ("name", " NEWS "),
        ];
        if let Some(id) = id {
            form.push(("id", id));
        }
        let (status, error, _) = call(&router, &admin, categories, Some(&form)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error["error"], expected);
    }
    let page = get_json(
        &router,
        &cookies,
        "/account/applications?tab=available&page=2",
    )
    .await;
    assert_eq!(page["data"]["rows"], json!([]));
    assert_eq!(page["data"]["has_next"], false);
    let menu = page["data"]["categories"].as_array().unwrap();
    assert_eq!(menu.len(), 1);
    assert_eq!(menu[0]["name"], "News");
    let invalid = [
        ("csrf_token", csrf.as_str()),
        ("revision", "1"),
        ("category_id", ""),
        ("notice", ""),
        ("notice_from", ""),
        ("notice_until", ""),
    ];
    let (status, rejected, _) = call(&router, &admin, &settings, Some(&invalid)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected["error"], "invalid_request");
    let notice = [
        ("csrf_token", csrf.as_str()),
        ("revision", "1"),
        ("notice", "Maintenance"),
        ("notice_from", "2020-01-01T00:00:00Z"),
        ("notice_until", "2099-01-01T00:00:00Z"),
    ];
    assert_eq!(
        call(&router, &admin, &settings, Some(&notice)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&router, &admin, &settings, Some(&notice)).await.0,
        StatusCode::CONFLICT
    );
    let page = get_json(&router, &admin, &settings).await;
    let saved = &page["data"]["settings"];
    assert_eq!(saved["notice"], "Maintenance");
    assert!(saved.get("category_id").is_none());
    let edit = format!("/dashboard/apps/{}/edit", f.app);
    assert_eq!(
        get_json(&router, &admin, &edit).await["data"]["form"]["category_id"],
        category
    );
    // A partial POST must never silently withdraw the current notice.
    let incomplete = [("csrf_token", csrf.as_str()), ("revision", "2")];
    assert_eq!(
        call(&router, &admin, &settings, Some(&incomplete)).await.0,
        StatusCode::BAD_REQUEST
    );
    for (revision, value, expected) in [
        ("2", "", StatusCode::OK),
        ("3", category.as_str(), StatusCode::CONFLICT),
    ] {
        let form = [
            ("csrf_token", csrf.as_str()),
            ("code", "workflow-app"),
            ("name", "Workflow"),
            ("description", ""),
            ("homepage_url", ""),
            ("logo_url", ""),
            ("category_id", value),
            ("portal_revision", revision),
            ("tenant_mode", "personal"),
            ("organization_access", "open"),
            ("organization_auto_access", "false"),
            ("max_sessions", "1"),
        ];
        assert_eq!(call(&router, &admin, &edit, Some(&form)).await.0, expected);
    }
    let page = get_json(&router, &admin, &settings).await;
    assert!(get_json(&router, &admin, &edit).await["data"]["form"]["category_id"].is_null());
    assert_eq!(page["data"]["settings"]["notice"], "Maintenance");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn bounded_catalogue_and_live_launch() {
    let f = Fixture::new().await;
    let router = f.router();
    let (admin, proof) = f.admin_login().await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let path = format!("/account/applications/{}", f.app);
    let open = format!("{path}/open");
    let pref = format!("{path}/preferences");
    let settings = format!("/dashboard/apps/{}/portal", f.app);
    let detail = format!("/account/applications?app={}&q=Other", f.app);
    let post = [("csrf_token", csrf.as_str())];
    let org = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(code,name) SELECT 'other-'||i,'Other' FROM generate_series(1,26) i",
        vec![],
    )
    .await;
    f.sql("UPDATE apps SET homepage_url='https://portal.example.org/path?a=1&b=2',tenant_mode='both',organization_access='open' WHERE id=$1",vec![f.app.into()]).await;
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Portal')",
        vec![org.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'member')",
        vec![org.into(), f.user.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::NOT_FOUND
    );
    f.sql("INSERT INTO user_app_access(user_id,app_id,direct_expires_at,explicit_until) VALUES($1,$2,now()+interval '1 hour',now()+interval '1 hour')",vec![f.user.into(),f.app.into()]).await;
    f.sql("INSERT INTO application_access_requests(id,user_id,app_id,intent,requested_until,renewal_base) SELECT uuidv7(),user_id,app_id,'renew',now()+interval '3 days',direct_expires_at FROM user_app_access WHERE user_id=$1",vec![f.user.into()]).await;
    let first = get_json(&router, &cookies, "/account/applications").await;
    assert_eq!(first["data"]["rows"].as_array().unwrap().len(), 24);
    assert!(first["data"]["observed_at"].is_string());
    assert_eq!(first["data"]["has_next"], true);
    assert!(first["data"].get("portal_version").is_none());
    let last = get_json(&router, &cookies, "/account/applications?page=2").await;
    assert_eq!(last["data"]["rows"].as_array().unwrap().len(), 3);
    assert_eq!(last["data"]["has_next"], false);
    for page in [&first, &last] {
        assert!(page["data"]["rows"].as_array().unwrap().iter().all(|r| {
            r.get("homepage_url").is_none()
                && r.get("login_uri").is_none()
                && r["access"].get("groups").is_none()
        }));
    }
    let obsolete = post_form(
        &router,
        &cookies,
        &pref,
        &[("csrf_token", &csrf), ("action", "open")],
    )
    .await;
    assert_eq!(obsolete["error"], "invalid_request");
    assert!(
        f.row("SELECT count(*)=0 AS empty FROM user_portal_apps", [])
            .await
            .try_get::<bool>("", "empty")
            .unwrap()
    );
    let direct = get_json(
        &router,
        &cookies,
        &format!("/account/applications?app={}", f.app),
    )
    .await;
    assert_eq!(direct["data"]["rows"].as_array().unwrap().len(), 24);
    assert_eq!(direct["data"]["selected_app"]["id"], f.app.to_string());
    let page = get_json(&router, &cookies, &detail).await;
    assert_eq!(page["data"]["rows"].as_array().unwrap().len(), 24);
    let row = &page["data"]["selected_app"];
    assert!(row.get("homepage_url").is_none());
    assert_eq!(row["entry_host"], "portal.example.org");
    assert!(row["access"]["groups"].is_array());
    assert_eq!(row["status"], "active");
    assert_eq!(row["request_status"], "pending");
    assert_eq!(row["expiring"], true);
    assert_eq!(
        post_form(&router, &cookies, &open, &post).await["redirect"],
        "https://portal.example.org/path?a=1&b=2"
    );
    let categories = "/dashboard/portal/categories";
    let create = [
        ("csrf_token", proof.as_str()),
        ("action", "save"),
        ("name", "Tools"),
        ("enabled", "true"),
        ("revision", "0"),
    ];
    assert_eq!(
        call(&router, &admin, categories, Some(&create)).await.0,
        StatusCode::OK
    );
    let list = get_json(&router, &admin, categories).await;
    let category = list["data"]["categories"][0]["id"].as_str().unwrap();
    let edit = format!("/dashboard/apps/{}/edit", f.app);
    let form = [
        ("csrf_token", proof.as_str()),
        ("code", "workflow-app"),
        ("name", "Workflow"),
        ("description", ""),
        ("tenant_mode", "both"),
        ("organization_access", "open"),
        ("homepage_url", "https://portal.example.org/path?a=1&b=2"),
        ("logo_url", ""),
        ("category_id", category),
        ("portal_revision", "0"),
        ("organization_auto_access", "false"),
        ("max_sessions", "1"),
    ];
    assert_eq!(
        call(&router, &admin, &edit, Some(&form)).await.0,
        StatusCode::OK
    );
    let client = f.client.to_string();
    let save = [
        ("csrf_token", proof.as_str()),
        ("revision", "1"),
        ("launch_client_id", &client),
        ("expected_login_uri", "https://portal.example.org/login"),
        ("notice", "<b>maintenance</b>"),
        ("notice_from", "2020-01-01T00:00:00Z"),
        ("notice_until", "2099-01-01T00:00:00Z"),
    ];
    assert_eq!(
        call(&router, &admin, &settings, Some(&save)).await.0,
        StatusCode::BAD_REQUEST
    );
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://changed.example.org/login' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    let (status, error, _) = call(&router, &admin, &settings, Some(&save)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "portal_revision_conflict");
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://portal.example.org/login' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(
        call(&router, &admin, &settings, Some(&save)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&router, &admin, &settings, Some(&save)).await.0,
        StatusCode::CONFLICT
    );
    let page = get_json(&router, &cookies, &detail).await;
    let row = &page["data"]["selected_app"];
    assert_eq!(row["notice"], "<b>maintenance</b>");
    assert_eq!(row["category"], "Tools");
    let dashboard = "/dashboard/apps?q=workflow-app";
    let list = get_json(&router, &admin, dashboard).await;
    assert_eq!(list["data"]["apps"][0]["category"], "Tools");
    let empty = get_json(&router, &cookies, &format!("{detail}&page=3")).await;
    assert_eq!(empty["data"]["rows"], json!([]));
    assert_eq!(empty["data"]["has_next"], false);
    assert_eq!(empty["data"]["categories"][0]["id"], category);
    assert_eq!(empty["data"]["selected_app"]["id"], f.app.to_string());
    let instant = |value: &Value| {
        time::OffsetDateTime::parse(
            value.as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
    };
    assert_eq!(
        instant(&row["request_expiry"]),
        instant(&row["access"]["direct_until"])
    );
    for query in [
        format!("category={category}"),
        "tab=active".into(),
        "tab=pending".into(),
    ] {
        let list = get_json(&router, &cookies, &format!("/account/applications?{query}")).await;
        let cards = list["data"]["rows"].as_array().unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0]["id"], f.app.to_string());
        assert_eq!(cards[0]["access"]["until"], row["access"]["until"]);
        assert!(cards[0]["access"].get("groups").is_none());
    }
    let last = get_json(
        &router,
        &cookies,
        "/account/applications?tab=available&page=2",
    )
    .await;
    assert_eq!(last["data"]["rows"].as_array().unwrap().len(), 2);
    assert_eq!(last["data"]["has_next"], false);
    let disable = [
        ("csrf_token", proof.as_str()),
        ("action", "save"),
        ("id", category),
        ("name", "Tools"),
        ("enabled", "false"),
        ("revision", "1"),
    ];
    assert_eq!(
        call(&router, &admin, categories, Some(&disable)).await.0,
        StatusCode::OK
    );
    let list = get_json(&router, &admin, dashboard).await;
    assert_eq!(list["data"]["apps"][0].get("category"), Some(&Value::Null));
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::CONFLICT
    );
    let org_id = org.to_string();
    let remember = [
        ("csrf_token", csrf.as_str()),
        ("tenant_id", org_id.as_str()),
        ("remember", "true"),
    ];
    let target = format!("https://portal.example.org/login?tenant_id={org}");
    assert_eq!(
        post_form(&router, &cookies, &open, &remember).await["redirect"],
        target
    );
    for action in ["favorite", "favorite", "unfavorite", "unfavorite"] {
        assert_eq!(
            call(
                &router,
                &cookies,
                &pref,
                Some(&[("csrf_token", &csrf), ("action", action)])
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let recent = get_json(&router, &cookies, "/account/applications?tab=recent").await;
    let card = &recent["data"]["rows"][0];
    assert_eq!(card["id"], f.app.to_string());
    assert_eq!(card["favorite"], false);
    assert_eq!(recent["data"]["categories"], json!([]));
    f.sql(
        "UPDATE user_portal_apps SET last_opened_at=now()-interval '31 days'",
        vec![],
    )
    .await;
    let recent = get_json(&router, &cookies, "/account/applications?tab=recent").await;
    assert_eq!(recent["data"]["rows"], json!([]));
    let page = get_json(&router, &cookies, &detail).await;
    assert!(page["data"]["selected_app"]["last_opened_at"].is_null());
    user_center::db::helper::cleanup::clean_portal_history(&f.state.db)
        .await
        .unwrap();
    assert_eq!(
        post_form(&router, &cookies, &open, &post).await["redirect"],
        target
    );
    f.sql(
        "UPDATE tenant_members SET status='removed' WHERE tenant_id=$1",
        vec![org.into()],
    )
    .await;
    f.sql("UPDATE app_portal_settings SET notice_until=now()", vec![])
        .await;
    let page = get_json(&router, &cookies, &detail).await;
    let row = &page["data"]["selected_app"];
    assert_eq!(row["category"], Value::Null);
    assert_eq!(row["notice"], Value::Null);
    assert_eq!(row["space_reselection_required"], true);
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(
            &router,
            &cookies,
            &pref,
            Some(&[("csrf_token", &csrf), ("action", "clear_space")])
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(
        post_form(&router, &cookies, &open, &post).await["redirect"]
            .as_str()
            .unwrap()
            .starts_with("https://portal.example.org/login?tenant_id=")
    );
    f.sql(
        "UPDATE oauth_clients SET status='disabled' WHERE id=$1",
        vec![f.client.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, &open, Some(&post)).await.0,
        StatusCode::CONFLICT
    );
    f.cleanup().await;
}

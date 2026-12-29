use super::*;
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use user_center::{db::migrate::release_history, service::token_status::active_access};

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn populated_003_upgrade_and_live_workspace_revocation() {
    let f = Fixture::build(Some(3)).await;
    let org = Uuid::now_v7();
    use user_center::service::password::PasswordIdentityService;
    let provider: Uuid = f
        .state
        .db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT id FROM identity_providers WHERE code='local'",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "id")
        .unwrap();
    let password = Uuid::now_v7().to_string();
    PasswordIdentityService::create(
        &f.state.db,
        f.user,
        provider,
        f.user.to_string(),
        &password,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    f.sql("UPDATE apps SET tenant_mode='both',organization_access='restricted',homepage_url='https://app.example.test/welcome?k=1' WHERE id=$1",vec![f.app.into()]).await;
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Founded before upgrade')",
        vec![org.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'member')",
        vec![org.into(), f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES($1,$2)",
        vec![org.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql("UPDATE oauth_clients SET login_uri='https://app.example.test/login',account_sync_enabled=true,account_sync_uri='https://app.example.test/sync',backchannel_logout_uri='https://app.example.test/logout' WHERE id=$1",vec![f.client.into()]).await;
    f.sql("INSERT INTO user_portal_apps(user_id,app_id,favorited_at,last_opened_at) VALUES($1,$2,now(),now())",vec![f.user.into(),f.app.into()]).await;
    f.sql(
        "INSERT INTO passkey_users(user_id) VALUES($1)",
        vec![f.user.into()],
    )
    .await;
    f.sql("INSERT INTO user_passkeys(user_id,credential_id,credential,name,last_used_at) VALUES($1,'old',jsonb_build_object('counter',13),'Old device',now())",vec![f.user.into()]).await;
    f.sql("INSERT INTO inbox_messages(user_id,kind,read_at,archived_at) VALUES($1,'password_changed',NULL,NULL),($1,'contact_changed',now(),now())",vec![f.user.into()]).await;
    let (_, _, retired, old_cookie) = f.login(f.user).await;
    let old = f
        .token_for_workspace(retired, &f.client.to_string(), Some(org), "openid")
        .await;
    f.sql(
        "UPDATE sso_sessions SET revoked_at=now() WHERE id=$1",
        vec![retired.into()],
    )
    .await;
    let (cookie, csrf, sid, _) = f.login(f.user).await;
    let live = f
        .token_for_workspace(sid, &f.client.to_string(), Some(org), "openid")
        .await;
    let (admin, proof) = f.admin_login().await;
    let fingerprint = async || {
        f.state.db.query_one_raw(Statement::from_string(DbBackend::Postgres,
 "SELECT jsonb_build_array(
 (SELECT jsonb_agg(ARRAY[id::text,expires_at::text,revoked_at::text] ORDER BY id) FROM sso_sessions),
 (SELECT jsonb_agg(ARRAY[id::text,expires_at::text] ORDER BY id) FROM account_sync_deliveries),
 (SELECT jsonb_agg(ARRAY[id::text,expires_at::text] ORDER BY id) FROM backchannel_logout_deliveries),
 (SELECT jsonb_agg(ARRAY[id::text,read_at::text,archived_at::text] ORDER BY id) FROM inbox_messages),
 (SELECT jsonb_agg(ARRAY[favorited_at::text,last_opened_at::text]) FROM user_portal_apps),
 (SELECT jsonb_agg(encode(sha256(convert_to(to_jsonb(k)::text,'UTF8')),'hex') ORDER BY k.id) FROM user_passkeys k)) AS snapshot")).await.unwrap().unwrap().try_get::<Value>("","snapshot").unwrap()
    };
    let prior = release_history(&f.state.db).await.unwrap();
    assert_eq!(prior.applied.len(), 3);
    let before = fingerprint().await;
    assert!(before.as_array().unwrap().iter().all(Value::is_array));
    f.database.migrate(&f.state.db).await;
    f.database.migrate(&f.state.db).await;
    let upgraded = release_history(&f.state.db).await.unwrap();
    assert_eq!(upgraded.compiled, upgraded.applied);
    assert!(upgraded.applied.starts_with(&prior.applied));
    assert_eq!(fingerprint().await, before);
    let identity = PasswordIdentityService::find(&f.state.db, f.user)
        .await
        .unwrap()
        .unwrap();
    assert!(
        PasswordIdentityService::verify_password_hash(&password, identity.password_hash.as_deref())
            .await
            .unwrap()
    );
    assert!(
        f.state
            .session_service()
            .validate(&old_cookie)
            .await
            .unwrap()
            .is_none()
    );
    assert!(active_access(&f.state, &old).await.unwrap().is_none());
    let router = user_center::router::build(f.state.clone());
    let (_, legacy, _) = call(&router, &cookie, "/account/applications", None).await;
    assert_eq!(legacy["data"]["rows"][0]["favorite"], true);
    assert_eq!(
        call(&router, &cookie, "/account/messages/summary", None)
            .await
            .1["data"]["unread_count"],
        1
    );
    let settings = format!("/dashboard/apps/{}/portal", f.app);
    assert_eq!(
        call(
            &router,
            &admin,
            &settings,
            Some(&[
                ("csrf_token", &proof),
                ("revision", "0"),
                ("launch_client_id", &f.client.to_string()),
                ("expected_login_uri", "https://app.example.test/login"),
            ])
        )
        .await
        .0,
        200
    );
    let target = format!("/account/applications/{}/open", f.app);
    let (_, opened, _) = call(
        &router,
        &cookie,
        &target,
        Some(&[
            ("csrf_token", &csrf),
            ("tenant_id", &org.to_string()),
            ("remember", "true"),
        ]),
    )
    .await;
    assert_eq!(
        opened["redirect"],
        format!("https://app.example.test/login?tenant_id={org}")
    );
    let inspect = format!(
        "/dashboard/access-diagnostics?app_id={}&user_id={}&tenant_id={org}",
        f.app, f.user
    );
    let detail = format!("/account/applications?portal_version=1&app={}", f.app);
    for revoked in [false, true] {
        if revoked {
            assert_eq!(
                call(
                    &router,
                    &admin,
                    &format!("/dashboard/tenants/{org}/apps/{}", f.app),
                    Some(&[("csrf_token", &proof), ("action", "revoke")])
                )
                .await
                .0,
                200
            );
        }
        assert_eq!(
            active_access(&f.state, &live).await.unwrap().is_none(),
            revoked
        );
        assert_eq!(
            call(&router, &admin, &inspect, None).await.1["data"]["result"]["active"],
            !revoked
        );
        assert_eq!(
            call(&router, &cookie, &detail, None).await.1["data"]["selected_app"]["space_reselection_required"],
            revoked
        );
        assert_eq!(
            call(&router, &cookie, &target, Some(&[("csrf_token", &csrf)]))
                .await
                .0,
            if revoked { 409 } else { 200 }
        );
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn upgrade_from_003_keeps_existing_reminders_readable() {
    let f = Fixture::build(Some(3)).await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,direct_expires_at,explicit_until)
           VALUES($1,$2,now()+interval '1 hour',now()+interval '1 hour')",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let prior = release_history(&f.state.db).await.unwrap();
    assert_eq!(
        prior.compiled[prior.applied.len()].0,
        "004_application_portal_and_inbox.sql"
    );
    f.database.migrate(&f.state.db).await;
    let upgraded = release_history(&f.state.db).await.unwrap();
    assert_eq!(upgraded.applied, prior.compiled);
    let router = user_center::router::build(f.state.clone());
    let (_, inbox, _) = call(&router, &cookies, "/account/messages", None).await;
    let first = &inbox["data"]["rows"][0];
    assert_eq!(first["kind"], "app_access_expiring");
    assert_eq!(first["unread"], true);
    let fields = [
        ("action", "read_snapshot"),
        ("csrf_token", csrf.as_str()),
        ("id", first["id"].as_str().unwrap()),
        ("snapshot", inbox["data"]["snapshot"].as_str().unwrap()),
    ];
    assert_eq!(
        call(&router, &cookies, "/account/messages", Some(&fields))
            .await
            .0,
        200
    );
    assert_eq!(
        call(&router, &cookies, "/account/messages/summary", None)
            .await
            .1["data"]["unread_count"],
        0
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn reminder_renewal_approval_replaces_unread_target() {
    let f = Fixture::new().await;
    let router = user_center::router::build(f.state.clone());
    let (admin, proof) = f.admin_login().await;
    let (user, csrf, _, _) = f.login(f.user).await;
    let members = format!("/dashboard/apps/{}/members", f.app);
    let portal = format!("/account/applications/{}", f.app);
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let end = |hours| (now + Duration::hours(hours)).format(&Rfc3339).unwrap();
    assert_eq!(
        call(
            &router,
            &admin,
            &members,
            Some(&[
                ("action", "grant"),
                ("username", "workflow_user"),
                ("csrf_token", &proof),
                ("expires_at", &end(1))
            ])
        )
        .await
        .0,
        200
    );
    f.sql(
        "UPDATE registration_policies SET approval_required=true",
        vec![],
    )
    .await;
    user_center::task::access_expiry::run(&f.state)
        .await
        .unwrap();
    let unread = async || {
        call(&router, &user, "/account/messages/summary", None)
            .await
            .1["data"]["unread_count"]
            .as_u64()
            .unwrap()
    };
    let (_, inbox, _) = call(&router, &user, "/account/messages", None).await;
    let reminder = &inbox["data"]["rows"][0];
    assert_eq!(reminder["target"], "application");
    let rid = reminder["id"].as_str().unwrap();
    let detail = format!(
        "/account/applications?portal_version=1&app={}&reminder={rid}",
        f.app
    );
    assert_eq!(
        call(&router, &user, &detail, None).await.1["data"]["reminder_id"],
        rid
    );
    assert_eq!(unread().await, 1);
    let post = [
        ("action", "reminder_renew"),
        ("csrf_token", csrf.as_str()),
        ("requested_until", &end(72)),
        ("reminder_id", rid),
    ];
    assert_eq!(call(&router, &user, &portal, Some(&post)).await.0, 200);
    let (_, review, _) = call(&router, &admin, &members, None).await;
    let id = review["data"]["requests"][0]["id"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            &admin,
            &members,
            Some(&[
                ("action", "approve"),
                ("request_id", id),
                ("csrf_token", &proof),
                ("expires_at", &end(48))
            ])
        )
        .await
        .0,
        200
    );
    let (_, inbox, _) = call(&router, &user, "/account/messages", None).await;
    let decision = &inbox["data"]["rows"][0];
    assert_eq!(decision["target_id"], id);
    assert_eq!(inbox["data"]["rows"][1]["current"], false);
    assert_eq!(
        call(&router, &user, &detail, None).await.1["data"]["selected_app"],
        Value::Null
    );
    assert_eq!(
        call(&router, &user, &portal, Some(&post)).await.1["error"],
        "reminder_changed"
    );
    assert_eq!(
        call(
            &router,
            &user,
            &format!("/account/requests?request={id}"),
            None
        )
        .await
        .1["data"]["applications"][0]["until"],
        end(48)
    );
    assert_eq!(unread().await, 1);
    assert_eq!(
        call(
            &router,
            &user,
            "/account/messages",
            Some(&[
                ("csrf_token", &csrf),
                ("action", "read"),
                ("id", decision["id"].as_str().unwrap())
            ])
        )
        .await
        .0,
        200
    );
    assert_eq!(unread().await, 0);
    f.cleanup().await;
}

use super::*;
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use user_center::service::oauth2::token_status::active_access;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn portal_preferences_follow_live_workspace_revocation() {
    let f = Fixture::new().await;
    let org = Uuid::now_v7();
    f.sql("UPDATE apps SET tenant_mode='both',organization_access='restricted',homepage_url='https://app.example.test/welcome?k=1' WHERE id=$1",vec![f.app.into()]).await;
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Portal workspace')",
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
    assert!(
        f.state
            .session_service()
            .validate(&old_cookie)
            .await
            .unwrap()
            .is_none()
    );
    assert!(active_access(&f.state, &old).await.unwrap().is_none());
    let router = f.router();
    let catalogue = get_json(&router, &cookie, "/account/applications").await;
    assert_eq!(catalogue["data"]["rows"][0]["favorite"], true);
    assert_eq!(
        get_json(&router, &cookie, "/account/messages/summary").await["data"]["unread_count"],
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
                ("notice", ""),
                ("notice_from", ""),
                ("notice_until", ""),
            ])
        )
        .await
        .0,
        200
    );
    let target = format!("/account/applications/{}/open", f.app);
    let opened = post_form(
        &router,
        &cookie,
        &target,
        &[
            ("csrf_token", &csrf),
            ("tenant_id", &org.to_string()),
            ("remember", "true"),
        ],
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
    let detail = format!("/account/applications?app={}", f.app);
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
            get_json(&router, &admin, &inspect).await["data"]["result"]["active"],
            !revoked
        );
        assert_eq!(
            get_json(&router, &cookie, &detail).await["data"]["selected_app"]["space_reselection_required"],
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
async fn current_reminder_can_be_marked_read_with_a_signed_snapshot() {
    let f = Fixture::new().await;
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
    let router = f.router();
    let inbox = get_json(&router, &cookies, "/account/messages").await;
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
        get_json(&router, &cookies, "/account/messages/summary").await["data"]["unread_count"],
        0
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn reminder_renewal_approval_replaces_unread_target() {
    let f = Fixture::new().await;
    let router = f.router();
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
        get_json(&router, &user, "/account/messages/summary").await["data"]["unread_count"]
            .as_u64()
            .unwrap()
    };
    let inbox = get_json(&router, &user, "/account/messages").await;
    let reminder = &inbox["data"]["rows"][0];
    assert_eq!(reminder["target"], "application");
    let rid = reminder["id"].as_str().unwrap();
    let detail = format!("/account/applications?app={}&reminder={rid}", f.app);
    assert_eq!(
        get_json(&router, &user, &detail).await["data"]["reminder_id"],
        rid
    );
    assert_eq!(unread().await, 1);
    let post = [
        ("action", "renew"),
        ("csrf_token", csrf.as_str()),
        ("requested_until", &end(72)),
        ("reminder_id", rid),
    ];
    assert_eq!(call(&router, &user, &portal, Some(&post)).await.0, 200);
    let review = get_json(&router, &admin, &members).await;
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
    let inbox = get_json(&router, &user, "/account/messages").await;
    let decision = &inbox["data"]["rows"][0];
    assert_eq!(decision["target_id"], id);
    assert_eq!(inbox["data"]["rows"][1]["current"], false);
    assert_eq!(
        get_json(&router, &user, &detail).await["data"]["selected_app"],
        Value::Null
    );
    assert_eq!(
        post_form(&router, &user, &portal, &post).await["error"],
        "reminder_changed"
    );
    assert_eq!(
        get_json(&router, &user, &format!("/account/requests?request={id}")).await["data"]["applications"]
            [0]["until"],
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

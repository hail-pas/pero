use super::*;
use user_center::service::tenant_context;

const PATH: &str = "/dashboard/access-diagnostics";

async fn snapshot(f: &Fixture) -> Value {
    f.state
        .db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT jsonb_build_array(
            (SELECT jsonb_agg(x ORDER BY id) FROM users x),
            (SELECT jsonb_agg(x ORDER BY user_id,app_id) FROM user_app_access x),
            (SELECT jsonb_agg(x ORDER BY id) FROM sso_sessions x),
            (SELECT jsonb_agg(x ORDER BY id) FROM application_access_requests x),
            (SELECT count(*) FROM authorization_codes), (SELECT count(*) FROM refresh_tokens)
        ) AS state",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "state")
        .unwrap()
}

async fn result(router: &Router, cookies: &str, path: &str) -> Value {
    let (status, mut page, headers) = call(router, cookies, path, None).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(page["view"], "AccessDiagnosticsView");
    page["data"]["result"].take()
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn diagnosis_is_read_only_and_matches_admission_in_each_space() {
    let f = Fixture::new().await;
    let router = user_center::router::build(f.state.clone());
    let (admin, _) = f.admin_login().await;
    let (user, _, _, raw) = f.login(f.user).await;
    let path = format!("{PATH}?app_id={}&user_id={}", f.app, f.user);
    assert_eq!(call(&router, &user, &path, None).await.0, 403);
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_auto_access=true",
        vec![],
    )
    .await;
    let [x, y] = std::array::from_fn(|_| Uuid::now_v7());
    f.sql("INSERT INTO tenants(id,kind,name) VALUES($1,'organization','North'),($2,'organization','South')",vec![x.into(),y.into()]).await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$3,'owner'),($2,$3,'member')",
        vec![x.into(), y.into(), f.user.into()],
    )
    .await;
    let north = format!("{path}&tenant_id={x}");
    let south = format!("{path}&tenant_id={y}");
    f.sql("INSERT INTO registration_policies(app_id,mode,approval_required,first_login_auto_access) VALUES($1,'self_service',false,true)",vec![f.app.into()]).await;
    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '1 minute'",
        vec![],
    )
    .await;
    f.sql(
        "UPDATE apps SET organization_access='restricted' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let unapproved = result(&router, &admin, &north).await;
    assert_eq!(unapproved["decision"], "apply");
    assert_eq!(unapproved["eligible"], false);
    assert_eq!(unapproved["first_login"], Value::Null);
    f.sql(
        "INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES($1,$2)",
        vec![x.into(), f.app.into()],
    )
    .await;
    let other = result(&router, &admin, &south).await;
    assert_eq!(other["decision"], "denied");
    assert_eq!(other["active"], false);
    assert_eq!(other["first_login"], Value::Null);
    f.sql(
        "UPDATE apps SET organization_access='open' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let before = snapshot(&f).await;
    let preview = result(&router, &admin, &path).await;
    assert_eq!(preview["decision"], "conditional");
    assert_eq!(preview["first_login"], "personal");
    assert_eq!(
        result(&router, &admin, &north).await["first_login"],
        "organization"
    );
    assert_eq!(snapshot(&f).await, before);
    let session = f
        .state
        .session_service()
        .validate(&raw)
        .await
        .unwrap()
        .unwrap();
    assert!(
        user_center::service::access::ensure_oauth_app_access(
            &f.state.db,
            &session,
            f.app,
            f.state.config.sso.session_idle_ttl_seconds
        )
        .await
        .unwrap()
    );
    // An organization membership alone still allows a first personal request.
    assert_eq!(result(&router, &admin, &path).await["can_apply"], true);
    let (_, available, _) = call(
        &router,
        &user,
        "/account/applications?portal_version=1&tab=available",
        None,
    )
    .await;
    let card = &available["data"]["rows"][0];
    assert_eq!(card["id"], f.app.to_string());
    assert_eq!(card["organization_admission"], true);
    f.sql("INSERT INTO access_groups(code,name,status,created_by) VALUES ('diag','Private group','active',$1)",vec![f.admin.into()]).await;
    f.sql("INSERT INTO access_group_members SELECT id,$1,$2,now()-interval '2 days',now()+interval '2 days' FROM access_groups",vec![f.user.into(),f.admin.into()]).await;
    f.sql("INSERT INTO access_group_apps SELECT id,$1,$2,now()-interval '2 days',now()+interval '1 day' FROM access_groups",vec![f.app.into(),f.admin.into()]).await;
    f.sql("UPDATE user_app_access SET admission_origin='explicit',direct_source='admin',direct_granted_at=now()-interval '2 days',direct_expires_at=now()-interval '1 day',explicit_until=(SELECT expires_at FROM access_group_apps),require_mfa=true",vec![]).await;
    let before = snapshot(&f).await;
    let report = result(&router, &admin, &path).await;
    assert_eq!(report["active"], true);
    assert_eq!(report["decision"], "conditional");
    assert_eq!(report["mfa_required"], true);
    assert_eq!(report["session"], "unknown");
    assert_eq!(report["direct_active"], false);
    assert_eq!(report["groups"][0]["name"], "Private group");
    assert_eq!(report["groups"][0]["deadline"], report["explicit_until"]);
    assert_eq!(snapshot(&f).await, before);
    // Legacy PostgreSQL clients may use infinity instead of NULL for an open term.
    f.sql(
        "UPDATE access_group_members SET expires_at='infinity'",
        vec![],
    )
    .await;
    let unlimited = result(&router, &admin, &path).await;
    assert_eq!(unlimited["groups"][0]["member_until"], Value::Null);
    assert_eq!(unlimited["groups"][0]["deadline"], report["explicit_until"]);
    f.sql("UPDATE access_group_apps SET expires_at='infinity'", vec![])
        .await;
    let perpetual = result(&router, &admin, &path).await;
    assert_eq!(perpetual["groups"][0]["binding_until"], Value::Null);
    assert_eq!(perpetual["groups"][0]["deadline"], Value::Null);
    assert_eq!(perpetual["groups"][0]["live"], true);
    f.sql(
        "UPDATE access_group_apps SET expires_at=now()-interval '1 hour'",
        vec![],
    )
    .await;
    f.sql("UPDATE user_app_access SET explicit_until=(SELECT expires_at FROM access_group_apps),require_mfa=false",vec![]).await;
    f.sql(
        "UPDATE tenants SET status='disabled' WHERE id=$1",
        vec![y.into()],
    )
    .await;
    let before = snapshot(&f).await;
    for (tenant, url, decision) in [(x, &north, "allowed"), (y, &south, "denied")] {
        let expected = tenant_context::active(&f.state.db, f.user, f.app, tenant)
            .await
            .unwrap();
        let report = result(&router, &admin, url).await;
        assert_eq!(report["active"], expected.is_some());
        assert_eq!(report["decision"], decision);
    }
    assert_eq!(result(&router, &admin, &path).await["decision"], "apply");
    assert_eq!(snapshot(&f).await, before);
    user_center::service::account_security::leave_app(&f.state, &session, f.app)
        .await
        .unwrap();
    assert_eq!(result(&router, &admin, &north).await["withdrawn"], true);
    f.sql(
        "UPDATE user_app_access SET updated_at=clock_timestamp()",
        vec![],
    )
    .await;
    let blocked = result(&router, &admin, &north).await;
    assert_eq!(blocked["decision"], "denied");
    assert_eq!(blocked["blocked"], true);
    assert_eq!(blocked["withdrawn"], false);
    assert!(
        !user_center::service::access::ensure_oauth_app_access(
            &f.state.db,
            &session,
            f.app,
            f.state.config.sso.session_idle_ttl_seconds
        )
        .await
        .unwrap()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn search_and_report_follow_current_member_scope_and_fail_closed() {
    let f = Fixture::new().await;
    let router = user_center::router::build(f.state.clone());
    let (admin, _) = f.admin_login().await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,require_mfa) VALUES($1,$2,true),($3,$2,true)",
        vec![f.user.into(), f.app.into(), f.admin.into()],
    )
    .await;
    let app = format!("{PATH}?app_id={}", f.app);
    let path = format!("{app}&user_id={}", f.user);
    assert_eq!(result(&router, &admin, &path).await["mfa_required"], true);
    // Compare the diagnostic projection to the actual live-source view across
    // a page boundary. Members and bindings expire independently.
    f.sql(
        "INSERT INTO access_groups(code,name,status,created_by)
           SELECT 'scope-'||n,'private-'||n,
                  (CASE WHEN n=52 THEN 'disabled' ELSE 'active' END)::common_status,$1
           FROM generate_series(1,54)n",
        vec![f.admin.into()],
    )
    .await;
    f.sql(
        "INSERT INTO access_group_members(group_id,user_id,granted_by,granted_at,expires_at)
           SELECT id,$1,$2,now()-interval '2 days',
                  CASE WHEN code='scope-53' THEN now()-interval '1 day' END
           FROM access_groups",
        vec![f.user.into(), f.admin.into()],
    )
    .await;
    f.sql(
        "INSERT INTO access_group_apps(group_id,app_id,granted_by,granted_at,expires_at)
           SELECT id,$1,$2,now()-interval '2 days',
                  CASE WHEN code='scope-54' THEN now()-interval '1 day' END
           FROM access_groups",
        vec![f.app.into(), f.admin.into()],
    )
    .await;
    let live: Vec<String> = f.state.db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT array_agg(name::text) AS names FROM access_group_sources WHERE user_id=$1 AND app_id=$2",
        [f.user.into(),f.app.into()],
    )).await.unwrap().unwrap().try_get("","names").unwrap();
    assert_eq!(live.len(), 51);
    let mut seen = std::collections::HashSet::new();
    for number in [1, 2] {
        let report = result(&router, &admin, &format!("{path}&group_page={number}")).await;
        for group in report["groups"].as_array().unwrap() {
            let name = group["name"].as_str().unwrap();
            assert_eq!(group["live"], live.iter().any(|source| source == name));
            assert!(seen.insert(name.to_owned()));
        }
    }
    assert_eq!(seen.len(), 54);
    f.sql("UPDATE admin_roles SET role='admin'", vec![]).await;
    assert_eq!(call(&router, &admin, &path, None).await.0, 403);
    f.sql("INSERT INTO admin_app_permissions(user_id,app_id,permission) VALUES ($1,$2,'apps.read'),($1,$2,'apps.members.read')",vec![f.admin.into(),f.app.into()]).await;
    let restricted = result(&router, &admin, &path).await;
    assert_eq!(restricted["decision"], "member_only");
    assert_eq!(restricted["more_groups"], true);
    assert_eq!(restricted["groups"].as_array().unwrap().len(), 50);
    assert!(!restricted.to_string().contains("private-"));
    let last = result(&router, &admin, &format!("{path}&group_page=2")).await;
    assert_eq!(last["groups"].as_array().unwrap().len(), 1);
    assert_eq!(last["more_groups"], false);
    for field in ["mfa_required", "space", "first_login", "policy", "active"] {
        assert!(restricted.get(field).is_none());
    }
    let outsider = Uuid::now_v7();
    f.sql(
        "INSERT INTO users(id,username) VALUES($1,'workflow_outsider')",
        vec![outsider.into()],
    )
    .await;
    for (id, visible) in [(f.admin, false), (outsider, false), (f.user, true)] {
        let search = format!("{app}&search=user&q={}", id.to_string().to_uppercase());
        let (_, page, _) = call(&router, &admin, &search, None).await;
        let options = page["data"]["options"].as_array().unwrap();
        assert_eq!(options.len(), usize::from(visible));
        if visible {
            assert_eq!(options[0]["id"], id.to_string());
        }
    }
    let search = format!("{app}&search=user&q=workflow");
    let (_, page, _) = call(&router, &admin, &search, None).await;
    let choices = page["data"]["options"].as_array().unwrap();
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0]["id"], f.user.to_string());
    let missing = Uuid::now_v7();
    for query in [
        format!("{app}&user_id={}", f.admin),
        format!("{app}&user_id={missing}"),
        format!("{path}&tenant_id={missing}"),
        format!("{PATH}?app_id={missing}"),
        format!("{app}&search=tenant"),
    ] {
        assert_eq!(call(&router, &admin, &query, None).await.0, 404);
    }
    f.sql(
        "ALTER TABLE access_group_members RENAME COLUMN expires_at TO unavailable_expiry",
        vec![],
    )
    .await;
    assert_eq!(call(&router, &admin, &path, None).await.0, 503);
    f.cleanup().await;
}

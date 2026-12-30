use super::*;
use user_center::service::{authentication::security, oauth2::token_status::active_access};

async fn org(f: &Fixture, owner: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Team')",
        vec![id.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![id.into(), owner.into()],
    )
    .await;
    id
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn invited_member_can_start_oauth_without_creating_a_grant_in_the_portal() {
    let f = Fixture::new().await;
    let team = org(&f, f.admin).await;
    let other = org(&f, f.admin).await;
    let invite = Uuid::now_v7();
    f.sql("UPDATE apps SET tenant_mode='organization',organization_auto_access=true,organization_access='restricted'",vec![]).await;
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://example.test/login'",
        vec![],
    )
    .await;
    f.sql("INSERT INTO tenant_invitations(id,tenant_id,invitee_id,client_id,role,invited_by,expires_at)
           VALUES($1,$2,$3,$4,'member',$5,now()+interval '1 day')",vec![invite.into(),team.into(),f.user.into(),f.client.into(),f.admin.into()]).await;
    let (member, csrf, _, _) = f.login(f.user).await;
    let (owner, key, _, _) = f.login(f.admin).await;
    let router = f.router();
    let result = post_form(
        &router,
        &member,
        &format!("/account/invitations/{invite}/accept"),
        &[("csrf_token", &csrf)],
    )
    .await;
    let page = result["redirect"].as_str().unwrap();
    let check = || async { get_json(&router, &member, page).await["data"]["selected_app"].clone() };
    let info = check().await;
    assert_eq!(info["invited"]["host"], "example.test", "{info}");
    assert_eq!(info["guidance"].as_array().unwrap().len(), 1);
    assert_eq!(info["guidance"][0]["next"], "suggest");
    let request = format!("/account/tenants/{team}/applications/{}", f.app);
    for _ in 0..2 {
        let v = post_form(
            &router,
            &member,
            &request,
            &[("csrf_token", &csrf), ("action", "suggest")],
        )
        .await;
        assert_eq!(v["code"], 0, "{v}");
    }
    let inbox = || async {
        get_json(&router, &owner, "/account/messages?unread=true").await["data"]["rows"].clone()
    };
    assert_eq!(inbox().await.as_array().unwrap().len(), 1);
    let v = post_form(
        &router,
        &owner,
        &request,
        &[("csrf_token", &key), ("action", "request")],
    )
    .await;
    assert_eq!(v["code"], 0, "{v}");
    assert_eq!(inbox().await, json!([]));
    assert_eq!(check().await["guidance"][0]["next"], "pending");
    f.sql(
        "INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES($1,$2)",
        vec![team.into(), f.app.into()],
    )
    .await;
    assert_eq!(check().await["guidance"][0]["next"], "login");
    let path = format!("/account/applications/{}/start", f.app);
    let start = async |id: Uuid| {
        post_form(
            &router,
            &member,
            &path,
            &[
                ("csrf_token", &csrf),
                ("tenant_id", &id.to_string()),
                ("invitation_id", &invite.to_string()),
            ],
        )
        .await
    };
    assert!(start(other).await["redirect"].is_null());
    assert_eq!(
        start(team).await["redirect"],
        format!("https://example.test/login?tenant_id={team}")
    );
    assert!(check().await["status"].is_null());
    f.sql(
        "UPDATE tenant_members SET status='removed' WHERE user_id=$1 AND tenant_id=$2",
        vec![f.user.into(), team.into()],
    )
    .await;
    assert!(start(team).await["redirect"].is_null());
    assert!(check().await["invited"].is_null());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn application_mfa_policy_and_explicit_step_up() {
    let f = Fixture::new().await;
    let (admin, key) = f.admin_login().await;
    let (member, _, sid, _) = f.login(f.user).await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let token = f.token(sid).await;
    let router = f.router();
    let path = format!("/dashboard/apps/{}/mfa", f.app);
    let authorize = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    assert!(active_access(&f.state, &token).await.unwrap().is_some());
    for enabled in ["true", "false"] {
        let v = post_form(
            &router,
            &admin,
            &path,
            &[("csrf_token", &key), ("enabled", enabled)],
        )
        .await;
        assert_eq!(v["code"], 0, "{v}");
        assert!(active_access(&f.state, &token).await.unwrap().is_none());
        let v = get_json(&router, &member, &authorize).await;
        if enabled == "true" {
            assert!(
                v["redirect"]
                    .as_str()
                    .unwrap()
                    .starts_with("/account/security?"),
                "{v}"
            );
            let v = get_json(&router, &member, &format!("{authorize}&prompt=none")).await;
            assert!(
                v["redirect"]
                    .as_str()
                    .unwrap()
                    .contains("interaction_required"),
                "{v}"
            );
        } else {
            assert_eq!(v["redirect"], "/sso/consent", "{v}");
        }
    }
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",vec![f.user.into(),secret.into()]).await;
    let (browser, csrf, session, _) = f.login(f.user).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_verified_at=now()-interval '1 minute' WHERE id=$1",
        vec![session.into()],
    )
    .await;
    let (_, v, h) = call(&router, &browser, &format!("{authorize}&prompt=mfa"), None).await;
    let url = v["redirect"].as_str().unwrap();
    assert!(url.starts_with("/sso/mfa?"), "{v}");
    let nonce = h["set-cookie"].to_str().unwrap().split(';').next().unwrap();
    let v = get_json(&router, &browser, url).await;
    let redirect = v["data"]["redirect"].as_str().unwrap();
    let otp = security::totp(secret, "workflow_user")
        .unwrap()
        .generate_current()
        .to_string();
    let (_, v, h) = call(
        &router,
        &browser,
        "/sso/mfa",
        Some(&[
            ("csrf_token", &csrf),
            ("action", "verify"),
            ("code", &otp),
            ("redirect", redirect),
            (
                "mfa_challenge",
                v["data"]["mfa_verification"]["token"].as_str().unwrap(),
            ),
        ]),
    )
    .await;
    assert_eq!(v["redirect"], redirect, "{v}");
    let rotated = h["set-cookie"].to_str().unwrap().split(';').next().unwrap();
    let v = get_json(&router, &format!("{nonce}; {rotated}"), redirect).await;
    assert_eq!(v["redirect"], "/sso/consent", "{v}");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn authenticator_replacement_keeps_old_factor_until_confirmed() {
    let f = Fixture::new().await;
    let (browser, csrf) = f.admin_login().await;
    let (other, _, _, _) = f.login(f.admin).await;
    let router = f.router();
    let path = "/account/security";
    f.sql("UPDATE user_mfa SET secret_enc=pgp_sym_encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', current_setting('app.encrypt_key')) WHERE user_id=$1",vec![f.admin.into()]).await;
    let old = security::factor(&f.state.db, f.admin)
        .await
        .unwrap()
        .unwrap()
        .secret;
    let otp = |secret: &str| {
        security::totp(secret, "workflow_admin")
            .unwrap()
            .generate_current()
            .to_string()
    };
    let post = async |action: &str, code: &str| {
        post_form(
            &router,
            &browser,
            path,
            &[("csrf_token", &csrf), ("action", action), ("code", code)],
        )
        .await
    };
    assert!(
        post("replace", "invalid").await["data"]["secret"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    let draft = post("replace", &otp(&old)).await;
    assert_eq!(draft["data"]["single_super_admin"], true);
    let next = draft["data"]["secret"].as_str().unwrap();
    assert!(!next.is_empty());
    assert_eq!(
        security::factor(&f.state.db, f.admin)
            .await
            .unwrap()
            .unwrap()
            .secret,
        old
    );
    assert_eq!(get_json(&router, &other, path).await["data"]["secret"], "");
    let changed = post("enable", &otp(next)).await;
    assert_eq!(changed["data"]["codes"].as_array().unwrap().len(), 8);
    let current = security::factor(&f.state.db, f.admin)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.secret, next);
    assert!(current.pending_secret.is_none());
    assert!(
        get_json(&router, &other, path).await["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/account/login")
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn cancelled_and_expired_replacements_preserve_the_factor_and_recovery_codes() {
    for expire in [false, true] {
        let f = Fixture::new().await;
        let (browser, csrf) = f.admin_login().await;
        let router = f.router();
        let old = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        f.sql(
            "UPDATE user_mfa SET secret_enc=pgp_sym_encrypt($1,current_setting('app.encrypt_key'))",
            vec![old.into()],
        )
        .await;
        security::codes(&f.state.db, f.admin).await.unwrap();
        let factor = || async {
            security::factor(&f.state.db, f.admin)
                .await
                .unwrap()
                .unwrap()
        };
        let original = factor().await;
        let post = async |action: &str, secret: &str| {
            let code = security::totp(secret, "workflow_admin")
                .unwrap()
                .generate_current()
                .to_string();
            post_form(
                &router,
                &browser,
                "/account/security",
                &[("csrf_token", &csrf), ("action", action), ("code", &code)],
            )
            .await
        };
        let draft = post("replace", old).await;
        let new = draft["data"]["secret"].as_str().unwrap();
        if expire {
            f.sql(
                "UPDATE user_mfa SET setup_expires_at=now()-interval '1 second'",
                vec![],
            )
            .await;
        } else {
            post("cancel_setup", old).await;
        }
        // The abandoned secret cannot be confirmed, even before cleanup.
        post("enable", new).await;
        let cleaned = user_center::db::helper::cleanup::clean_expired_mfa(&f.state.db)
            .await
            .unwrap();
        assert_eq!(cleaned, u64::from(expire));
        let active = factor().await;
        assert!(
            active.enabled && active.pending_secret.is_none() && active.setup_session.is_none()
        );
        assert_eq!(active.secret, old);
        assert_eq!(active.recovery_hashes, original.recovery_hashes);
        f.cleanup().await;
    }
}

async fn mail_link(f: &Fixture, address: &str) -> (Uuid, url::Url) {
    let row=f.row("SELECT e.id,pgp_sym_decrypt(n.payload_enc,current_setting('app.encrypt_key'))::jsonb->>'link' AS link
         FROM notification_outbox n JOIN enrollments e ON e.id=n.enrollment_id WHERE e.email=$1::citext AND e.organization_role IS NOT NULL",
        [address.into()]).await;
    let link: String = row.try_get("", "link").unwrap();
    (
        row.try_get("", "id").unwrap(),
        url::Url::parse(&link).unwrap(),
    )
}

async fn mail_token(f: &Fixture, address: &str) -> (Uuid, String) {
    let (id, link) = mail_link(f, address).await;
    (id, database::link_token(&link).to_owned())
}

// Recipient rate limits outlive a test schema, including on a local rerun.
async fn member_email(f: &Fixture) -> String {
    let address = format!("member-{}@example.test", f.user);
    f.sql(
        "UPDATE users SET email=$2 WHERE id=$1",
        vec![f.user.into(), address.clone().into()],
    )
    .await;
    address
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_enrollment_is_atomic_and_bound_to_policy_account_and_role() {
    use user_center::service::admission::enrollment::{self, FinalizeInput};
    let f = Fixture::new().await;
    let tenant = org(&f, f.admin).await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let path = format!("/account/tenants/{tenant}/email-invitations");
    f.sql(
        "UPDATE registration_policies SET mode='invite_only'",
        vec![],
    )
    .await;
    let email = format!("invite-{}@example.test", f.user);
    let member = member_email(&f).await;
    let input = format!("{email}\n{member}");
    let v = post_form(
        &router,
        &admin,
        &path,
        &[("csrf_token", &csrf), ("emails", &input), ("role", "admin")],
    )
    .await;
    assert_eq!(v["code"], 0, "{v}");
    let (id, token) = mail_token(&f, &email).await;
    enrollment::verify(&f.state, &token).await.unwrap();
    assert_eq!(
        enrollment::progress(&f.state.db, id).await.unwrap().status,
        "pending_approval"
    );
    let approve = async |reason: &str| {
        post_form(
            &router,
            &admin,
            &format!("/dashboard/enrollments/{id}"),
            &[
                ("csrf_token", &csrf),
                ("action", "approve"),
                ("reason", reason),
            ],
        )
        .await
    };
    assert_eq!(approve(&"批".repeat(501)).await["error"], "invalid_request");
    let v = approve(&"批".repeat(500)).await;
    assert_eq!(v["code"], 0, "{v}");
    assert!(enrollment::lookup(&f.state.db, &token).await.is_err());
    let (_, token) = mail_token(&f, &email).await;
    let finalize = async |join_organization| {
        enrollment::finalize(
            &f.state,
            &token,
            FinalizeInput {
                username: "joining_user",
                password: "ValidPass123!",
                join_organization,
                ..Default::default()
            },
            None,
            None,
        )
        .await
    };
    assert!(finalize(false).await.is_err());
    f.sql(
        "UPDATE tenants SET max_members=1 WHERE id=$1",
        vec![tenant.into()],
    )
    .await;
    assert!(matches!(
        finalize(true).await,
        Err(user_center::service::ManagementError::Invalid(
            "tenant_member_limit"
        ))
    ));
    f.sql(
        "UPDATE tenants SET max_members=2 WHERE id=$1",
        vec![tenant.into()],
    )
    .await;
    let result = finalize(true).await.unwrap();
    assert_eq!(result.tenant_id, Some(tenant));
    assert_eq!(
        user_center::service::organizations::tenant::get(&f.state.db, result.user_id, tenant)
            .await
            .unwrap()
            .role,
        "admin"
    );
    assert!(finalize(true).await.is_err());
    let (bound, key) = mail_token(&f, &member).await;
    f.sql(
        "UPDATE users SET email='other@example.test' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert!(enrollment::lookup(&f.state.db, &key).await.is_err());
    assert_eq!(
        enrollment::progress(&f.state.db, bound)
            .await
            .unwrap()
            .status,
        "revoked"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_admin_can_find_and_revoke_older_member_invitations_only() {
    let f = Fixture::new().await;
    let team = org(&f, f.admin).await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'admin')",
        vec![team.into(), f.user.into()],
    )
    .await;
    let protected = Uuid::now_v7();
    f.sql("INSERT INTO enrollments(id,tenant_id,organization_role,email,invitation,invited_by,token_hash,expires_at)
           SELECT CASE WHEN n=0 THEN $3 ELSE uuidv7() END,$1,CASE WHEN n=0 THEN 'admin' ELSE 'member' END,
               'private-'||n||'@example.test',true,$2,n::text,now()+interval '1 hour'
           FROM generate_series(0,21) n",vec![team.into(), f.admin.into(),protected.into()]).await;
    let router = f.router();
    let (admin, key, _, _) = f.login(f.user).await;
    let path = format!("/account/tenants/{team}");
    let page = get_json(&router, &admin, &format!("{path}?email_page=2")).await;
    assert_eq!(page["data"]["email_total_pages"], 2);
    let rows = page["data"]["email_invitations"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].to_string().contains("private-"));
    assert_eq!(rows[0]["role"], "member");
    let revoke = async |id: &str| {
        post_form(
            &router,
            &admin,
            &format!("{path}/email-invitations/{id}"),
            &[("csrf_token", &key), ("action", "revoke")],
        )
        .await
    };
    assert_eq!(
        revoke(&protected.to_string()).await["error"],
        "enrollment_unavailable"
    );
    assert_eq!(revoke(rows[0]["id"].as_str().unwrap()).await["code"], 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn delegated_email_invitation_binds_workspace_recipient_and_continuation() {
    use user_center::service::admission::enrollment;
    let f = Fixture::new().await;
    let team = org(&f, f.user).await;
    let other = org(&f, f.user).await;
    let address = format!("existing-{team}@example.test");
    f.sql(
        "UPDATE users SET email=$2 WHERE id=$1",
        vec![f.admin.into(), address.clone().into()],
    )
    .await;
    f.sql("UPDATE apps SET tenant_mode='organization'", vec![])
        .await;
    f.sql(
        "UPDATE oauth_clients SET scopes=ARRAY['openid','tenant.manage']",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let (_, _, sid, _) = f.login(f.user).await;
    let plain = f
        .token_for_workspace(sid, &f.client.to_string(), Some(team), "openid")
        .await;
    let manage = f
        .token_for_workspace(sid, &f.client.to_string(), Some(team), "tenant.manage")
        .await;
    let router = f.router();
    let invite = async |tenant: Uuid, token: &str| {
        router
            .clone()
            .oneshot(
                Request::post(format!("/api/tenants/{tenant}/email-invitations"))
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"emails":[address],"role":"member"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    };
    assert_eq!(invite(team, &plain).await, StatusCode::FORBIDDEN);
    assert_eq!(invite(other, &manage).await, StatusCode::FORBIDDEN);
    assert_ne!(invite(team, &manage).await, StatusCode::OK);
    f.sql(
        "UPDATE oauth_clients SET login_uri='https://client.example.test/login'",
        vec![],
    )
    .await;
    assert_eq!(invite(team, &manage).await, StatusCode::OK);
    let (id, token) = mail_token(&f, &address).await;
    enrollment::verify(&f.state, &token).await.unwrap();
    let (browser, csrf, _, _) = f.login(f.admin).await;
    let browser = format!("{browser}; pero_enrollment={token}");
    let proceed = async |action: &str| {
        let view = get_json(&router, &browser, "/sso/register").await;
        post_form(
            &router,
            &browser,
            "/sso/register",
            &[
                ("csrf_token", &csrf),
                ("action", action),
                ("flow", view["data"]["flow"].as_str().unwrap()),
            ],
        )
        .await
    };
    let expected = format!("https://client.example.test/login?tenant_id={team}");
    assert_eq!(proceed("join_organization").await["redirect"], expected);
    assert_eq!(proceed("continue").await["redirect"], expected);
    assert_eq!(proceed("reset").await["redirect"], "/account/applications");
    assert!(
        user_center::service::admission::access::active_app_access(&f.state.db, f.admin, f.app)
            .await
            .unwrap()
            .is_none()
    );
    f.sql(
        "UPDATE enrollments SET expires_at=now()-interval '1 second' WHERE id=$1",
        vec![id.into()],
    )
    .await;
    assert_eq!(
        proceed("continue").await["redirect"],
        format!("/account/tenants/{team}")
    );
    let stale = get_json(&router, &browser, "/sso/register").await;
    assert_eq!(stale["data"]["status"], "completed");
    assert_ne!(stale["data"]["email"], address);
    assert_eq!(stale["data"]["tenant_name"], "");
    f.sql(
        "UPDATE tenant_members SET status='removed' WHERE user_id=$1 AND tenant_id=$2",
        vec![f.admin.into(), team.into()],
    )
    .await;
    assert_eq!(
        proceed("continue").await["redirect"],
        "/account/applications"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_invitations_track_membership_and_account_creation_independently() {
    use user_center::service::{administration::admin, admission::enrollment};
    let f = Fixture::new().await;
    let team = org(&f, f.user).await;
    let (owner, key, _, _) = f.login(f.user).await;
    let actor = database::management_actor(&f.state.db).await;
    let router = f.router();
    let address = format!("join-{team}@example.test");
    f.sql(
        "UPDATE registration_policies SET mode='invite_only'",
        vec![],
    )
    .await;
    let response = post_form(
        &router,
        &owner,
        &format!("/account/tenants/{team}/email-invitations"),
        &[
            ("csrf_token", &key),
            ("emails", &address),
            ("role", "member"),
        ],
    )
    .await;
    assert_eq!(response["code"], 0, "{response}");
    let (id, link) = mail_token(&f, &address).await;
    // Adding/removing a platform role must not revoke the Owner's authority.
    for role in ["admin", "remove"] {
        admin::update_role(&f.state.db, &actor, f.user, role)
            .await
            .unwrap();
    }
    enrollment::verify(&f.state, &link).await.unwrap();
    assert_eq!(
        enrollment::progress(&f.state.db, id).await.unwrap().status,
        "pending_approval"
    );
    let account = Uuid::now_v7();
    f.sql("INSERT INTO users(id, username, email, email_verified_at) VALUES($1,'joined_elsewhere',$2,now())",
          vec![account.into(),address.into()]).await;
    let row = enrollment::progress(&f.state.db, id).await.unwrap();
    assert_eq!(row.invited_account, Some(account));
    assert_eq!(row.status, "ready");
    assert!(f.state.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT 1 FROM approval_history WHERE request_id=$1 AND status='closed' AND reviewer IS NULL",
        [id.into()])).await.unwrap().is_some());
    // Disabling the sender permanently cancels the link and the queued mail.
    f.sql(
        "UPDATE users SET status='disabled' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    f.sql(
        "UPDATE users SET status='active' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert!(enrollment::lookup(&f.state.db, &link).await.is_err());
    assert!(
        f.state
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT 1 FROM notification_outbox WHERE enrollment_id=$1",
                [id.into()]
            ))
            .await
            .unwrap()
            .is_none()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn credential_expiry_rotation_and_policy_updates_do_not_revive_expired_secrets() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let path = format!("/dashboard/clients/{}/credentials", f.client);
    let change = async |revision: &str, days: &str| {
        post_form(
            &router,
            &admin,
            &path,
            &[
                ("csrf_token", &csrf),
                ("owner", "Operations"),
                ("days", days),
                ("revision", revision),
            ],
        )
        .await
    };
    assert_eq!(change("1", "3").await["code"], 0);
    assert_eq!(change("1", "30").await["error"], "policy_conflict");
    let alerts = get_json(&router, &admin, "/dashboard").await;
    assert_eq!(
        alerts["data"]["credential_alerts"][0]["app_id"],
        f.app.to_string()
    );
    let check = async |secret: &str| {
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", secret),
                ("token", "unknown"),
            ]),
        )
        .await
        .0
    };
    assert_eq!(check(&f.secret).await, 200);
    let info = async || {
        get_json(&router, &admin, &format!("/dashboard/apps/{}", f.app)).await["data"]["clients"][0]
            .clone()
    };
    let client = info().await;
    assert!(client["last_secret_use"].is_string(), "{client}");
    assert_eq!(client["credential_owner"], "Operations");
    assert!(!client.to_string().contains(&f.secret));
    assert_eq!(check(&f.secret).await, 200);
    assert_eq!(info().await["last_secret_use"], client["last_secret_use"]);
    let actor = database::management_actor(&f.state.db).await;
    user_center::service::applications::client::credential_policy(
        &f.state.db,
        &actor,
        f.client,
        2,
        "On call",
        3,
    )
    .await
    .unwrap();
    assert_eq!(
        info().await["secret_expires_at"],
        client["secret_expires_at"]
    );
    f.sql(
        "UPDATE oauth_clients SET secret_expires_at=now()-interval '1 minute'",
        vec![],
    )
    .await;
    assert_eq!(check(&f.secret).await, 401);
    assert_eq!(change("3", "0").await["error"], "client_secret_expired");
    let response = post_form(
        &router,
        &admin,
        &format!("/dashboard/clients/{}/rotate-secret", f.client),
        &[("csrf_token", &csrf), ("grace_seconds", "3600")],
    )
    .await;
    let next = response["data"]["secret"].as_str().unwrap();
    assert_eq!(check(&f.secret).await, 401);
    assert_eq!(check(next).await, 200);
    assert_eq!(info().await["secret_ttl_days"], 3);
    f.sql("UPDATE oauth_clients SET secret_expires_at=now()+interval '5 minutes',last_secret_use=now()-interval '1 hour'",vec![]).await;
    let before = info().await;
    let current = user_center::service::applications::client::rotate_secret(
        &f.state.db,
        &actor,
        f.client,
        3600,
    )
    .await
    .unwrap();
    let rotated = info().await;
    assert_eq!(
        rotated["previous_secret_expires_at"],
        before["secret_expires_at"]
    );
    assert_eq!(rotated["last_previous_use"], before["last_secret_use"]);
    assert!(rotated["last_secret_use"].is_null());
    assert_eq!(check(next).await, 200);
    let sampled = info().await;
    assert_ne!(sampled["last_previous_use"], rotated["last_previous_use"]);
    assert!(sampled["last_secret_use"].is_null());
    assert_eq!(check(&current).await, 200);
    user_center::service::applications::client::retire_secret(&f.state.db, &actor, f.client)
        .await
        .unwrap();
    assert_eq!(check(next).await, 401);
    assert!(info().await["last_previous_use"].is_null());
    // An authenticated API call cannot use the old deadline after waiting on
    // a concurrent credential change, even when no usage sample is due.
    use sea_orm::TransactionTrait;
    let change = f.state.db.begin().await.unwrap();
    let blocker = database::row(
        &change,
        "UPDATE oauth_clients SET secret_expires_at=clock_timestamp()-interval '1 second'
         WHERE id=$1 RETURNING pg_backend_pid() AS pid",
        [f.client.into()],
    )
    .await
    .try_get("", "pid")
    .unwrap();
    let (status, ()) = tokio::join!(check(&current), async {
        database::wait_for_lock(&f.state.db, blocker).await;
        change.commit().await.unwrap();
    });
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn delegated_app_operations_never_include_another_app_or_the_global_queue() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let other = Uuid::now_v7();
    let client = Uuid::now_v7();
    f.sql(
        "INSERT INTO apps(id,code,name) VALUES($1,'other','Other')",
        vec![other.into()],
    )
    .await;
    f.sql(
        "INSERT INTO oauth_clients(id,app_id,identifier,type,secret_hash,redirect_uris)
        VALUES($1,$2,'other-client','confidential','test-hash',ARRAY['https://other.test/cb'])",
        vec![client.into(), other.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2),($1,$3)",
        vec![f.user.into(), f.app.into(), other.into()],
    )
    .await;
    f.sql("UPDATE oauth_clients SET account_sync_enabled=true,account_sync_uri='https://rp.test/sync'",vec![]).await;
    f.sql(
        "UPDATE account_sync_deliveries SET attempts=1,next_attempt_at=now()+interval '1 hour'",
        vec![],
    )
    .await;
    let foreign: Uuid = f
        .row(
            "SELECT id FROM account_sync_deliveries WHERE client_id=$1 LIMIT 1",
            [client.into()],
        )
        .await
        .try_get("", "id")
        .unwrap();
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    f.sql("INSERT INTO admin_app_permissions(user_id,app_id,permission) SELECT $1,$2,unnest(ARRAY['apps.read','clients.read','clients.diagnose','deliveries.read'])",vec![f.admin.into(),f.app.into()]).await;
    let get = async |id: Uuid, path: &str| {
        call(
            &router,
            &admin,
            &format!("/dashboard/apps/{id}/{path}"),
            None,
        )
        .await
    };
    let (_, _, sid, _) = f.login(f.user).await;
    let _token = f.token(sid).await;
    let activity =
        || async { get(f.app, "integration").await.1["data"]["active_sessions"].clone() };
    assert_eq!(activity().await, 1);
    f.sql("UPDATE user_app_access SET explicit_until=now()-interval '1 second',
                direct_granted_at=now()-interval '2 days',direct_expires_at=now()-interval '1 second'
           WHERE app_id=$1",vec![f.app.into()]).await;
    assert_eq!(activity().await, 0);
    assert_ne!(get(other, "integration").await.0, 200);
    assert_ne!(
        call(&router, &admin, "/dashboard/account-sync-deliveries", None)
            .await
            .0,
        200
    );
    let deliveries = "deliveries/account-sync";
    let (status, view, _) = get(f.app, deliveries).await;
    assert_eq!(status, 200, "{view}");
    assert!(view["summary"].is_null());
    let events = view["rows"].as_array().unwrap();
    assert!(!events.is_empty());
    for row in events {
        assert_eq!(row["identifier"], f.client.to_string());
        assert!(row.get("user_id").is_none());
    }
    let retry = async |event: &str| {
        call(
            &router,
            &admin,
            &format!("/dashboard/apps/{}/{deliveries}/{event}/retry", f.app),
            Some(&[("csrf_token", &csrf)]),
        )
        .await
    };
    let mine = events[0]["id"].as_str().unwrap();
    assert_eq!(retry(mine).await.0, 403);
    f.sql(
        "INSERT INTO admin_app_permissions VALUES($1,$2,'deliveries.retry')",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    assert_eq!(
        retry(&foreign.to_string()).await.1["error"],
        "notification_not_retryable"
    );
    assert_eq!(retry(mine).await.1["code"], 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn repeated_reviews_have_separate_decisions_and_authorized_history() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let (member, key, _, _) = f.login(f.user).await;
    let router = f.router();
    let org = org(&f, f.user).await;
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_access='restricted'",
        vec![],
    )
    .await;
    f.sql(
        "UPDATE registration_policies SET approval_required=true",
        vec![],
    )
    .await;
    let submit = format!("/account/tenants/{org}/applications/{}", f.app);
    let review = format!("/dashboard/tenants/{org}/applications/{}", f.app);
    let list =
        async |q: &str| get_json(&router, &admin, &format!("/dashboard/approvals?{q}")).await;
    for action in ["reject", "approve"] {
        let v = post_form(
            &router,
            &member,
            &submit,
            &[
                ("csrf_token", &key),
                ("action", "request"),
                ("request_note", "business need"),
            ],
        )
        .await;
        assert_eq!(v["code"], 0, "{v}");
        let pending = list("kind=organization&q=Team").await;
        let row = &pending["data"]["review"]["items"][0];
        assert_eq!(row["note"], "business need", "{pending}");
        let id = row["request_id"].as_str().unwrap();
        let v = post_form(
            &router,
            &admin,
            &review,
            &[
                ("csrf_token", &csrf),
                ("action", action),
                ("request_id", id),
                ("reason", "reviewed"),
            ],
        )
        .await;
        assert_eq!(v["code"], 0, "{v}");
    }
    let personal = format!("/account/applications/{}", f.app);
    call(
        &router,
        &member,
        &personal,
        Some(&[("csrf_token", &key), ("action", "join")]),
    )
    .await;
    let queue = list("kind=join").await;
    let id = queue["data"]["review"]["items"][0]["request_id"]
        .as_str()
        .unwrap();
    call(
        &router,
        &admin,
        &format!("/dashboard/apps/{}/members", f.app),
        Some(&[
            ("csrf_token", &csrf),
            ("action", "reject"),
            ("request_id", id),
            ("reason", "insufficient"),
        ]),
    )
    .await;
    let history = list("status=history").await;
    let team_history = list("status=history&q=team").await;
    assert_eq!(
        team_history["data"]["review"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        list("status=history&q=absent").await["data"]["review"]["items"],
        json!([])
    );
    assert_eq!(
        history["data"]["review"]["items"].as_array().unwrap().len(),
        3,
        "{history}"
    );
    let mine = || async {
        get_json(&router, &member, "/account/requests?history_page=1").await["data"]["history"]["items"]
            .clone()
    };
    assert_eq!(mine().await[0]["reason"], "insufficient");
    assert_eq!(mine().await[1]["reason"], "reviewed");
    f.sql(
        "UPDATE tenant_members SET status='removed' WHERE tenant_id=$1 AND user_id=$2",
        vec![org.into(), f.user.into()],
    )
    .await;
    assert_eq!(mine().await.as_array().unwrap().len(), 1);
    f.sql(
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    f.sql(
        "INSERT INTO admin_app_permissions(user_id,app_id,permission)
           SELECT $1,$2,unnest(ARRAY['apps.read','apps.members.read','apps.members.manage'])",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    let delegated = list("status=history").await;
    assert_eq!(
        delegated["data"]["review"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(delegated["data"]["review"]["items"][0]["kind"], "join");
    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'admin')",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(
        list("status=history&q=workflow_user").await["data"]["review"]["items"],
        json!([])
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn suspending_an_owner_closes_their_request_and_retires_temporary_mfa_credentials() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let team = org(&f, f.user).await;
    f.sql(
        "UPDATE apps SET tenant_mode='both',organization_access='restricted'",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![team.into(), f.admin.into()],
    )
    .await;
    let request = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenant_app_requests(tenant_id,app_id,request_id,requested_by,status)
           VALUES($1,$2,$3,$4,'pending')",
        vec![team.into(), f.app.into(), request.into(), f.user.into()],
    )
    .await;
    f.sql("INSERT INTO user_mfa(user_id,secret_enc,enabled,assisted_recovery_hash,assisted_recovery_expires_at)
           VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')),true,'temporary',now()+interval '15 minutes')",
        vec![f.user.into()]).await;

    for status in ["disabled", "active"] {
        let result = post_form(
            &router,
            &admin,
            &format!("/dashboard/users/{}/set-status", f.user),
            &[("csrf_token", &csrf), ("status", status)],
        )
        .await;
        assert_eq!(result["code"], 0, "{result}");
    }
    let review = format!("/dashboard/tenants/{team}/applications/{}", f.app);
    let decision = post_form(
        &router,
        &admin,
        &review,
        &[
            ("csrf_token", &csrf),
            ("action", "approve"),
            ("request_id", &request.to_string()),
        ],
    )
    .await;
    assert_eq!(decision["error"], "request_not_pending", "{decision}");
    let history = f
        .row(
            "SELECT status FROM approval_history WHERE request_id=$1",
            [request.into()],
        )
        .await;
    assert_eq!(history.try_get::<String>("", "status").unwrap(), "closed");
    let factor = security::factor(&f.state.db, f.user)
        .await
        .unwrap()
        .unwrap();
    assert!(factor.enabled && factor.assisted_recovery_hash.is_none());

    let submit = format!("/account/tenants/{team}/applications/{}", f.app);
    let result = post_form(
        &router,
        &admin,
        &submit,
        &[("csrf_token", &csrf), ("action", "request")],
    )
    .await;
    assert_eq!(result["code"], 0, "{result}");
    let row = f
        .row(
            "SELECT requested_by FROM tenant_app_requests WHERE tenant_id=$1 AND status='pending'",
            [team.into()],
        )
        .await;
    assert_eq!(row.try_get::<Uuid>("", "requested_by").unwrap(), f.admin);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn transfers_reconcile_once_and_offboarding_requires_handoff_and_a_live_preview() {
    let f = Fixture::new().await;
    let (admin, csrf) = f.admin_login().await;
    let router = f.router();
    let endpoint = format!("/dashboard/users/{}/lifecycle", f.user);
    let old = Uuid::now_v7();
    let new = Uuid::now_v7();
    for group in [old, new] {
        f.sql("INSERT INTO access_groups(id,name,code,status,created_by) VALUES($1,'team',$2,'active',$3)",vec![group.into(),group.to_string().into(),f.admin.into()]).await;
        f.sql(
            "INSERT INTO access_group_apps(group_id,app_id,granted_by) VALUES($1,$2,$3)",
            vec![group.into(), f.app.into(), f.admin.into()],
        )
        .await;
    }
    let current =
        || async { get_json(&router, &admin, &endpoint).await["data"]["current"].clone() };
    let post = async |change: &Value| {
        post_form(
            &router,
            &admin,
            &endpoint,
            &[("csrf_token", &csrf), ("change", &change.to_string())],
        )
        .await
    };
    let prepared = async |mut action: Value| {
        let result = post(&action).await;
        assert!(result["data"]["preview_digest"].is_string(), "{result}");
        action["preview_digest"] = result["data"]["preview_digest"].clone();
        action
    };
    let onboard = prepared(json!({"add_group":old,"reason":"new assignment"})).await;
    assert_eq!(current().await["groups"], json!([]));
    let mut expired = onboard.clone();
    expired["preview_digest"] = json!("0.invalid");
    assert_eq!(post(&expired).await["error"], "access_preview_changed");
    assert_eq!(post(&onboard).await["code"], 0);
    let (_, _, sid, _) = f.login(f.user).await;
    let credential = f.token(sid).await;
    let a = org(&f, f.admin).await;
    let b = org(&f, f.admin).await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$3,'member'),($2,$3,'admin')",
        vec![a.into(), b.into(), f.user.into()],
    )
    .await;
    let invalid =
        json!({"remove_groups":[old],"leave":[a,Uuid::now_v7()],"reason":"stale membership"});
    assert_eq!(post(&invalid).await["error"], "forbidden");
    let transfer =
        prepared(json!({"remove_groups":[old],"add_group":new,"leave":[a,b],"reason":"move"}))
            .await;
    assert_eq!(
        current().await["organizations"].as_array().unwrap().len(),
        2
    );
    f.sql(
        "UPDATE users SET updated_at=clock_timestamp() WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(post(&transfer).await["error"], "access_preview_changed");
    let transfer =
        prepared(json!({"remove_groups":[old],"add_group":new,"leave":[a,b],"reason":"move"}))
            .await;
    assert_eq!(post(&transfer).await["code"], 0);
    assert_eq!(current().await["organizations"], json!([]));
    assert!(
        active_access(&f.state, &credential)
            .await
            .unwrap()
            .is_some()
    );
    let team = org(&f, f.user).await;
    let depart = json!({"offboard":true,"reason":"offboarding"});
    assert_eq!(
        post(&json!({"leave":[team],"reason":"move"})).await["error"],
        "last_tenant_owner"
    );
    assert_eq!(post(&depart).await["error"], "last_tenant_owner");
    assert_eq!(current().await["organizations"][0]["handoff"], true);
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![team.into(), f.admin.into()],
    )
    .await;
    let mut stale = prepared(depart.clone()).await;
    stale["confirmation"] = json!("workflow_user");
    f.sql(
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'admin')",
        vec![f.user.into()],
    )
    .await;
    assert_eq!(post(&stale).await["error"], "access_preview_changed");
    assert!(
        active_access(&f.state, &credential)
            .await
            .unwrap()
            .is_some()
    );
    f.sql(
        "INSERT INTO user_mfa(user_id,secret_enc,setup_session) VALUES($1,'draft',$2)",
        vec![f.user.into(), sid.into()],
    )
    .await;
    let mut confirmed = prepared(depart).await;
    assert_eq!(post(&confirmed).await["error"], "confirmation_mismatch");
    confirmed["confirmation"] = json!("workflow_user");
    assert_eq!(post(&confirmed).await["code"], 0);
    assert!(
        active_access(&f.state, &credential)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(current().await["status"], "disabled");
    assert!(
        security::factor(&f.state.db, f.user)
            .await
            .unwrap()
            .is_none()
    );
    f.sql(
        "UPDATE users SET status='active' WHERE id=$1",
        vec![f.user.into()],
    )
    .await;
    let view = current().await;
    assert_eq!(view["groups"], json!([]));
    assert!(view["admin"].is_null());
    assert_eq!(view["organizations"], json!([]));
    assert_eq!(view["apps"][0]["access"]["origin"], "blocked");
    assert_eq!(view["sessions"], 0);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL, Redis and Chromium"]
async fn browser_invitation_review_and_departure() {
    if std::env::var("PERO_BROWSER_TEST").as_deref() != Ok("1") {
        return;
    }
    let mut f = Fixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let cfg = std::sync::Arc::make_mut(&mut f.state.config);
    cfg.frontend.static_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../frontend/dist").into();
    cfg.sso.base_url = base.clone();
    let address = member_email(&f).await;
    let (admin, csrf) = f.admin_login().await;
    let (_, _, _, member) = f.login(f.user).await;
    let team = org(&f, f.admin).await;
    f.sql(
        "UPDATE registration_policies SET approval_required=true",
        vec![],
    )
    .await;
    let router = f.router();
    let v = post_form(
        &router,
        &admin,
        &format!("/account/tenants/{team}/email-invitations"),
        &[
            ("csrf_token", &csrf),
            ("emails", &address),
            ("role", "member"),
        ],
    )
    .await;
    assert_eq!(v["code"], 0, "{v}");
    let (_, link) = mail_link(&f, &address).await;
    let service = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        tokio::process::Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../frontend/tests/backend-governance.cjs"
            ))
            .env("PERO_BROWSER_URL", base)
            .env("MEMBER_ID", f.user.to_string())
            .env("APP_ID", f.app.to_string())
            .env("TEAM_ID", team.to_string())
            .env(
                "ADMIN_SESSION",
                admin
                    .split("; ")
                    .find_map(|s| s.strip_prefix("pero_sso="))
                    .unwrap(),
            )
            .env("MEMBER_SESSION", member)
            .env("INVITE", link.as_str())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    service.abort();
    f.cleanup().await;
    let output = result.unwrap().unwrap();
    assert!(
        output.status.success(),
        "governance failed at stage {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn fresh_credentials_have_an_issue_time_and_approval_history_only_records_decisions() {
    let f = Fixture::new().await;
    let request = Uuid::now_v7();
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id) VALUES($1,$2,$3)",
        vec![request.into(), f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,require_mfa) VALUES($1,$2,true)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let (admin, csrf) = f.admin_login().await;
    let (member, _, _, _) = f.login(f.user).await;
    let router = f.router();
    let portal = get_json(
        &router,
        &member,
        &format!("/account/applications?app={}", f.app),
    )
    .await;
    assert_eq!(portal["data"]["selected_app"]["require_mfa"], true);
    assert_eq!(portal["data"]["selected_app"]["enforce_mfa"], false);
    let v = get_json(&router, &admin, &format!("/dashboard/apps/{}", f.app)).await;
    let client = &v["data"]["clients"][0];
    assert_eq!(client["secret_ttl_days"], 0);
    assert!(client["secret_issued_at"].is_string());
    assert_eq!(
        call(
            &router,
            "",
            "/api/oauth2/introspect",
            Some(&[
                ("client_id", &f.client.to_string()),
                ("client_secret", &f.secret),
                ("token", "unknown")
            ])
        )
        .await
        .0,
        200
    );
    let history = || async {
        get_json(&router, &admin, "/dashboard/approvals?status=history").await["data"]["review"]["items"]
            .clone()
    };
    assert_eq!(history().await, json!([]));
    let v = post_form(
        &router,
        &admin,
        &format!("/dashboard/apps/{}/members", f.app),
        &[
            ("csrf_token", &csrf),
            ("action", "reject"),
            ("request_id", &request.to_string()),
        ],
    )
    .await;
    assert_eq!(v["code"], 0);
    assert_eq!(history().await[0]["request_id"], request.to_string());
    f.sql(
        "UPDATE approval_history SET created_at=now()-interval '366 days'",
        vec![],
    )
    .await;
    user_center::db::helper::cleanup::clean_audit_events(&f.state.db, 0)
        .await
        .unwrap();
    assert_eq!(history().await.as_array().unwrap().len(), 1);
    user_center::db::helper::cleanup::clean_audit_events(&f.state.db, 365)
        .await
        .unwrap();
    assert_eq!(history().await, json!([]));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn organization_access_waits_for_the_required_factor() {
    let f = Fixture::new().await;
    let team = org(&f, f.user).await;
    f.sql(
        "UPDATE apps SET tenant_mode='organization',organization_auto_access=true",
        vec![],
    )
    .await;
    let (browser, _, sid, _) = f.login(f.user).await;
    let router = f.router();
    let authorize = format!(
        "/oauth2/authorize?client_id={}&tenant_id={team}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    for (required, prompt) in [(true, ""), (false, "&prompt=mfa")] {
        f.sql("UPDATE apps SET enforce_mfa=$1", vec![required.into()])
            .await;
        let result = get_json(&router, &browser, &format!("{authorize}{prompt}")).await;
        assert!(
            result["redirect"]
                .as_str()
                .unwrap()
                .starts_with("/account/security?"),
            "{result}"
        );
        assert!(
            f.state
                .db
                .query_one_raw(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT 1 FROM user_app_access"
                ))
                .await
                .unwrap()
                .is_none(),
            "an abandoned challenge must not activate membership"
        );
    }
    f.sql("UPDATE apps SET enforce_mfa=true", vec![]).await;
    f.sql(
        "UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=now() WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    assert_eq!(
        get_json(&router, &browser, &authorize).await["redirect"],
        "/sso/consent"
    );
    assert!(
        user_center::service::admission::access::active_app_access(&f.state.db, f.user, f.app)
            .await
            .unwrap()
            .is_some()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn device_and_first_login_require_the_app_factor_before_granting_access() {
    let f = Fixture::new().await;
    f.sql("UPDATE apps SET enforce_mfa=true", vec![]).await;
    f.sql("INSERT INTO registration_policies(app_id,mode,approval_required,first_login_auto_access) VALUES($1,'self_service',false,true)",vec![f.app.into()]).await;
    f.sql("INSERT INTO oauth_clients(app_id,identifier,type,redirect_uris,grant_types) VALUES($1,'console','public','{}',ARRAY['urn:ietf:params:oauth:grant-type:device_code']::text[])",vec![f.app.into()]).await;
    let router = f.router();
    let (member, key, _, _) = f.login(f.user).await;
    let authorize = format!(
        "/oauth2/authorize?client_id={}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid",
        f.client
    );
    let browser = get_json(&router, &member, &authorize).await;
    assert!(
        browser["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/account/security?")
    );
    let start = post_form(
        &router,
        "",
        "/api/oauth2/device_authorization",
        &[("client_id", "console")],
    )
    .await;
    let check = || async {
        let result = post_form(
            &router,
            &member,
            "/device",
            &[
                ("action", "lookup"),
                ("csrf_token", &key),
                ("user_code", start["user_code"].as_str().unwrap()),
            ],
        )
        .await;
        let preview = &result["data"]["preview"];
        assert_eq!(preview["setup_mfa"], true, "{result}");
        let decision = post_form(
            &router,
            &member,
            "/device",
            &[
                ("action", "allow"),
                ("csrf_token", &key),
                ("token", preview["token"].as_str().unwrap()),
                ("tenant_id", preview["choices"][0]["id"].as_str().unwrap()),
            ],
        )
        .await;
        assert_eq!(decision["error"], "invalid_device_code", "{decision}");
    };
    check().await;
    assert!(
        f.state
            .db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT 1 FROM user_app_access"
            ))
            .await
            .unwrap()
            .is_none()
    );
    // A personal preference still applies after the platform requirement is lifted.
    f.sql("UPDATE apps SET enforce_mfa=false", vec![]).await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,require_mfa) VALUES($1,$2,true)",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    check().await;
    let actor = database::management_actor(&f.state.db).await;
    for required in [true, false] {
        user_center::service::applications::app::set_mfa(&f.state.db, &actor, f.app, required)
            .await
            .unwrap();
    }
    assert!(
        f.state
            .db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT 1 FROM device_authorizations WHERE status='denied'"
            ))
            .await
            .unwrap()
            .is_some()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn invitation_rotation_expiry_and_loss_of_authority_cancel_delivery() {
    use user_center::service::admission::enrollment;
    let f = Fixture::new().await;
    let (admin, key) = f.admin_login().await;
    let team = org(&f, f.admin).await;
    let router = f.router();
    let path = format!("/account/tenants/{team}/email-invitations");
    let invite = async |emails: &str| {
        post_form(
            &router,
            &admin,
            &path,
            &[("csrf_token", &key), ("role", "admin"), ("emails", emails)],
        )
        .await
    };
    let address = format!("batch-{}@example.test", team);
    let second = format!("new-{}@example.test", team);
    assert_eq!(invite(&address).await["code"], 0);
    let (id, old) = mail_token(&f, &address).await;
    assert_eq!(
        invite(&format!("{second},{address}")).await["error"],
        "enrollment_invitation_exists"
    );
    let pending = || async {
        f.row("SELECT count(*) AS count FROM notification_outbox", [])
            .await
            .try_get::<i64>("", "count")
            .unwrap()
    };
    assert_eq!(pending().await, 1);
    let manage = async |action: &str| {
        post_form(
            &router,
            &admin,
            &format!("{path}/{id}"),
            &[("csrf_token", &key), ("action", action)],
        )
        .await
    };
    assert_eq!(manage("resend").await["error"], "rate_limited");
    f.sql(
        "UPDATE enrollments SET last_sent_at=now()-interval '2 minutes'",
        vec![],
    )
    .await;
    assert_eq!(manage("resend").await["code"], 0);
    let (_, new) = mail_token(&f, &address).await;
    assert_ne!(new, old);
    assert!(enrollment::verify(&f.state, &old).await.is_err());
    // Initial send, duplicate batch and first resend used the invitation quota.
    f.sql(
        "UPDATE enrollments SET last_sent_at=now()-interval '2 minutes'",
        vec![],
    )
    .await;
    assert_eq!(manage("resend").await["error"], "rate_limited");
    let response = post_form(
        &router,
        &admin,
        &format!("/dashboard/enrollments/{id}"),
        &[("csrf_token", &key), ("action", "resend")],
    )
    .await;
    assert_eq!(response["error"], "rate_limited", "{response}");
    assert_eq!(mail_token(&f, &address).await.1, new);
    f.sql(
        "UPDATE tenant_members SET role='admin' WHERE tenant_id=$1",
        vec![team.into()],
    )
    .await;
    assert!(enrollment::verify(&f.state, &new).await.is_err());
    assert_eq!(pending().await, 0);
    f.sql(
        "UPDATE tenant_members SET role='owner' WHERE tenant_id=$1",
        vec![team.into()],
    )
    .await;
    assert!(enrollment::verify(&f.state, &new).await.is_err());
    assert_eq!(invite(&second).await["code"], 0);
    let (_, expire) = mail_token(&f, &second).await;
    f.sql(
        "UPDATE enrollments SET expires_at=now()-interval '1 second'",
        vec![],
    )
    .await;
    assert!(enrollment::verify(&f.state, &expire).await.is_err());
    user_center::db::helper::cleanup::clean_enrollments(&f.state.db)
        .await
        .unwrap();
    assert_eq!(pending().await, 0);
    f.cleanup().await;
}

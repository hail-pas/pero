use super::*;
use sea_orm::TransactionTrait;

const BOX: &str = "/account/messages";
const SUMMARY: &str = "/account/messages/summary";

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn expired_term_cannot_replace_the_original_approval_record() {
    use user_center::service::{ManagementError, application_request};

    let f = Fixture::new().await;
    let session = database::account_session(&f.state, f.user).await;
    let original = Uuid::now_v7();
    f.sql(
        "UPDATE registration_policies SET approval_required=true",
        vec![],
    )
    .await;
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id,status,decided_by)
         VALUES($1,$2,$3,'approved',$4)",
        vec![original.into(), f.user.into(), f.app.into(), f.admin.into()],
    )
    .await;
    // The form was valid at parsing time, but the deadline passed before admission.
    let result = application_request::submit_term(
        &f.state,
        &session,
        f.app,
        application_request::RequestTerm {
            until: Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1)),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(ManagementError::Invalid("invalid_expiry"))
    ));
    let records = application_request::for_applicant(&f.state.db, f.user, Some(original))
        .await
        .unwrap();
    assert_eq!(records[0].status, "approved");
    // A sub-microsecond extension would violate the renewal constraint in PostgreSQL.
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,direct_expires_at,explicit_until)
         VALUES ($1,$2,'2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let router = user_center::router::build(f.state.clone());
    let (status, response, _) = call(
        &router,
        &cookies,
        &format!("/account/applications/{}", f.app),
        Some(&[
            ("csrf_token", &csrf),
            ("action", "renew"),
            ("requested_until", "2099-01-01T00:00:00.000000001Z"),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response["error"], "invalid_expiry");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn expired_target_or_removed_membership_cannot_authorize_actions() {
    let f = Fixture::new().await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let router = user_center::router::build(f.state.clone());
    let tenant = Uuid::now_v7();
    let request = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Private team')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'member')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    f.sql("INSERT INTO tenant_app_requests(tenant_id,app_id,request_id,requested_by,status) VALUES($1,$2,$3,$4,'pending')",vec![tenant.into(),f.app.into(),request.into(),f.user.into()]).await;
    f.sql("UPDATE tenant_app_requests SET status='rejected',reviewed_by=$1,reviewed_at=now() WHERE request_id=$2",vec![f.admin.into(),request.into()]).await;
    let url = format!("/account/requests?request={request}");
    assert_eq!(
        call(&router, &cookies, &url, None).await.1["data"]["applications"][0]["id"],
        request.to_string()
    );
    let (_, page, _) = call(&router, &cookies, BOX, None).await;
    let id = page["data"]["rows"][0]["id"].as_str().unwrap();
    f.sql(
        "DELETE FROM tenant_members WHERE tenant_id=$1 AND user_id=$2",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, &url, None).await.1["data"]["applications"],
        json!([])
    );
    assert_eq!(
        call(&router, &cookies, BOX, None).await.1["data"]["rows"],
        json!([])
    );
    assert_eq!(
        call(&router, &cookies, SUMMARY, None).await.1["data"]["unread_count"],
        0
    );
    for action in ["archive", "read", "restore"] {
        assert_eq!(
            call(
                &router,
                &cookies,
                BOX,
                Some(&[("csrf_token", &csrf), ("action", action), ("id", id)])
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    // Rejoining restores visibility, not consent to an earlier mark-all action.
    f.sql(
        "INSERT INTO inbox_messages(user_id,kind) VALUES($1,'password_changed')",
        vec![f.user.into()],
    )
    .await;
    let (_, hidden, _) = call(&router, &cookies, BOX, None).await;
    let first = hidden["data"]["rows"][0]["id"].as_str().unwrap();
    let snapshot = hidden["data"]["snapshot"].as_str().unwrap();
    f.sql("INSERT INTO tenant_members(tenant_id,user_id,role,status) VALUES($1,$2,'member','removed')",vec![tenant.into(),f.user.into()]).await;
    f.sql(
        "UPDATE tenant_members SET status='active' WHERE tenant_id=$1 AND user_id=$2",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    let (_, read, _) = call(
        &router,
        &cookies,
        BOX,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "read_snapshot"),
            ("id", first),
            ("snapshot", snapshot),
        ]),
    )
    .await;
    assert_eq!(read["code"], 0);
    let (_, unread, _) = call(&router, &cookies, "/account/messages?unread=true", None).await;
    assert_eq!(unread["data"]["rows"][0]["id"], id);
    assert_eq!(unread["data"]["rows"].as_array().unwrap().len(), 1);
    f.sql(
        "UPDATE tenant_members SET status='removed' WHERE tenant_id=$1 AND user_id=$2",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    f.sql("INSERT INTO user_app_access(user_id,app_id,explicit_until,direct_expires_at) VALUES($1,$2,now()+interval '2 hours',now()+interval '2 hours')",vec![f.user.into(),f.app.into()]).await;
    f.sql("INSERT INTO inbox_messages(user_id,app_id,kind,deadline) SELECT user_id,app_id,'app_access_expiring',explicit_until FROM user_app_access WHERE user_id=$1 AND app_id=$2",vec![f.user.into(),f.app.into()]).await;
    let (_, page, _) = call(&router, &cookies, BOX, None).await;
    let row = &page["data"]["rows"][0];
    assert_eq!(row["target_id"], f.app.to_string());
    f.sql("UPDATE user_app_access SET explicit_until=now()+interval '1 hour',direct_expires_at=now()+interval '1 hour' WHERE user_id=$1 AND app_id=$2",vec![f.user.into(),f.app.into()]).await;
    assert_eq!(
        call(&router, &cookies, SUMMARY, None).await.1["data"]["unread_count"],
        0
    );
    let application = format!("/account/applications/{}", f.app);
    for action in ["reminder_renew", "reminder_join", "reminder_direct"] {
        let (_, missing, _) = call(
            &router,
            &cookies,
            &application,
            Some(&[("csrf_token", &csrf), ("action", action)]),
        )
        .await;
        assert_eq!(missing["error"], "invalid_request");
        let (status, result, _) = call(
            &router,
            &cookies,
            &application,
            Some(&[
                ("csrf_token", &csrf),
                ("action", action),
                ("requested_until", "2099-01-01T00:00:00Z"),
                ("reminder_id", row["id"].as_str().unwrap()),
            ]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(result["error"], "reminder_changed");
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn read_snapshot_skips_reactivated_reminders_and_invitations() {
    let f = Fixture::new().await;
    let (cookies, csrf, _, _) = f.login(f.user).await;
    let router = user_center::router::build(f.state.clone());
    let tenant = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Team')",
        vec![tenant.into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,expires_at)
         VALUES($1,$2,'member',now()+interval '1 day')",
        vec![tenant.into(), f.user.into()],
    )
    .await;
    f.sql(
        "INSERT INTO user_app_access(user_id,app_id,explicit_until,direct_expires_at)
         VALUES($1,$2,now()+interval '2 hours',now()+interval '2 hours')",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO inbox_messages(user_id,app_id,kind,deadline)
         SELECT user_id,app_id,'app_access_expiring',explicit_until FROM user_app_access
         WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    f.sql(
        "INSERT INTO inbox_messages(user_id,kind) VALUES($1,'password_changed')",
        vec![f.user.into()],
    )
    .await;
    // A logical dump can contain source transaction IDs ahead of the target.
    // The repair must make old mail readable without weakening later changes.
    f.state
        .db
        .execute_unprepared(
            "UPDATE inbox_messages SET published_xid='9000000000000';
         UPDATE tenant_members SET active_since_xid='9000000000000';
         UPDATE apps SET inbox_visible_xid='9000000000000';
         UPDATE tenants SET inbox_visible_xid='9000000000000';
         UPDATE user_app_access SET inbox_visible_xid='9000000000000';",
        )
        .await
        .unwrap();
    const RESTORE: &str = include_str!("../../../../scripts/restore-inbox-visibility.sql");
    f.state.db.execute_unprepared(RESTORE).await.unwrap();
    f.state.db.execute_unprepared(RESTORE).await.unwrap();
    let confirm = async |page: &Value, remaining: i64| {
        let (_, updated, _) = call(
            &router,
            &cookies,
            BOX,
            Some(&[
                ("csrf_token", &csrf),
                ("action", "read_snapshot"),
                ("id", page["data"]["rows"][0]["id"].as_str().unwrap()),
                ("snapshot", page["data"]["snapshot"].as_str().unwrap()),
            ]),
        )
        .await;
        assert_eq!(updated["code"], 0);
        let (_, summary, _) = call(&router, &cookies, SUMMARY, None).await;
        assert_eq!(summary["data"]["unread_count"], remaining);
    };
    let set_active = async |status: &str| {
        f.sql(
            "UPDATE apps SET status=$2::common_status WHERE id=$1",
            vec![f.app.into(), status.into()],
        )
        .await;
        f.sql(
            "UPDATE tenants SET status=$2 WHERE id=$1",
            vec![tenant.into(), status.into()],
        )
        .await;
    };
    set_active("disabled").await;
    let (_, hidden, _) = call(&router, &cookies, "/account/messages?unread=true", None).await;
    assert_eq!(hidden["data"]["rows"].as_array().unwrap().len(), 1);
    set_active("active").await;
    confirm(&hidden, 2).await;

    // Restore the exact same deadline after confirmation. The invitation is
    // unaffected and can be marked read, even after a no-op status update.
    f.sql(
        "UPDATE user_app_access SET explicit_until=direct_expires_at + interval '1 hour'
         WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    let (_, changed, _) = call(&router, &cookies, BOX, None).await;
    set_active("active").await;
    f.sql(
        "UPDATE user_app_access SET explicit_until=direct_expires_at
         WHERE user_id=$1 AND app_id=$2",
        vec![f.user.into(), f.app.into()],
    )
    .await;
    confirm(&changed, 1).await;
    let (_, fresh, _) = call(&router, &cookies, "/account/messages?unread=true", None).await;
    assert_eq!(fresh["data"]["rows"][0]["kind"], "app_access_expiring");
    confirm(&fresh, 0).await;
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn read_all_excludes_late_commits_and_is_bound_to_the_session() {
    let f = Fixture::new().await;
    let (cookies, csrf, sid, _) = f.login(f.user).await;
    let (other, other_csrf, _, _) = f.login(f.user).await;
    let router = user_center::router::build(f.state.clone());
    let pending = f.state.db.begin().await.unwrap();
    pending
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO inbox_messages(id,user_id,kind)
             VALUES('01900000-0000-7000-8000-000000000001',$1,'contact_changed')",
            [f.user.into()],
        ))
        .await
        .unwrap();
    f.sql("INSERT INTO inbox_messages(user_id,kind) SELECT $1,'password_changed' FROM generate_series(1,23)", vec![f.user.into()]).await;
    let (_, page, _) = call(&router, &cookies, BOX, None).await;
    let rows = page["data"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 20);
    let id = rows[0]["id"].as_str().unwrap();
    let snapshot = page["data"]["snapshot"].as_str().unwrap();
    pending.commit().await.unwrap();
    // Same live payload, account and cursor, but signed before visibility tracking.
    let old_key = pero_utils::crypto::hmac_sha256(
        format!("inbox/read/{sid}/{id}").as_bytes(),
        f.state
            .config
            .sso
            .cookie_signing_secret
            .expose_secret()
            .as_bytes(),
    );
    let (payload, _) = snapshot.rsplit_once('.').unwrap();
    let signature = pero_utils::crypto::hmac_sha256(payload.as_bytes(), old_key.as_bytes());
    let old_snapshot = format!("{payload}.{signature}");
    let (_, rejected, _) = call(
        &router,
        &cookies,
        BOX,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "read_snapshot"),
            ("id", id),
            ("snapshot", &old_snapshot),
        ]),
    )
    .await;
    assert_eq!(rejected["error"], "invalid_request");
    let (_, summary, _) = call(&router, &cookies, SUMMARY, None).await;
    assert_eq!(summary["data"]["unread_count"], 24);
    f.sql(
        "INSERT INTO inbox_messages(user_id,kind) VALUES($1,'sessions_revoked')",
        vec![f.user.into()],
    )
    .await;
    for (jar, token, valid) in [
        (&other, &other_csrf, false),
        (&cookies, &csrf, true),
        (&cookies, &csrf, true),
    ] {
        let (_, updated, _) = call(
            &router,
            jar,
            BOX,
            Some(&[
                ("csrf_token", token),
                ("action", "read_snapshot"),
                ("id", id),
                ("snapshot", snapshot),
            ]),
        )
        .await;
        assert_eq!(updated["code"] == 0, valid);
        let (_, summary, _) = call(&router, jar, SUMMARY, None).await;
        assert_eq!(summary["data"]["unread_count"], if valid { 2 } else { 25 });
    }
    let (_, unread, _) = call(&router, &cookies, "/account/messages?unread=true", None).await;
    assert_eq!(unread["data"]["rows"][1]["kind"], "contact_changed");
    // Legacy forms still apply their cursor, but a missing signed confirmation
    // must not silently downgrade the newer command to the legacy operation.
    for (action, expected) in [("read_snapshot", 2), ("read_all", 1)] {
        let (_, updated, _) = call(
            &router,
            &cookies,
            BOX,
            Some(&[("csrf_token", &csrf), ("action", action), ("id", id)]),
        )
        .await;
        if action == "read_snapshot" {
            assert_eq!(updated["error"], "invalid_request");
        } else {
            assert_eq!(updated["code"], 0);
        }
        let (_, summary, _) = call(&router, &cookies, SUMMARY, None).await;
        assert_eq!(summary["data"]["unread_count"], expected);
    }
    f.sql(
        "UPDATE sso_sessions SET last_seen_at=now()-interval '10 days' WHERE id=$1",
        vec![sid.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, SUMMARY, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn invitations_and_decisions_resolve_only_the_original_recipient_record() {
    let f = Fixture::new().await;
    let (cookies, _, _, _) = f.login(f.user).await;
    let (admin, csrf) = f.admin_login().await;
    let router = user_center::router::build(f.state.clone());
    let tenant = Uuid::now_v7();
    let invite = Uuid::now_v7();
    let decision = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name) VALUES($1,'organization','Private team')",
        vec![tenant.into()],
    )
    .await;
    f.sql("INSERT INTO tenant_invitations(id,tenant_id,invitee_id,role,expires_at) VALUES($1,$2,$3,'member',now()+interval '1 day')", vec![invite.into(),tenant.into(),f.user.into()]).await;
    f.sql(
        "INSERT INTO application_access_requests(id,user_id,app_id) VALUES($1,$2,$3)",
        vec![decision.into(), f.user.into(), f.app.into()],
    )
    .await;
    f.sql("UPDATE application_access_requests SET status='rejected',decided_by=$1,reason='private reason' WHERE id=$2",vec![f.admin.into(),decision.into()]).await;
    let (_, page, _) = call(&router, &cookies, BOX, None).await;
    let rows = &page["data"]["rows"];
    assert_eq!(rows[0]["target_id"], decision.to_string());
    assert_eq!(rows[1]["target_id"], invite.to_string());
    assert!(!rows.to_string().contains("private reason"));
    let id = rows[1]["id"].as_str().unwrap();
    let (_, denied, _) = call(
        &router,
        &admin,
        BOX,
        Some(&[("action", "archive"), ("csrf_token", &csrf), ("id", id)]),
    )
    .await;
    assert_eq!(denied["error"], "not_found");
    for (param, field, expected) in [
        ("invitation", "invitations", invite),
        ("request", "applications", decision),
    ] {
        let url = format!("/account/requests?{param}={expected}");
        let (_, direct, _) = call(&router, &cookies, &url, None).await;
        assert_eq!(direct["data"][field][0]["id"], expected.to_string());
        let (_, foreign, _) = call(&router, &admin, &url, None).await;
        assert_eq!(foreign["data"][field], json!([]));
    }
    assert_eq!(
        call(&router, &cookies, SUMMARY, None).await.1["data"]["unread_count"],
        2
    );
    f.sql(
        "UPDATE tenant_invitations SET status='revoked' WHERE id=$1",
        vec![invite.into()],
    )
    .await;
    f.sql("INSERT INTO tenant_invitations(tenant_id,invitee_id,role,expires_at) VALUES($1,$2,'admin',now()+interval '1 day')", vec![tenant.into(),f.user.into()]).await;
    f.sql("UPDATE application_access_requests SET status='pending',decided_by=NULL,id=uuidv7(),reason='' WHERE id=$1",vec![decision.into()]).await;
    let (_, obsolete, _) = call(
        &router,
        &cookies,
        &format!("/account/requests?request={decision}"),
        None,
    )
    .await;
    assert_eq!(obsolete["data"]["applications"], json!([]));
    let (_, original, _) = call(
        &router,
        &cookies,
        &format!("/account/requests?invitation={invite}"),
        None,
    )
    .await;
    assert_eq!(original["data"]["invitations"].as_array().unwrap().len(), 1);
    assert_eq!(original["data"]["invitations"][0]["status"], "revoked");
    let (_, page, _) = call(&router, &cookies, BOX, None).await;
    for row in &page["data"]["rows"].as_array().unwrap()[1..] {
        assert_eq!(row["current"], false);
        assert!(
            row["target_id"].is_null() && row["tenant_name"].is_null() && row["app_name"].is_null()
        );
    }
    assert_eq!(
        call(&router, &cookies, SUMMARY, None).await.1["data"]["unread_count"],
        1
    );
    f.cleanup().await;
}

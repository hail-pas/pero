use super::*;
use crate::service::organizations::{tenant, tenant_context};

async fn accept_tenant_invitation(
    state: &crate::state::app::AppState,
    user: Uuid,
    token: &str,
) -> Result<(), crate::service::ManagementError> {
    let (raw, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await?;
    let session = state.session_service().validate(&raw).await?.unwrap();
    tenant::finalize_invitation(state, token, &session)
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn tenant_membership_changes_revoke_only_the_affected_workspace() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let owner_session = database::account_session(&fixture.state, fixture.user).await;
    let owner = tenant::Actor::Account(&owner_session, &fixture.state.config.sso);
    sql(
        db,
        "UPDATE users SET email='owner@tenant.example',email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO tenant_creation_policies(user_id,enabled,max_tenants) VALUES($1,true,1)",
        vec![fixture.user.into()],
    )
    .await;
    let slug = format!("org-{}", Uuid::now_v7().simple());
    tenant::create(db, owner, "Integration Org", &slug)
        .await
        .unwrap();
    let organization = tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .find(|tenant| tenant.kind == "organization")
        .unwrap();

    let member = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'member@tenant.example',now())",
        vec![member.into(), member.to_string().into()],
    )
    .await;
    sql(
        db,
        "UPDATE apps SET tenant_mode='both' WHERE id=$1",
        vec![fixture.app.into()],
    )
    .await;
    sql(
        db,
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![member.into(), fixture.app.into()],
    )
    .await;
    let invitation = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&invitation).into(),
            fixture.user.into(),
            member.into(),
        ],
    )
    .await;
    accept_tenant_invitation(&fixture.state, member, &invitation)
        .await
        .unwrap();
    assert!(
        accept_tenant_invitation(&fixture.state, member, &invitation)
            .await
            .is_err()
    );

    let personal = tenant::list(db, member)
        .await
        .unwrap()
        .into_iter()
        .find(|tenant| tenant.kind == "personal")
        .unwrap();
    let individual = tenant_context::active(db, member, fixture.app, personal.id)
        .await
        .unwrap()
        .unwrap();
    let prior = tenant_context::active(db, member, fixture.app, organization.id)
        .await
        .unwrap()
        .unwrap();

    // A disabled account must not acquire organization ownership.
    sql(
        db,
        "UPDATE users SET status='disabled' WHERE id=$1",
        vec![member.into()],
    )
    .await;
    assert!(matches!(
        tenant::update_member(db, owner, organization.id, member, "owner").await,
        Err(crate::service::ManagementError::Invalid("not_found"))
    ));
    sql(
        db,
        "UPDATE users SET status='active' WHERE id=$1",
        vec![member.into()],
    )
    .await;

    // Replayed credentials from an old tenant grant cannot revoke the shared SSO session.
    let (session_token, session) = database::create_session(&fixture.state, member).await;

    let member_session = fixture
        .state
        .session_service()
        .validate(&session_token)
        .await
        .unwrap()
        .unwrap();
    let member_actor = tenant::Actor::Account(&member_session, &fixture.state.config.sso);
    let raw = pero_utils::crypto::generate_token();
    let rp_sid = database::client_session(
        db,
        member,
        fixture.app,
        fixture.client,
        session,
        Some(organization.id),
    )
    .await;
    sql(db,"INSERT INTO refresh_tokens(token_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,scopes,expires_at,client_session_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,ARRAY['openid']::text[],now()+interval '1 day',$9)",vec![pero_utils::crypto::sha256_hex(&raw).into(),member.into(),fixture.app.into(),fixture.client.into(),session.into(),organization.id.into(),prior.tenant_version.into(),prior.tenant_member_version.into(),rp_sid.into()]).await;
    let client = oauth_clients::Entity::find_by_id(fixture.client)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let service = TokenService::new(&fixture.state);
    let request = refresh_form(fixture.client, &raw);
    assert!(
        service
            .handle_refresh_token(&request, &client)
            .await
            .is_ok()
    );
    let code = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO authorization_codes(code_hash,user_id,app_id,client_id,session_id,tenant_id,tenant_version,tenant_member_version,redirect_uri,scopes,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'https://client.example.test/callback',ARRAY['openid']::text[],now()+interval '5 minutes',now())",vec![pero_utils::crypto::sha256_hex(&code).into(),member.into(),fixture.app.into(),fixture.client.into(),session.into(),organization.id.into(),prior.tenant_version.into(),prior.tenant_member_version.into()]).await;
    let code_request = authorization_form(fixture.client, code);

    tenant::update_member(db, owner, organization.id, member, "admin")
        .await
        .unwrap();
    assert!(matches!(
        service.handle_refresh_token(&request, &client).await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(matches!(
        service
            .handle_authorization_code(&code_request, &client)
            .await,
        Err(TokenEndpointError::OAuth {
            code: pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant,
            ..
        })
    ));
    assert!(
        fixture
            .state
            .session_service()
            .validate(&session_token)
            .await
            .unwrap()
            .is_some()
    );
    assert_ne!(
        tenant_context::active(db, member, fixture.app, organization.id)
            .await
            .unwrap()
            .unwrap()
            .tenant_member_version,
        prior.tenant_member_version
    );
    assert_eq!(
        tenant_context::active(db, member, fixture.app, personal.id)
            .await
            .unwrap()
            .map(|context| (context.tenant_version, context.tenant_member_version)),
        Some((individual.tenant_version, individual.tenant_member_version))
    );
    assert!(
        tenant::update_member(db, member_actor, organization.id, fixture.user, "remove",)
            .await
            .is_err()
    );
    assert!(matches!(
        tenant::leave(db, owner, organization.id).await,
        Err(crate::service::ManagementError::Invalid(
            "last_tenant_owner"
        ))
    ));
    // An unused invitation must never let a removed member restore their own access.
    let stale_invite = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&stale_invite).into(),
            fixture.user.into(),
            member.into(),
        ],
    )
    .await;
    let issued_invite = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at)
             VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![
            organization.id.into(),
            pero_utils::crypto::sha256_hex(&issued_invite).into(),
            member.into(),
            fixture.user.into(),
        ],
    )
    .await;
    tenant::update_member(db, owner, organization.id, member, "remove")
        .await
        .unwrap();
    assert_eq!(
        tenant::invitation_progress(db, &issued_invite)
            .await
            .unwrap()
            .status,
        "revoked"
    );
    assert!(
        accept_tenant_invitation(&fixture.state, member, &stale_invite)
            .await
            .is_err()
    );
    assert!(
        tenant_context::active(db, member, fixture.app, organization.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        tenant_context::active(db, member, fixture.app, personal.id)
            .await
            .unwrap()
            .map(|context| (context.tenant_version, context.tenant_member_version)),
        Some((individual.tenant_version, individual.tenant_member_version))
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PERO_TEST_DATABASE_URL"]
async fn tenant_quota_reduction_preserves_organizations_and_membership() {
    let fixture = SecurityFixture::new().await;
    let db = &fixture.state.db;
    let owner_session = database::account_session(&fixture.state, fixture.user).await;
    let owner = tenant::Actor::Account(&owner_session, &fixture.state.config.sso);
    sql(
        db,
        "UPDATE users SET email='quota-owner@tenant.example',email_verified_at=now() WHERE id=$1",
        vec![fixture.user.into()],
    )
    .await;
    // A missing policy must deny creation; all quota checks use persisted state.
    let name = format!("quota-{}", Uuid::now_v7().simple());
    assert!(tenant::create(db, owner, "Blocked", &name).await.is_err());
    let admin = database::management_actor(db).await;
    let quota = |limit| {
        crate::service::organizations::tenant_policy::update(db, &admin, fixture.user, true, limit)
    };
    quota(3).await.unwrap();
    for label in ["Empty A", "Kept", "Empty B"] {
        let slug = format!("quota-{}", Uuid::now_v7().simple());
        tenant::create(db, owner, label, &slug).await.unwrap();
    }
    let kept = tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.name == "Kept")
        .unwrap();
    let member = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'quota-member@tenant.example',now())",
        vec![member.into(), member.to_string().into()],
    )
    .await;
    let invitation = pero_utils::crypto::generate_token();
    sql(
        db,
        "INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![kept.id.into(),pero_utils::crypto::sha256_hex(&invitation).into(),fixture.user.into(),member.into()],
    )
    .await;
    accept_tenant_invitation(&fixture.state, member, &invitation)
        .await
        .unwrap();

    // Reducing creation quota never deletes an existing organization or blocks membership.
    quota(0).await.unwrap();
    let audit = database::row(
        db,
        "SELECT count(*) AS n FROM audit_events WHERE action='tenant.creation.policy.updated'
         AND actor_id=$1 AND target=$2 AND details->>'enabled'='true'",
        [
            admin.session.user_id.into(),
            fixture.user.to_string().into(),
        ],
    )
    .await;
    assert_eq!(audit.try_get::<i64>("", "n").unwrap(), 2);

    let organizations: Vec<_> = tenant::list(db, fixture.user)
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.kind == "organization")
        .collect();
    assert_eq!(organizations.len(), 3);
    assert!(organizations.iter().any(|t| t.id == kept.id));
    let slug = format!("quota-{}", Uuid::now_v7().simple());
    assert!(tenant::create(db, owner, "Excess", &slug).await.is_err());
    // A pending invitation remains valid despite a reduced creation quota.
    let another = Uuid::now_v7();
    sql(db,"INSERT INTO users(id,username,email,email_verified_at) VALUES($1,$2,'quota-another@tenant.example',now())",
        vec![another.into(),another.to_string().into()]).await;
    let pending = pero_utils::crypto::generate_token();
    sql(db,"INSERT INTO tenant_invitations(tenant_id,invitee_id,role,token_hash,invited_by,expires_at) VALUES($1,$4,'member',$2,$3,now()+interval '1 day')",
        vec![kept.id.into(),pero_utils::crypto::sha256_hex(&pending).into(),fixture.user.into(),another.into()]).await;
    accept_tenant_invitation(&fixture.state, another, &pending)
        .await
        .unwrap();
    // Nonempty organizations can still update their existing members and metadata.
    tenant::rename(db, owner, kept.id, "Still Managed")
        .await
        .unwrap();
    tenant::update_member(db, owner, kept.id, member, "admin")
        .await
        .unwrap();
    // Removing a member must not delete an organization when its creator is above quota.
    tenant::update_member(db, owner, kept.id, member, "remove")
        .await
        .unwrap();
    assert_eq!(
        tenant::list(db, fixture.user)
            .await
            .unwrap()
            .iter()
            .filter(|t| t.kind == "organization")
            .count(),
        3
    );
    let empty = organizations.iter().find(|t| t.name == "Empty A").unwrap();
    let pending_request = Uuid::now_v7();
    sql(
        db,
        "INSERT INTO tenant_app_requests(tenant_id,app_id,requested_by,status,request_id,request_note)
         VALUES($1,$2,$3,'pending',$4,'Awaiting review')",
        [empty.id.into(), fixture.app.into(), fixture.user.into(),pending_request.into()],
    )
    .await;
    let sessions = fixture.state.session_service();
    let (raw, _) = sessions
        .create(fixture.user, None, None, None, None)
        .await
        .unwrap();
    let session = sessions.validate(&raw).await.unwrap().unwrap();
    let closure = db.begin().await.unwrap();
    crate::service::accounts::account_security::lock_recent_account_session(
        &closure,
        &session,
        &fixture.state.config.sso,
    )
    .await
    .unwrap();
    // Organization invitation and request writes take a foreign-key lock after the tenant lock.
    db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT id FROM users WHERE id=$1 FOR KEY SHARE NOWAIT",
        [fixture.user.into()],
    ))
    .await
    .unwrap();
    closure.rollback().await.unwrap();
    tenant::delete(
        &fixture.state,
        &session,
        empty.id,
        empty.slug.as_deref().unwrap(),
    )
    .await
    .unwrap();
    assert!(
        db.query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM tenant_app_requests WHERE tenant_id=$1",
            [empty.id.into()],
        ))
        .await
        .unwrap()
        .is_none()
    );
    let history = database::row(
        db,
        "SELECT count(*) AS n FROM approval_history
         WHERE request_id=$1 AND tenant_id=$2 AND kind='organization'
           AND status='closed' AND reviewer IS NULL AND note='Awaiting review'",
        [pending_request.into(), empty.id.into()],
    )
    .await;
    assert_eq!(history.try_get::<i64>("", "n").unwrap(), 1);
    fixture.cleanup().await;
}

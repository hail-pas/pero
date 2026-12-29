#[path = "support/database.rs"]
mod database;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use tower::ServiceExt;
use user_center::{service::security as sec, state::app::AppState};
use uuid::Uuid;
struct Browser {
    cookies: std::collections::BTreeMap<String, String>,
    csrf: String,
}
impl Browser {
    async fn call(
        &mut self,
        app: &axum::Router,
        path: &str,
        form: Option<&[(&str, &str)]>,
    ) -> (StatusCode, serde_json::Value) {
        self.call_from(app, path, form, None).await
    }

    async fn call_from(
        &mut self,
        app: &axum::Router,
        path: &str,
        form: Option<&[(&str, &str)]>,
        return_to: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let cookie = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut request = Request::builder()
            .uri(path)
            .header("Accept", "application/json")
            .header("Cookie", cookie);
        if let Some(return_to) = return_to {
            request = request.header("X-Pero-Return-To", return_to);
        }
        let body = if let Some(form) = form {
            request = request
                .method("POST")
                .header("Content-Type", "application/x-www-form-urlencoded");
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("csrf_token", &self.csrf);
            for (k, v) in form {
                ser.append_pair(k, v);
            }
            ser.finish()
        } else {
            String::new()
        };
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        for value in response.headers().get_all("set-cookie") {
            let part = value.to_str().unwrap().split(';').next().unwrap();
            let (k, v) = part.split_once('=').unwrap();
            self.cookies.insert(k.into(), v.into());
        }
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body)
            .unwrap_or_else(|_| panic!("{path}: {status}: {}", String::from_utf8_lossy(&body)));
        if let Some(csrf) = value["data"]["csrf_token"].as_str() {
            self.csrf = csrf.into();
        }
        (status, value)
    }
}
async fn has_recent_auth(
    db: &sea_orm::DatabaseConnection,
    id: Uuid,
    config: &user_center::config::SsoConfig,
) -> bool {
    let session = user_center::db::entity::sso_sessions::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    sec::RecentAuthPolicy::from(config).allows_sensitive(&session, time::OffsetDateTime::now_utc())
}

fn browser_router(state: &AppState, user: Uuid) -> axum::Router {
    use std::net::{Ipv6Addr, SocketAddr};
    // Keep each fixture's Redis rate limits independent during parallel runs.
    let source = SocketAddr::from((Ipv6Addr::from(user.as_u128().rotate_left(64)), 0));
    user_center::router::build(state.clone())
        .layer(axum::Extension(axum::extract::ConnectInfo(source)))
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn github_link_preserves_password_authentication_with_or_without_mfa() {
    for needs_mfa in [false, true] {
        github_link(needs_mfa).await;
    }
}

async fn github_link(needs_mfa: bool) {
    use user_center::{db::entity::identities, service::password::PasswordIdentityService};

    let fixture = database::DatabaseFixture::new().await;
    let config: user_center::config::AppConfig = serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"mfa-test-key","min_connections":1},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "sso":{"cookie_signing_secret":"mfa-test-signing-secret-at-least-32-bytes"}
    }))
    .unwrap();
    let (db, guard) = user_center::db::init::init_db(&config).await.unwrap();
    fixture.migrate(&db).await;
    let cache = pero_cache_redis::RedisCacheStore::from_config(&config.redis).unwrap();
    let state = AppState::new(
        config,
        db.clone(),
        cache,
        GithubHttp {
            public_email: needs_mfa,
        },
    );
    let user = Uuid::now_v7();
    let local = Uuid::now_v7();
    let github = Uuid::now_v7();
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    for (sql, values) in [
        (
            "INSERT INTO users(id,username,email,email_verified_at) VALUES($1,'github-link','link@example.test',now())",
            vec![user.into()],
        ),
        (
            "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','https://issuer.example.test')",
            vec![local.into()],
        ),
        (
            "INSERT INTO identity_providers(id,code,name,kind,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,settings)
             VALUES($1,'github','GitHub','oauth2','https://github.com/login/oauth/authorize','https://github.com/login/oauth/access_token','https://api.github.com/user','pero','{\"emails_endpoint\":\"https://api.github.com/user/emails\"}')",
            vec![github.into()],
        ),
    ] {
        sec::execute(&db, sql, values).await.unwrap();
    }
    if needs_mfa {
        sec::execute(
            &db,
            "INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",
            vec![user.into(), secret.into()],
        )
        .await
        .unwrap();
    }
    let password = "GithubLink123!";
    let password_identity = PasswordIdentityService::create(
        &db,
        user,
        local,
        user.to_string(),
        password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let app = browser_router(&state, user);
    let mut browser = Browser {
        cookies: Default::default(),
        csrf: String::new(),
    };
    let original_target = "/account/profile?linked=github";
    let mut login_url = "/sso/social/github/login".to_owned();
    pero_utils::encode::append_query_param(&mut login_url, "redirect", original_target);
    let (_, start) = browser.call(&app, &login_url, None).await;
    let authorize = url::Url::parse(start["redirect"].as_str().unwrap()).unwrap();
    let (_, upstream_state) = authorize
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap();
    let mut callback = "/sso/social/github/callback?code=github-test-code".to_owned();
    pero_utils::encode::append_query_param(&mut callback, "state", &upstream_state);
    let (_, result) = browser.call(&app, &callback, None).await;
    let link_path = "/sso/social/link";
    assert_eq!(result["redirect"], link_path);
    let (_, page) = browser.call(&app, link_path, None).await;
    assert_eq!(page["data"]["has_password"], true);
    assert_eq!(page["data"]["can_confirm"], false);
    let nonce = page["data"]["nonce"].as_str().unwrap();
    let bound = identities::Entity::find()
        .filter(identities::Column::ProviderId.eq(github))
        .filter(identities::Column::Subject.eq("123456"));

    let (_, wrong_password) = browser
        .call(
            &app,
            link_path,
            Some(&[("nonce", nonce), ("password", "wrong-password")]),
        )
        .await;
    assert_eq!(wrong_password["data"]["error"], "invalid_credentials");
    assert!(!browser.cookies.contains_key("pero_sso"));
    let (_, submitted) = browser
        .call(
            &app,
            link_path,
            Some(&[("nonce", nonce), ("password", password)]),
        )
        .await;
    let linked = if needs_mfa {
        let reauth = submitted["redirect"]
            .as_str()
            .unwrap_or_else(|| panic!("Expected MFA continuation, got {submitted}"));
        assert_eq!(reauth, "/account/reauth?redirect=%2Fsso%2Fsocial%2Flink");
        let (_, challenge) = browser.call(&app, reauth, None).await;
        let (_, pending_mfa) = browser
            .call(&app, link_path, Some(&[("nonce", nonce)]))
            .await;
        assert_eq!(pending_mfa["data"]["can_confirm"], false);
        assert!(bound.clone().one(&db).await.unwrap().is_none());
        let token = challenge["data"]["mfa_verification"]["token"]
            .as_str()
            .unwrap();
        let code = sec::totp(secret, "github-link")
            .unwrap()
            .generate_current()
            .to_string();
        let (_, verified) = browser
            .call(
                &app,
                "/account/reauth",
                Some(&[
                    ("action", "verify"),
                    ("code", &code),
                    ("redirect", link_path),
                    ("mfa_challenge", token),
                ]),
            )
            .await;
        assert_eq!(verified["redirect"], link_path);
        let verified_session = browser.cookies["pero_sso"].clone();
        let continuation = browser
            .cookies
            .insert("pero_social_link".into(), nonce.into())
            .unwrap();
        let (_, before_resume) = browser.call(&app, link_path, None).await;
        assert_eq!(before_resume["data"]["can_confirm"], false);
        browser
            .cookies
            .insert("pero_social_link".into(), continuation);
        let (_, confirm) = browser.call(&app, link_path, None).await;
        assert_eq!(confirm["data"]["can_confirm"], true);
        assert_eq!(confirm["data"]["nonce"], nonce);
        let (_, linked) = browser
            .call(&app, link_path, Some(&[("nonce", nonce)]))
            .await;
        assert_eq!(browser.cookies["pero_sso"], verified_session);
        linked
    } else {
        submitted
    };
    assert_eq!(linked["redirect"], original_target);
    let session = state
        .session_service()
        .validate(&browser.cookies["pero_sso"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.identity_id, Some(password_identity.id));
    assert!(has_recent_auth(&db, session.id, &state.config.sso).await);
    assert_eq!(browser.cookies["pero_social_link"], "");
    assert_eq!(bound.one(&db).await.unwrap().unwrap().user_id, user);
    assert!(matches!(
        state.social_service().load_social_link(nonce).await,
        Ok(None)
    ));
    let (_, profile) = browser.call(&app, original_target, None).await;
    assert_eq!(profile["view"], "ProfileView");

    guard.shutdown().await;
    fixture.cleanup().await;
}

struct GithubHttp {
    public_email: bool,
}

#[async_trait::async_trait]
impl pero_http_client_core::HttpClient for GithubHttp {
    async fn send(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> pero_http_client_core::HttpClientResult<pero_http_client_core::HttpResponse> {
        let response = match request.uri().path() {
            "/login/oauth/access_token" => serde_json::json!({"access_token":"github-test-token"}),
            "/user" if self.public_email => {
                serde_json::json!({"id":123456,"email":"public@example.test"})
            }
            "/user" => serde_json::json!({"id":123456,"login":"github-link"}),
            "/user/emails" => serde_json::json!([
                {"email":"unverified@example.test","primary":true,"verified":false},
                {"email":"link@example.test","primary":false,"verified":true}
            ]),
            path => panic!("unexpected GitHub path {path}"),
        };
        Ok(pero_http_client_core::HttpResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: serde_json::to_vec(&response).unwrap(),
        })
    }
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn mfa_enrollment_challenge_recovery_and_admin_boundary() {
    let fixture = database::DatabaseFixture::new().await;
    let cfg:user_center::config::AppConfig=serde_json::from_value(serde_json::json!({"database":{"url":fixture.url,"encrypt_key":"mfa-test-key","min_connections":1,"max_connections":8},"redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},"sso":{"cookie_signing_secret":"mfa-test-signing-secret-at-least-32-bytes"}})).unwrap();
    let (db, guard) = user_center::db::init::init_db(&cfg).await.unwrap();
    fixture.migrate(&db).await;
    let cache = pero_cache_redis::RedisCacheStore::from_config(&cfg.redis).unwrap();
    let http = pero_http_client_reqwest::ReqwestHttpClient::from_config(&cfg.http_config).unwrap();
    let state = AppState::new(cfg, db.clone(), cache, http);
    let user = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'mfa-user')",
        vec![user.into()],
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![user.into()],
    )
    .await
    .unwrap();
    let (token, initial_session) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let app = browser_router(&state, user);
    let response = user_center::web::login_flow::finish_login(
        &state,
        axum_extra::extract::CookieJar::new(),
        &token,
        "/dashboard/apps?page=2",
    )
    .await;
    assert_eq!(
        response.headers()["location"],
        "/sso/mfa?redirect=%2Fdashboard%2Fapps%3Fpage%3D2"
    );
    let mut b = Browser {
        cookies: [("pero_sso".into(), token)].into(),
        csrf: String::new(),
    };
    assert!(!has_recent_auth(&db, initial_session, &state.config.sso).await);
    b.call(&app, "/account/security", None).await;
    // OIDC-only administrators can arrive with an old upstream auth_time.
    // Forced OIDC authentication must remain reachable before first enrollment.
    let oidc_provider = Uuid::now_v7();
    let oidc_identity = Uuid::now_v7();
    sec::execute(&db,"INSERT INTO identity_providers(id,code,name,kind,issuer,authorization_endpoint,token_endpoint,userinfo_endpoint,jwks_uri,client_id,scopes) VALUES($1,'enrollment-oidc','OIDC','oidc','https://idp.example.test','https://idp.example.test/authorize','https://idp.example.test/token','https://idp.example.test/userinfo','https://idp.example.test/keys','pero',ARRAY['openid'])",vec![oidc_provider.into()]).await.unwrap();
    sec::execute(&db,"INSERT INTO identities(id,user_id,provider_id,kind,subject) VALUES($1,$2,$3,'oauth','bound-subject')",vec![oidc_identity.into(),user.into(),oidc_provider.into()]).await.unwrap();
    let stale_at = time::OffsetDateTime::now_utc()
        - time::Duration::seconds(state.config.sso.primary_auth_max_age_seconds + 60);
    sec::execute(
        &db,
        "UPDATE sso_sessions SET created_at=$2,reauthenticated_at=$2 WHERE id=$1",
        vec![initial_session.into(), stale_at.into()],
    )
    .await
    .unwrap();
    let (_, reauth_page) = b.call(&app, "/account/reauth", None).await;
    assert_eq!(
        reauth_page["view"], "SecurityView",
        "First OIDC enrollment must remain reachable"
    );
    let destination = "/account/security?redirect=%2Fdashboard";
    let (_, start) = b
        .call(
            &app,
            "/account/reauth/enrollment-oidc",
            Some(&[("redirect", destination)]),
        )
        .await;
    let redirect = start["redirect"].as_str().unwrap();
    assert!(
        redirect.starts_with("https://idp.example.test/authorize?"),
        "{start}"
    );
    let authorize = url::Url::parse(redirect).unwrap();
    assert_eq!(authorize.host_str(), Some("idp.example.test"));
    assert!(authorize.query_pairs().any(|(k, v)| {
        k == "redirect_uri" && v == "http://localhost:8080/sso/social/enrollment-oidc/callback"
    }));
    assert!(
        authorize
            .query_pairs()
            .any(|(k, v)| k == "prompt" && v == "login")
    );
    assert!(
        authorize
            .query_pairs()
            .any(|(k, v)| k == "max_age" && v == "0")
    );
    let state_token = authorize
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1;
    let mut callback = "/sso/social/enrollment-oidc/callback?error=access_denied".to_owned();
    pero_utils::encode::append_query_param(&mut callback, "state", &state_token);
    let (_, cancelled) = b.call(&app, &callback, None).await;
    let (_, retry) = b
        .call(&app, cancelled["redirect"].as_str().unwrap(), None)
        .await;
    assert_eq!(retry["data"]["redirect"], destination);
    assert_eq!(retry["data"]["error"], "provider_error");
    let initial = user_center::db::entity::sso_sessions::Entity::find_by_id(initial_session)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        user_center::service::mfa::record_oidc_reauthentication(
            &state,
            &initial,
            oidc_provider,
            "wrong-subject",
            Some(time::OffsetDateTime::now_utc()),
        )
        .await,
        Err(user_center::service::ManagementError::Invalid(
            "invalid_credentials"
        ))
    ));
    for authenticated_at in [
        None,
        Some(time::OffsetDateTime::now_utc() + time::Duration::seconds(30)),
        Some(
            time::OffsetDateTime::now_utc()
                - time::Duration::seconds(state.config.sso.primary_auth_max_age_seconds + 60),
        ),
    ] {
        assert!(matches!(
            user_center::service::mfa::record_oidc_reauthentication(
                &state,
                &initial,
                oidc_provider,
                "bound-subject",
                authenticated_at,
            )
            .await,
            Err(user_center::service::ManagementError::Invalid(
                "reauth_required"
            ))
        ));
    }
    let proof_at = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    let (rotated_token, rotated_id) = user_center::service::mfa::record_oidc_reauthentication(
        &state,
        &initial,
        oidc_provider,
        "bound-subject",
        Some(proof_at),
    )
    .await
    .unwrap();
    let proof = user_center::db::entity::sso_sessions::Entity::find_by_id(rotated_id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        proof.oidc_reauthenticated_at.unwrap().unix_timestamp(),
        proof_at.unix_timestamp(),
        "Receiving a callback must not refresh upstream auth_time"
    );
    let mut previous_browser = Browser {
        cookies: b.cookies.clone(),
        csrf: b.csrf.clone(),
    };
    let (_, denied) = previous_browser
        .call(&app, "/account/reauth", Some(&[("action", "reauth")]))
        .await;
    assert!(
        denied["redirect"]
            .as_str()
            .is_some_and(|target| target.starts_with("/account/login?"))
    );
    b.cookies.insert("pero_sso".into(), rotated_token);
    let (_, enrollment) = b
        .call(&app, "/account/reauth?redirect=%2Fdashboard", None)
        .await;
    assert_eq!(
        enrollment["redirect"],
        "/account/security?redirect=%2Fdashboard"
    );
    let (_, enrollment) = b
        .call(&app, enrollment["redirect"].as_str().unwrap(), None)
        .await;
    assert_eq!(enrollment["data"]["redirect"], "/dashboard");
    assert!(
        state
            .session_service()
            .validate(b.cookies.get("pero_sso").unwrap())
            .await
            .unwrap()
            .is_some(),
        "Primary authentication remains usable for ordinary applications"
    );
    // An unenrolled administrator can refresh primary proof without receiving
    // MFA assurance; this allows first enrollment after the original login ages.
    let (_, reauth) = b
        .call(&app, "/account/reauth", Some(&[("action", "reauth")]))
        .await;
    assert!(reauth["redirect"].is_string(), "{reauth}");
    let refreshed = state
        .session_service()
        .validate(b.cookies.get("pero_sso").unwrap())
        .await
        .unwrap()
        .unwrap();
    let row = user_center::db::entity::sso_sessions::Entity::find_by_id(refreshed.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(
        row.mfa_verified_at.is_none(),
        "Primary proof must not manufacture an MFA verification"
    );
    assert_eq!(
        row.reauthenticated_at.unwrap().unix_timestamp(),
        proof_at.unix_timestamp()
    );
    assert!(!has_recent_auth(&db, row.id, &state.config.sso).await);
    state
        .cache
        .del(
            user_center::cache::key::mfa_attempt
                .key(&user.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    b.call(&app, "/account/security", None).await;
    let (_, setup) = b
        .call(&app, "/account/security", Some(&[("action", "setup")]))
        .await;
    assert!(setup["data"]["error"].as_str() == Some(""), "{setup}");
    let secret = setup["data"]["secret"].as_str().unwrap();
    assert!(!secret.is_empty(), "{setup}");
    let otp = sec::totp(secret, "test").unwrap();
    sec::execute(
        &db,
        "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE id=$1",
        vec![row.id.into()],
    )
    .await
    .unwrap();
    let (_, stale) = b.call(&app, "/account/security", None).await;
    assert_eq!(stale["data"]["secret"], "");
    let (_, denied) = b
        .call(
            &app,
            "/account/security",
            Some(&[
                ("action", "enable"),
                ("code", &otp.generate_current().to_string()),
            ]),
        )
        .await;
    assert_eq!(denied["data"]["error"], "reauth_required");
    sec::execute(
        &db,
        "UPDATE sso_sessions SET reauthenticated_at=$2 WHERE id=$1",
        vec![row.id.into(), proof_at.into()],
    )
    .await
    .unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let code = otp.generate(now).to_string();
    let (_, enabled) = b
        .call(
            &app,
            "/account/security",
            Some(&[("action", "enable"), ("code", &code)]),
        )
        .await;
    let recovery = enabled["data"]["codes"][0].as_str().unwrap().to_string();
    assert_eq!(enabled["data"]["codes"].as_array().unwrap().len(), 8);
    let enrolled = state
        .session_service()
        .validate(b.cookies.get("pero_sso").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        enrolled.reauthenticated_at.unwrap()
            > time::OffsetDateTime::now_utc()
                - time::Duration::seconds(state.config.sso.primary_auth_max_age_seconds),
        "Completed enrollment must retain the new upstream authentication time"
    );
    state
        .cache
        .del(
            user_center::cache::key::mfa_attempt
                .key(&user.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    let (token, pending_id) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    let (_, sessions) = b.call(&app, "/account/sessions", None).await;
    let pending = sessions["data"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == pending_id.to_string());
    assert!(
        pending.is_some(),
        "Pending MFA sessions must remain visible and revocable: {sessions}"
    );
    assert_eq!(pending.unwrap()["authentication_pending"], true);
    assert!(
        state
            .session_service()
            .validate(&token)
            .await
            .unwrap()
            .is_some()
    );
    b.cookies.insert("pero_sso".into(), token.clone());
    let (_, restart) = b.call(&app, "/sso/social/missing/login", None).await;
    assert!(
        restart["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/sso/error"),
        "An incomplete MFA session must not block restarting upstream login"
    );
    let (_, challenge) = b.call(&app, "/sso/mfa", None).await;
    let (status, denied) = b
        .call(&app, "/account/reauth/enrollment-oidc", Some(&[]))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{denied}");
    assert_eq!(denied["error"], "unauthorized");
    let (_, replayed) = b
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                (
                    "mfa_challenge",
                    challenge["data"]["mfa_verification"]["token"]
                        .as_str()
                        .unwrap(),
                ),
            ]),
        )
        .await;
    assert_eq!(replayed["data"]["error"], "invalid_mfa_code");
    let now = time::OffsetDateTime::now_utc();
    let (stale, _) = state
        .session_service()
        .create_social(
            user,
            oidc_identity,
            oidc_provider,
            None,
            Some(now - time::Duration::minutes(6)),
            None,
        )
        .await
        .unwrap();
    b.cookies.insert("pero_sso".into(), stale.clone());
    let (_, challenge) = b.call(&app, "/sso/mfa", None).await;
    assert_eq!(
        challenge["data"]["mfa_verification"]["recovery_requires_login"],
        true
    );
    let (_, denied) = b
        .call(
            &app,
            "/sso/mfa",
            Some(&[("action", "recover"), ("code", &recovery)]),
        )
        .await;
    let login = denied["redirect"].as_str().unwrap();
    assert!(login.starts_with("/account/login?force=1&"));
    let login_path = login;
    sec::execute(
        &db,
        "INSERT INTO identity_providers(code,name,kind,issuer) VALUES('unbound-oidc','Unbound OIDC','oidc','https://other.example.test')",
        vec![],
    )
    .await
    .unwrap();
    let (_, login) = b.call(&app, login_path, None).await;
    assert_eq!(login["data"]["mfa_recovery"], true);
    let providers = login["data"]["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["key"], "enrollment-oidc");
    let other = Uuid::now_v7();
    let local_provider = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'other-recovery-user')",
        vec![other.into()],
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','https://issuer.example.test')",
        vec![local_provider.into()],
    )
    .await
    .unwrap();
    let password = "OtherRecoveryPass123!";
    user_center::service::password::PasswordIdentityService::create(
        &db,
        other,
        local_provider,
        other.to_string(),
        password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (_, denied) = b
        .call(
            &app,
            login_path,
            Some(&[
                ("redirect", login["data"]["redirect"].as_str().unwrap()),
                ("identifier_type", "username"),
                ("identifier", "other-recovery-user"),
                ("password", password),
            ]),
        )
        .await;
    assert_eq!(denied["data"]["error"], "invalid_credentials");
    assert_eq!(b.cookies["pero_sso"], stale);
    let mut provider_url =
        url::Url::parse("http://pero.local/sso/social/enrollment-oidc/login").unwrap();
    provider_url
        .query_pairs_mut()
        .append_pair("mfa_recovery", "1")
        .append_pair("redirect", login["data"]["redirect"].as_str().unwrap());
    let mut unavailable = provider_url.clone();
    unavailable.set_path("/sso/social/unbound-oidc/login");
    let (_, retry) = b
        .call(&app, &unavailable[url::Position::BeforePath..], None)
        .await;
    let retry = url::Url::parse(&format!(
        "http://pero.local{}",
        retry["redirect"].as_str().unwrap()
    ))
    .unwrap();
    assert_eq!(retry.path(), "/account/login");
    assert!(retry.query_pairs().any(|(key, value)| key == "redirect"
        && Some(value.as_ref()) == login["data"]["redirect"].as_str()));
    assert!(
        retry
            .query_pairs()
            .any(|(key, value)| key == "error" && value == "unknown_provider")
    );
    let start = app
        .clone()
        .oneshot(
            Request::get(&provider_url[url::Position::BeforePath..])
                .header("Cookie", format!("pero_sso={stale}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let authorize = url::Url::parse(start.headers()["location"].to_str().unwrap()).unwrap();
    let params = authorize
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(params["prompt"], "login");
    assert_eq!(params["max_age"], "0");
    let mut canceled = url::Url::parse(
        "http://pero.local/sso/social/enrollment-oidc/callback?error=access_denied",
    )
    .unwrap();
    canceled
        .query_pairs_mut()
        .append_pair("state", &params["state"]);
    let cookie = start.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("Max-Age=300"));
    let cookie = cookie.split(';').next().unwrap();
    let canceled = app
        .clone()
        .oneshot(
            Request::get(&canceled[url::Position::BeforePath..])
                .header("Cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let retry = canceled.headers()["location"].to_str().unwrap();
    let (_, retry) = b.call(&app, retry, None).await;
    assert_eq!(retry["data"]["redirect"], login["data"]["redirect"]);
    assert_eq!(retry["data"]["error"], "provider_error");

    let (fresh, _) = state
        .session_service()
        .create_social(
            user,
            oidc_identity,
            oidc_provider,
            None,
            Some(time::OffsetDateTime::now_utc()),
            None,
        )
        .await
        .unwrap();
    b.cookies.insert("pero_sso".into(), fresh);
    b.call(&app, "/sso/mfa", None).await;
    let (_, recovered) = b
        .call(
            &app,
            "/sso/mfa",
            Some(&[("action", "recover"), ("code", &recovery)]),
        )
        .await;
    assert_eq!(recovered["data"]["recovery"], true, "{recovered}");
    let (status, denied) = b
        .call(&app, "/account/reauth/enrollment-oidc", Some(&[]))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{denied}");
    assert_eq!(denied["error"], "unauthorized");
    assert!(
        state
            .session_service()
            .validate(b.cookies.get("pero_sso").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let f = sec::factor(&db, user).await.unwrap().unwrap();
    assert!(
        !f.recovery_hashes
            .contains(&pero_utils::crypto::sha256_hex(&recovery))
    );
    b.call(&app, "/account/security", Some(&[("action", "setup")]))
        .await;
    // A second password-only session cannot take over recovery enrollment.
    let (other, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    b.cookies.insert("pero_sso".into(), other);
    b.call(&app, "/account/security", None).await;
    let (_, denied) = b
        .call(&app, "/account/security", Some(&[("action", "setup")]))
        .await;
    assert_eq!(denied["data"]["error"], "reauth_required");
    let staged = sec::factor(&db, user).await.unwrap().unwrap();
    assert!(
        staged.enabled,
        "Staging a replacement must preserve the active factor"
    );
    assert_eq!(
        staged.recovery_hashes.len(),
        7,
        "Unused codes must survive interrupted enrollment"
    );
    let second_code = enabled["data"]["codes"][1].as_str().unwrap();
    let (_, again) = b
        .call(
            &app,
            "/account/reauth",
            Some(&[
                ("action", "recover"),
                ("code", second_code),
                ("redirect", "/dashboard/apps?page=2"),
            ]),
        )
        .await;
    let recovery_target = "/sso/mfa?redirect=%2Fdashboard%2Fapps%3Fpage%3D2";
    assert_eq!(again["redirect"], recovery_target);
    let (_, again) = b.call(&app, recovery_target, None).await;
    assert_eq!(again["data"]["recovery"], true, "{again}");
    let raw = b.cookies.get("pero_sso").unwrap().clone();
    b.call(&app, "/account/logout", Some(&[])).await;
    let logged_out = user_center::db::entity::sso_sessions::Entity::find()
        .filter(
            user_center::db::entity::sso_sessions::Column::TokenHash
                .eq(pero_utils::crypto::sha256_hex(&raw)),
        )
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(
        logged_out.revoked_at.is_some(),
        "Logout must revoke incomplete recovery sessions"
    );
    let (token, _) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    b.cookies.insert("pero_sso".into(), token);
    b.call(&app, "/sso/mfa", None).await;
    let third_code = enabled["data"]["codes"][2].as_str().unwrap();
    let (_, again) = b
        .call(
            &app,
            "/sso/mfa",
            Some(&[("action", "recover"), ("code", third_code)]),
        )
        .await;
    assert_eq!(again["data"]["recovery"], true);
    b.call(&app, "/account/security", Some(&[("action", "setup")]))
        .await;
    let (_, view) = b.call(&app, "/account/security", None).await;
    let new_otp = sec::totp(view["data"]["secret"].as_str().unwrap(), "test").unwrap();
    let code = new_otp
        .generate(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
        .to_string();
    let (_, done) = b
        .call(
            &app,
            "/account/security",
            Some(&[("action", "enable"), ("code", &code)]),
        )
        .await;
    assert_eq!(done["data"]["recovery"], false);
    assert!(
        state
            .session_service()
            .validate(b.cookies.get("pero_sso").unwrap())
            .await
            .unwrap()
            .is_some()
    );
    // Exercise redirects through the router: rotating the DB session must also
    // replace the browser cookie and invalidate the previous credential.
    state
        .cache
        .del(
            user_center::cache::key::mfa_attempt
                .key(&user.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    user_center::service::password::PasswordIdentityService::create(
        &db,
        user,
        local_provider,
        user.to_string(),
        "OriginalPass123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (primary, primary_id) = state
        .session_service()
        .create(user, None, None, None, None)
        .await
        .unwrap();
    sec::execute(
        &db,
        "UPDATE sso_sessions SET reauthenticated_at=NULL WHERE id=$1",
        vec![primary_id.into()],
    )
    .await
    .unwrap();
    b.cookies.insert("pero_sso".into(), primary.clone());
    b.call(&app, "/sso/mfa", None).await;
    for action in ["verify", "reauth"] {
        // Reset only the fixture's replay marker so both transitions can use
        // the real current OTP without a wall-clock sleep.
        sec::execute(
            &db,
            "UPDATE user_mfa SET last_step=-1 WHERE user_id=$1",
            vec![user.into()],
        )
        .await
        .unwrap();
        let code = new_otp
            .generate(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
            .to_string();
        let previous = b.cookies.get("pero_sso").unwrap().clone();
        let path = if action == "verify" {
            "/sso/mfa"
        } else {
            "/account/reauth"
        };
        let (_, challenge) = b
            .call(
                &app,
                &format!("{path}?redirect=%2Faccount%2Fsecurity"),
                None,
            )
            .await;
        let (_, response) = b
            .call(
                &app,
                path,
                Some(&[
                    ("action", action),
                    ("code", if action == "verify" { &code } else { "" }),
                    ("password", "OriginalPass123!"),
                    ("redirect", "/account/security"),
                    (
                        "mfa_challenge",
                        challenge["data"]["mfa_verification"]["token"]
                            .as_str()
                            .unwrap_or_default(),
                    ),
                ]),
            )
            .await;
        assert_eq!(response["redirect"], "/account/security", "{response}");
        assert_ne!(
            b.cookies.get("pero_sso").unwrap(),
            &previous,
            "{action} must return its rotated cookie"
        );
        assert!(
            state
                .session_service()
                .validate(&previous)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .session_service()
                .validate(b.cookies.get("pero_sso").unwrap())
                .await
                .unwrap()
                .is_some()
        );
        let session = state
            .session_service()
            .validate(b.cookies.get("pero_sso").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            has_recent_auth(&db, session.id, &state.config.sso).await,
            action == "reauth",
            "TOTP alone cannot manufacture a primary credential proof"
        );
    }
    sec::execute(
        &db,
        "UPDATE admin_roles SET role='admin' WHERE user_id=$1",
        vec![user.into()],
    )
    .await
    .unwrap();
    let (status, _) = b.call(&app, "/dashboard/apps", None).await;
    assert_eq!(status, StatusCode::OK);
    sec::execute(
        &db,
        "DELETE FROM admin_roles WHERE user_id=$1",
        vec![user.into()],
    )
    .await
    .unwrap();
    let (status, _) = b.call(&app, "/dashboard/apps", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    sec::execute(
        &db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![user.into()],
    )
    .await
    .unwrap();
    b.call(&app, "/dashboard/admins", None).await;
    let (status, v) = b
        .call(
            &app,
            "/dashboard/admins",
            Some(&[("user_id", &user.to_string()), ("role", "remove")]),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "cannot_change_own_admin_role");
    let optional = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'optional-mfa')",
        vec![optional.into()],
    )
    .await
    .unwrap();
    sec::execute(&db,"INSERT INTO user_mfa(user_id,secret_enc) VALUES($1,pgp_sym_encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',current_setting('app.encrypt_key')))",vec![optional.into()]).await.unwrap();
    user_center::service::password::PasswordIdentityService::create(
        &db,
        optional,
        local_provider,
        optional.to_string(),
        "OptionalPass123!",
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let optional_identity = Uuid::now_v7();
    sec::execute(&db,"INSERT INTO identities(id,user_id,provider_id,kind,subject) VALUES($1,$2,$3,'oauth','optional-subject')",vec![optional_identity.into(),optional.into(),oidc_provider.into()]).await.unwrap();
    let (optional_token, optional_id) = state
        .session_service()
        .create_social(optional, optional_identity, oidc_provider, None, None, None)
        .await
        .unwrap();
    assert!(
        state
            .session_service()
            .validate(&optional_token)
            .await
            .unwrap()
            .is_some()
    );
    let optional_session = user_center::db::entity::sso_sessions::Entity::find_by_id(optional_id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let proof_at = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    let (rotated_token, _) = user_center::service::mfa::record_oidc_reauthentication(
        &state,
        &optional_session,
        oidc_provider,
        "optional-subject",
        Some(proof_at),
    )
    .await
    .unwrap();
    b.cookies.insert("pero_sso".into(), rotated_token);
    let (_, proof_ready) = b.call(&app, "/account/reauth", None).await;
    assert_eq!(proof_ready["data"]["has_password"], true);
    assert_eq!(proof_ready["data"]["oidc_reauth_ready"], true);
    let (_, response) = b
        .call(
            &app,
            "/account/reauth",
            Some(&[("action", "reauth"), ("redirect", "/account/security")]),
        )
        .await;
    assert_eq!(response["redirect"], "/account/security", "{response}");
    let reauthenticated = state
        .session_service()
        .validate(b.cookies.get("pero_sso").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reauthenticated.reauthenticated_at.unwrap().unix_timestamp(),
        proof_at.unix_timestamp(),
        "Completing OIDC reauthentication must retain the original authentication time"
    );
    drop(app);
    drop(state);
    db.close().await.unwrap();
    drop(guard);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn password_login_challenges_before_redirect_and_activity_is_visible() {
    use user_center::service::password::PasswordIdentityService;
    let fixture = database::DatabaseFixture::new().await;
    let cfg: user_center::config::AppConfig = serde_json::from_value(serde_json::json!({
        "database":{"url":fixture.url,"encrypt_key":"login-activity-test-key","min_connections":1},
        "redis":{"url":std::env::var("PERO_TEST_REDIS_URL").unwrap()},
        "sso":{
            "cookie_signing_secret":"login-activity-test-signing-secret-long-enough",
            "mfa_challenge_ttl_seconds":90,
            "primary_auth_max_age_seconds":600,
            "mfa_max_age_seconds":420
        }
    }))
    .unwrap();
    let (db, guard) = user_center::db::init::init_db(&cfg).await.unwrap();
    let cache = pero_cache_redis::RedisCacheStore::from_config(&cfg.redis).unwrap();
    let http = pero_http_client_reqwest::ReqwestHttpClient::from_config(&cfg.http_config).unwrap();
    let state = AppState::new(cfg, db.clone(), cache, http);
    let user = Uuid::now_v7();
    let provider = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'activity-user')",
        vec![user.into()],
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "INSERT INTO identity_providers(id,code,name,kind,issuer) VALUES($1,'local','Local','local','http://localhost:8080')",
        vec![provider.into()],
    )
    .await
    .unwrap();
    let password = PasswordIdentityService::hash_password("ActivityPass123!")
        .await
        .unwrap();
    PasswordIdentityService::create_hashed(
        &db,
        user,
        provider,
        user.to_string(),
        password,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "INSERT INTO admin_roles(user_id,role) VALUES($1,'super_admin')",
        vec![user.into()],
    )
    .await
    .unwrap();
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    sec::execute(&db,"INSERT INTO user_mfa(user_id,secret_enc,enabled) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),true)",vec![user.into(),secret.into()]).await.unwrap();
    let app = browser_router(&state, user);
    let mut browser = Browser {
        cookies: Default::default(),
        csrf: String::new(),
    };
    browser.call(&app, "/account/login", None).await;
    let (_, missing) = browser
        .call(
            &app,
            "/account/login",
            Some(&[
                ("identifier_type", "username"),
                ("identifier", "missing-activity-user"),
                ("password", "wrong-password"),
            ]),
        )
        .await;
    assert_eq!(missing["data"]["error"], "invalid_credentials", "{missing}");
    let (_, login) = browser
        .call(
            &app,
            "/account/login",
            Some(&[
                ("identifier_type", "username"),
                ("identifier", "activity-user"),
                ("password", "ActivityPass123!"),
                ("redirect", "/dashboard/events"),
            ]),
        )
        .await;
    assert_eq!(login["redirect"], "/sso/mfa?redirect=%2Fdashboard%2Fevents");
    let (_, gate) = browser.call(&app, "/dashboard/events", None).await;
    assert_eq!(gate["redirect"], "/sso/mfa?redirect=%2Fdashboard%2Fevents");
    let (_, challenge) = browser
        .call(&app, gate["redirect"].as_str().unwrap(), None)
        .await;
    assert_eq!(challenge["data"]["pending"], true);
    let (_, update) = browser
        .call(&app, "/account/profile", Some(&[("nickname", "pending")]))
        .await;
    assert_eq!(update["redirect"], "/sso/mfa?redirect=%2Faccount%2Fprofile");
    assert!(
        state
            .session_service()
            .validate(browser.cookies.get("pero_sso").unwrap())
            .await
            .unwrap()
            .is_some()
    );
    let code = sec::totp(secret, "activity-user")
        .unwrap()
        .generate(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
        .to_string();
    let (_, verified) = browser
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                ("redirect", "/dashboard/events"),
                (
                    "mfa_challenge",
                    challenge["data"]["mfa_verification"]["token"]
                        .as_str()
                        .unwrap(),
                ),
            ]),
        )
        .await;
    assert_eq!(verified["redirect"], "/dashboard/events");
    for path in [
        "/account/activity",
        "/dashboard/events?event_type=login_success&q=activity",
    ] {
        let (status, activity) = browser.call(&app, path, None).await;
        assert_eq!(status, StatusCode::OK, "{activity}");
        assert_eq!(
            activity["data"]["rows"].as_array().unwrap().len(),
            1,
            "{activity}"
        );
        assert_eq!(activity["data"]["rows"][0]["username"], "activity-user");
        assert_eq!(activity["data"]["rows"][0]["event_type"], "login_success");
    }
    for role in ["super_admin", "admin", "remove"] {
        let (status, rejected) = browser
            .call(
                &app,
                "/dashboard/admins",
                Some(&[("user_id", &user.to_string()), ("role", role)]),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"], "cannot_change_own_admin_role");
        assert!(
            state
                .session_service()
                .validate(browser.cookies.get("pero_sso").unwrap())
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            sec::role(&db, user).await.unwrap().as_deref(),
            Some("super_admin")
        );
    }
    let other = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO users(id,username) VALUES($1,'activity-other')",
        vec![other.into()],
    )
    .await
    .unwrap();
    let (_, results) = browser
        .call(&app, "/dashboard/admins/users?q=activity", None)
        .await;
    assert_eq!(results["users"].as_array().unwrap().len(), 1);
    assert_eq!(results["users"][0]["id"], other.to_string());
    let (_, roles) = browser
        .call(&app, "/dashboard/admins?q=activity&role=super_admin", None)
        .await;
    assert_eq!(roles["data"]["current_user_id"], user.to_string());
    assert_eq!(roles["data"]["rows"].as_array().unwrap().len(), 1);
    // Per-user application settings are independent from the mandatory dashboard factor.
    let ordinary_app = Uuid::now_v7();
    let client = Uuid::now_v7();
    sec::execute(
        &db,
        "INSERT INTO apps(id,code,name) VALUES($1,$2,'Personal MFA test')",
        vec![ordinary_app.into(), ordinary_app.to_string().into()],
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "INSERT INTO user_app_access(user_id,app_id) VALUES($1,$2)",
        vec![user.into(), ordinary_app.into()],
    )
    .await
    .unwrap();
    sec::execute(&db,"INSERT INTO oauth_clients(id,app_id,identifier,secret_hash,type,redirect_uris,scopes,require_pkce) VALUES($1,$2,$3,'test-hash','confidential',ARRAY['https://client.example.test/callback'],ARRAY['openid'],false)",vec![client.into(),ordinary_app.into(),client.to_string().into()]).await.unwrap();
    let (_, applications) = browser.call(&app, "/account/applications", None).await;
    assert_eq!(applications["data"]["mfa_enabled"], true);
    assert_eq!(applications["data"]["rows"][0]["require_mfa"], false);
    let endpoint = format!("/account/applications/{ordinary_app}/mfa");
    let (status, result) = browser
        .call(&app, &endpoint, Some(&[("action", "enable_mfa")]))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let (_, applications) = browser.call(&app, "/account/applications", None).await;
    assert_eq!(applications["data"]["rows"][0]["require_mfa"], true);
    // Password login for an enrolled super administrator must reach the target
    // application before applying its explicitly enabled MFA preference.
    let authorize = format!(
        "/oauth2/authorize?client_id={client}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&response_type=code&scope=openid&state=personal-mfa"
    );
    browser.cookies.remove("pero_sso");
    browser.call(&app, "/account/login", None).await;
    let (_, login) = browser
        .call(
            &app,
            "/account/login",
            Some(&[
                ("identifier_type", "username"),
                ("identifier", "activity-user"),
                ("password", "ActivityPass123!"),
                ("redirect", &authorize),
            ]),
        )
        .await;
    assert_eq!(login["redirect"], authorize);
    let (_, device) = browser.call(&app, "/device", None).await;
    assert_eq!(
        device["redirect"], "/sso/mfa?redirect=%2Fdevice",
        "{device}"
    );
    let (_, silent) = browser
        .call(&app, &format!("{authorize}&prompt=none"), None)
        .await;
    assert!(
        silent["redirect"]
            .as_str()
            .unwrap()
            .contains("error=interaction_required"),
        "{silent}"
    );
    let (_, challenge) = browser.call(&app, &authorize, None).await;
    let challenge_url = challenge["redirect"].as_str().unwrap();
    assert!(challenge_url.starts_with("/sso/mfa?"));
    let (_, challenge) = browser.call(&app, challenge_url, None).await;
    assert!(
        challenge["data"]["redirect"]
            .as_str()
            .unwrap()
            .starts_with("/oauth2/authorize/resume?continuation=")
    );
    // Ordinary apps without the personal setting continue through consent without MFA.
    sec::execute(
        &db,
        "UPDATE user_app_access SET require_mfa=false WHERE user_id=$1 AND app_id=$2",
        vec![user.into(), ordinary_app.into()],
    )
    .await
    .unwrap();
    let (_, authorized) = browser.call(&app, &authorize, None).await;
    assert_eq!(authorized["redirect"], "/sso/consent");
    let (_, dashboard) = browser.call(&app, "/dashboard/events", None).await;
    assert_eq!(
        dashboard["redirect"],
        "/sso/mfa?redirect=%2Fdashboard%2Fevents"
    );
    // A primary-only session can open the reauthentication challenge.
    let (_, reauth) = browser
        .call(
            &app,
            "/account/reauth?redirect=%2Faccount%2Fapplications",
            None,
        )
        .await;
    assert_eq!(reauth["view"], "SecurityView");
    assert!(reauth["data"]["mfa_verification"]["token"].is_string());
    let primary = browser.cookies.get("pero_sso").unwrap().clone();
    sec::execute(
        &db,
        "UPDATE sso_sessions SET created_at=now()-interval '47 minutes',reauthenticated_at=now()-interval '11 minutes' WHERE token_hash=$1",
        vec![pero_utils::crypto::sha256_hex(&primary).into()],
    )
    .await
    .unwrap();
    let target = "/dashboard/events?event_type=login_success";
    let (_, profile) = browser.call(&app, "/account/profile", None).await;
    assert_eq!(
        profile["redirect"],
        "/sso/mfa?redirect=%2Faccount%2Fprofile"
    );
    let (_, security) = browser.call(&app, "/account/security", None).await;
    assert!(security["data"]["mfa_verification"]["token"].is_string());
    assert_eq!(security["data"]["redirect"], "/account/security");
    let (_, gate) = browser.call(&app, target, None).await;
    let challenge_url = gate["redirect"].as_str().unwrap();
    let before_challenge = time::OffsetDateTime::now_utc();
    let (_, challenge) = browser.call(&app, challenge_url, None).await;
    assert_eq!(challenge["view"], "SecurityView");
    assert_eq!(challenge["data"]["redirect"], target);
    let challenge_token = challenge["data"]["mfa_verification"]["token"]
        .as_str()
        .unwrap();
    let (_, retargeted) = browser
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                ("redirect", "/dashboard"),
                ("mfa_challenge", challenge_token),
            ]),
        )
        .await;
    assert_eq!(retargeted["data"]["error"], "mfa_challenge_expired");
    assert_eq!(
        challenge["data"]["mfa_verification"]["recovery_requires_login"],
        true
    );
    let (_, recovery) = browser
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "recover"),
                ("code", "unused"),
                ("redirect", target),
            ]),
        )
        .await;
    let recovery_login = recovery["redirect"].as_str().unwrap();
    let login = url::Url::parse(&format!("http://pero.local{recovery_login}")).unwrap();
    assert_eq!(login.path(), "/account/login");
    assert!(
        login
            .query_pairs()
            .any(|(key, value)| key == "mfa_recovery" && value == "1")
    );
    assert!(
        login
            .query_pairs()
            .any(|(key, value)| key == "redirect" && value == challenge_url)
    );

    let key = state
        .config
        .sso
        .cookie_signing_secret
        .expose_secret()
        .as_bytes();
    let mut expired_claim: serde_json::Value =
        pero_utils::crypto::decode_signed_json(challenge_token, key).unwrap();
    let challenge_ttl = time::Duration::seconds(state.config.sso.mfa_challenge_ttl_seconds);
    let after_challenge = time::OffsetDateTime::now_utc();
    let expires_at = time::OffsetDateTime::parse(
        expired_claim["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(
        (before_challenge + challenge_ttl..=after_challenge + challenge_ttl).contains(&expires_at)
    );
    expired_claim["expires_at"] = serde_json::json!("1970-01-01T00:00:00Z");
    let expired_token = pero_utils::crypto::encode_signed_json(&expired_claim, key).unwrap();
    let (_, expired) = browser
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                ("redirect", target),
                ("mfa_challenge", &expired_token),
            ]),
        )
        .await;
    assert_eq!(expired["data"]["error"], "mfa_challenge_expired");
    assert!(expired["data"]["mfa_verification"].is_null());

    let (_, restarted) = browser.call(&app, challenge_url, None).await;
    // The fixture already used the current TOTP in the first dashboard login.
    sec::execute(
        &db,
        "UPDATE user_mfa SET last_step=-1 WHERE user_id=$1",
        vec![user.into()],
    )
    .await
    .unwrap();
    let code = sec::totp(secret, "activity-user")
        .unwrap()
        .generate(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
        .to_string();
    let (_, verified) = browser
        .call(
            &app,
            "/sso/mfa",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                ("redirect", target),
                (
                    "mfa_challenge",
                    restarted["data"]["mfa_verification"]["token"]
                        .as_str()
                        .unwrap(),
                ),
            ]),
        )
        .await;
    assert_eq!(verified["redirect"], target);
    let (_, profile) = browser.call(&app, "/account/profile", None).await;
    assert_eq!(profile["view"], "ProfileView");
    let (_, dashboard) = browser.call(&app, target, None).await;
    assert_eq!(dashboard["view"], "ActivityListView");
    let (_, write) = browser.call(&app, "/dashboard/admins", Some(&[])).await;
    assert_eq!(write["redirect"], "/account/reauth?redirect=%2Fdashboard");
    let source = "/dashboard/admins?page=2&search=ops";
    for (header, expected) in [(source, source), ("https://example.invalid", "/dashboard")] {
        let (_, result) = browser
            .call_from(&app, "/dashboard/admins", Some(&[]), Some(header))
            .await;
        let mut challenge = "/account/reauth".to_owned();
        pero_utils::encode::append_query_param(&mut challenge, "redirect", expected);
        assert_eq!(result["redirect"], challenge);
    }
    let (_, change_password) = browser
        .call(&app, "/account/change-password", Some(&[]))
        .await;
    assert_eq!(
        change_password["redirect"],
        "/account/reauth?redirect=%2Faccount%2Fchange-password"
    );

    let reauth_url = write["redirect"].as_str().unwrap();
    let (_, primary_only) = browser.call(&app, reauth_url, None).await;
    assert_eq!(primary_only["data"]["reauth_mfa_required"], false);
    let login_fail = pero_cache_redis::rate_limit_key::login_fail
        .key(&user.to_string())
        .unwrap();
    state.cache.set(login_fail.clone(), &4u32).await.unwrap();
    // Two tabs must observe the same five-failure boundary, even when both
    // requests arrive before the first password check finishes.
    let mut other = Browser {
        cookies: browser.cookies.clone(),
        csrf: browser.csrf.clone(),
    };
    let attempt = [("action", "reauth"), ("password", "incorrect")];
    let ((_, first), (_, second)) = tokio::join!(
        browser.call(&app, "/account/reauth", Some(&attempt)),
        other.call(&app, "/account/reauth", Some(&attempt)),
    );
    let mut errors = [&first, &second].map(|r| r["data"]["error"].as_str().unwrap());
    errors.sort();
    assert_eq!(errors, ["account_locked", "invalid_credentials"]);
    use user_center::db::{entity::login_events, enums::LoginEventType};
    assert_eq!(
        login_events::Entity::find()
            .filter(login_events::Column::UserId.eq(user))
            .filter(login_events::Column::EventType.eq(LoginEventType::LoginFailure))
            .count(&db)
            .await
            .unwrap(),
        2,
    );
    assert_eq!(
        state.cache.get::<u32>(login_fail.clone()).await.unwrap(),
        Some(5)
    );
    let (_, locked) = browser
        .call(
            &app,
            "/account/reauth",
            Some(&[("action", "reauth"), ("password", "ActivityPass123!")]),
        )
        .await;
    assert_eq!(locked["data"]["error"], "account_locked");
    state.cache.del(login_fail).await.unwrap();
    state
        .cache
        .del(
            user_center::cache::key::mfa_attempt
                .key(&user.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, verified) = browser
        .call(
            &app,
            "/account/reauth",
            Some(&[
                ("action", "reauth"),
                ("password", "ActivityPass123!"),
                ("redirect", "/dashboard"),
            ]),
        )
        .await;
    assert_eq!(verified["redirect"], "/dashboard");
    let (_, recent) = browser.call(&app, reauth_url, None).await;
    assert_eq!(recent["redirect"], "/dashboard");
    let session = state
        .session_service()
        .validate(browser.cookies.get("pero_sso").unwrap())
        .await
        .unwrap()
        .unwrap();
    sec::execute(
        &db,
        "UPDATE sso_sessions SET mfa_verified_at=now()-interval '8 minutes' WHERE id=$1",
        vec![session.id.into()],
    )
    .await
    .unwrap();
    let (_, mfa_only) = browser.call(&app, reauth_url, None).await;
    let token = mfa_only["data"]["mfa_verification"]["token"]
        .as_str()
        .unwrap();
    sec::execute(
        &db,
        "UPDATE user_mfa SET last_step=-1 WHERE user_id=$1",
        vec![user.into()],
    )
    .await
    .unwrap();
    let code = sec::totp(secret, "activity-user")
        .unwrap()
        .generate_current()
        .to_string();
    let (_, verified) = browser
        .call(
            &app,
            "/account/reauth",
            Some(&[
                ("action", "verify"),
                ("code", &code),
                ("redirect", "/dashboard"),
                ("mfa_challenge", token),
            ]),
        )
        .await;
    assert_eq!(verified["redirect"], "/dashboard");
    let updated = state
        .session_service()
        .validate(browser.cookies.get("pero_sso").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.reauthenticated_at, session.reauthenticated_at);
    assert!(has_recent_auth(&db, updated.id, &state.config.sso).await);

    sec::execute(
        &db,
        "UPDATE sso_sessions SET reauthenticated_at=now()-interval '11 minutes',mfa_verified_at=now()-interval '8 minutes' WHERE id=$1",
        vec![updated.id.into()],
    )
    .await
    .unwrap();
    sec::execute(
        &db,
        "UPDATE user_mfa SET last_step=-1 WHERE user_id=$1",
        vec![user.into()],
    )
    .await
    .unwrap();
    let (_, combined) = browser.call(&app, reauth_url, None).await;
    let challenge = &combined["data"]["mfa_verification"];
    assert_eq!(challenge["mfa_only"], false);
    let token = challenge["token"].as_str().unwrap();
    let mut expired: serde_json::Value =
        pero_utils::crypto::decode_signed_json(token, key).unwrap();
    expired["expires_at"] = serde_json::json!("1970-01-01T00:00:00Z");
    let expired_token = pero_utils::crypto::encode_signed_json(&expired, key).unwrap();
    let code = sec::totp(secret, "activity-user")
        .unwrap()
        .generate_current()
        .to_string();
    for (challenge, valid) in [(&expired_token[..], false), (token, true)] {
        let (_, result) = browser
            .call(
                &app,
                "/account/reauth",
                Some(&[
                    ("action", "reauth"),
                    ("password", "ActivityPass123!"),
                    ("code", &code),
                    ("redirect", "/dashboard"),
                    ("mfa_challenge", challenge),
                ]),
            )
            .await;
        if valid {
            assert_eq!(result["redirect"], "/dashboard", "{result}");
        } else {
            assert_eq!(result["data"]["error"], "mfa_challenge_expired");
        }
    }

    let mut force_login = url::Url::parse("http://pero.local/account/login?force=1").unwrap();
    force_login
        .query_pairs_mut()
        .append_pair("redirect", challenge_url);
    let (_, login) = browser
        .call(&app, &force_login[url::Position::BeforePath..], None)
        .await;
    assert_eq!(login["view"], "AccountLoginView");
    assert_eq!(login["data"]["redirect"], challenge_url);

    browser.cookies.remove("pero_sso");
    let (_, login) = browser.call(&app, challenge_url, None).await;
    let target = url::Url::parse(&format!(
        "http://pero.local{}",
        login["redirect"].as_str().unwrap()
    ))
    .unwrap();
    assert_eq!(target.path(), "/account/login");
    assert!(
        target
            .query_pairs()
            .any(|(key, value)| key == "redirect" && value == challenge_url)
    );
    guard.shutdown().await;
    fixture.cleanup().await;
}

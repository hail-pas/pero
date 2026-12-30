use super::*;

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn user_clients_require_initial_grants_and_device_scopes() {
    use user_center::service::applications::client::DEVICE_GRANT;

    let f = Fixture::new().await;
    let (cookies, csrf) = f.admin_login().await;
    let router = f.router();
    let path = format!("/dashboard/clients/{}/edit", f.client);
    for grants in [
        vec![],
        vec!["refresh_token"],
        vec!["AUTHORIZATION_CODE"],
        vec!["authorization_code", "authorization_code"],
    ] {
        let result = f
            .state
            .db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "UPDATE oauth_clients SET grant_types=$1 WHERE id=$2",
                [
                    grants
                        .into_iter()
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .into(),
                    f.client.into(),
                ],
            ))
            .await;
        assert!(result.is_err());
    }
    for scope in [
        "",
        "svc.machine",
        "has space",
        "has\\slash",
        "has\"quote",
        "非ASCII",
    ] {
        let result = f.state.db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres, "UPDATE oauth_clients SET grant_types=ARRAY['authorization_code',$2::text], scopes=ARRAY[$3::text] WHERE id=$1",
            [f.client.into(),DEVICE_GRANT.into(),scope.into()],
        )).await;
        assert!(result.is_err());
    }
    let mixed = format!("authorization_code,{DEVICE_GRANT}");
    for (grants, scope, expected) in [
        ("", "openid", StatusCode::BAD_REQUEST),
        ("refresh_token", "openid", StatusCode::BAD_REQUEST),
        (mixed.as_str(), "svc.machine", StatusCode::BAD_REQUEST),
        (mixed.as_str(), "openid,openid", StatusCode::BAD_REQUEST),
        (mixed.as_str(), "openid", StatusCode::OK),
        (DEVICE_GRANT, "svc.machine", StatusCode::BAD_REQUEST),
        (DEVICE_GRANT, "openid", StatusCode::OK),
    ] {
        let form = [
            ("csrf_token", csrf.as_str()),
            ("client_type", "confidential"),
            ("name", "Renamed"),
            ("redirect_uris", "https://client.example.test/callback"),
            ("post_logout_redirect_uris", ""),
            ("scopes", scope),
            ("grant_types", grants),
            ("login_uri", ""),
            ("require_pkce", "false"),
            ("access_token_ttl", "7200"),
            ("refresh_token_ttl", "2592000"),
            ("id_token_ttl", "7200"),
        ];
        let (status, response, _) = call(&router, &cookies, &path, Some(&form)).await;
        assert_eq!(status, expected);
        if !status.is_success() {
            let expected = if grants.is_empty() || grants == "refresh_token" {
                "unsupported_grant_type"
            } else {
                "invalid_scope"
            };
            assert_eq!(response["error"], expected);
        }
    }
    f.cleanup().await;
}

#[test]
#[ignore = "requires Python 3.11+ on Linux or macOS"]
fn oauth_client_example_contracts() {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/oauth-clients"
        ))
        .args(["-B", "-m", "unittest", "-v", "test_examples.Examples"])
        .status()
        .expect("run OAuth client example tests with Python 3.11+");
    assert!(status.success(), "OAuth client example tests: {status}");
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn non_browser_checks_are_read_only_and_super_admin_only() {
    let f = Fixture::new().await;
    let (cookies, _) = f.admin_login().await;
    let router = f.router();
    let path = format!("/dashboard/apps/{}/integration?client={}", f.app, f.client);
    f.sql("UPDATE oauth_clients SET grant_types=ARRAY['authorization_code','urn:ietf:params:oauth:grant-type:device_code'],scopes=ARRAY['openid'] WHERE id=$1",vec![f.client.into()]).await;
    let view = get_json(&router, &cookies, &path).await;
    let checks = view["data"]["checks"].as_array().unwrap();
    for key in ["device_grant", "device_scopes", "code_grant", "redirects"] {
        assert!(
            checks
                .iter()
                .any(|c| c["code"] == key && c["passed"] == true)
        );
    }
    f.sql("UPDATE oauth_clients SET grant_types=ARRAY['urn:ietf:params:oauth:grant-type:device_code'],redirect_uris='{}',scopes=ARRAY['openid'] WHERE id=$1",vec![f.client.into()]).await;
    let view = get_json(&router, &cookies, &path).await;
    let checks = view["data"]["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["code"] == "device_scopes" && c["passed"] == true)
    );
    assert!(!checks.iter().any(|c| c["code"] == "redirects"));
    assert!(
        view["data"]["grant_checks"]["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/device")
    );
    assert!(!view.to_string().contains(&f.secret));
    f.sql(
        "DELETE FROM admin_roles WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, &path, None).await.0,
        StatusCode::FORBIDDEN
    );
    f.cleanup().await;
}

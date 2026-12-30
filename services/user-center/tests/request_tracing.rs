use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::IntoResponse,
};
use pero_cache_redis::RedisCacheStore;
use pero_http_client_reqwest::ReqwestHttpClient;
use serde_json::{Value, json};
use tower::ServiceExt;
use user_center::{config::AppConfig, state::app::AppState};

#[tokio::test]
async fn request_logs_omit_unmatched_paths_and_redact_route_parameters_and_queries() {
    let directory = std::env::temp_dir().join(format!("pero-tracing-{}", uuid::Uuid::now_v7()));
    let static_dir = directory.join("static");
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(static_dir.join("app.js"), "export default 1").unwrap();
    let log_path = directory.join("requests.log");
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(std::fs::File::create(&log_path).unwrap())
        .finish();

    let config: AppConfig = serde_json::from_value(json!({
        "database": {"url": "postgres://unused:secret@127.0.0.1/unused", "encrypt_key": "test-key"},
        "redis": {"url": "redis://127.0.0.1:6379"},
        "sso": {"cookie_signing_secret": "test-only-cookie-secret-long-enough"},
        "frontend": {"static_dir": static_dir}
    }))
    .unwrap();
    let cache = RedisCacheStore::from_config(&config.redis).unwrap();
    let http = ReqwestHttpClient::from_config(&config.http_config).unwrap();
    let app = user_center::router::build(AppState::new(config, Default::default(), cache, http));
    let cases = [
        (
            "/api/tenants/not-a-uuid",
            "/api/tenants/{id}",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/missing/private-path-value",
            "<unmatched>",
            StatusCode::NOT_FOUND,
        ),
        ("/static/app.js", "<unmatched>", StatusCode::OK),
        ("/static/missing.js", "<unmatched>", StatusCode::NOT_FOUND),
        ("/sso/reset-password", "/sso/reset-password", StatusCode::OK),
    ];

    {
        let _subscriber = tracing::subscriber::set_default(subscriber);
        let failure = pero_error::AppError::internal("oauth_dependency_failure", "unavailable")
            .with_extension("state", "private-query-value");
        let _ = user_center::web::error::OAuthError::Internal(failure).into_response();
        let _ = user_center::web::util::dependency_error(sea_orm::DbErr::Custom(
            "row contains private-query-value".into(),
        ));
        for (path, _, status) in cases {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{path}?token=private-query-value"))
                        .header("Authorization", "Bearer private-authorization-value")
                        .header("Cookie", "pero_password_reset=private-cookie-value")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
    }

    let logs = std::fs::read_to_string(&log_path).unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert!(logs.contains("oauth_dependency_failure"));
    assert!(!logs.contains("private-query-value"));
    assert!(!logs.contains("private-authorization-value"));
    assert!(!logs.contains("private-cookie-value"));
    assert!(!logs.contains("private-path-value"));
    assert!(!logs.contains("not-a-uuid"));
    let responses: Vec<_> = logs
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["target"] == "tower_http::trace::on_response")
        .map(|event| {
            (
                event["span"]["path"].clone(),
                event["fields"]["status"].clone(),
            )
        })
        .collect();
    assert_eq!(
        responses,
        cases.map(|(_, path, status)| (json!(path), json!(status.as_u16())))
    );
}

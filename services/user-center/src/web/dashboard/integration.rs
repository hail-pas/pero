//! A guided client setup and an opt-in diagnostic authorization flow.
use super::{
    dto::{AppSummary, ClientSummary},
    guard::AdminContext,
};
use crate::{
    db::{
        entity::apps,
        enums::{CommonStatus, OauthClientType},
    },
    service::{
        ManagementError,
        applications::{
            client,
            integration::{self, callback_uri},
        },
        oauth2::device,
        organizations::tenant_context,
    },
    state::app::AppState,
    web::{navigation::UserLayout, util},
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use sea_orm::EntityTrait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Default, Deserialize)]
pub struct ListQuery {
    client: Option<Uuid>,
    test: Option<String>,
    #[serde(default)]
    test_error: String,
}
#[derive(Serialize)]
struct Check {
    code: &'static str,
    passed: bool,
}
#[derive(Serialize)]
struct GrantChecks {
    verification_uri: String,
}
#[derive(Serialize)]
struct IntegrationView {
    layout: UserLayout,
    csrf_token: String,
    app: AppSummary,
    clients: Vec<ClientSummary>,
    selected_client: Option<Uuid>,
    token_activity: Option<crate::service::monitor::StageReport>,
    active_sessions: Option<i64>,
    diagnostic_tenants: Vec<tenant_context::TenantChoice>,
    test_tenant_id: Option<Uuid>,
    issuer: String,
    callback_uri: String,
    checks: Vec<Check>,
    grant_checks: GrantChecks,
    test: String,
    test_ready: bool,
    test_success: bool,
    error: String,
}
pub async fn get(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Response {
    match page(&state, jar, admin, id, query, None).await {
        Ok(response) => response,
        Err(e) => util::management_response(Err(e)),
    }
}
async fn page(
    state: &AppState,
    jar: CookieJar,
    admin: AdminContext,
    id: Uuid,
    query: ListQuery,
    success: Option<crate::cache::key::DiagnosticWorkspace>,
) -> Result<Response, ManagementError> {
    let app = apps::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    let clients = crate::db::helper::admin::list_clients_by_app(&state.db, id).await?;
    let selected = match query.client {
        Some(id) => Some(
            clients
                .iter()
                .find(|c| c.id == id)
                .ok_or(ManagementError::Invalid("not_found"))?,
        ),
        None => clients.first(),
    };
    let mut checks = vec![
        Check {
            code: "app_active",
            passed: app.status == CommonStatus::Active,
        },
        Check {
            code: "signing_key",
            passed: crate::db::helper::signing_key::find_active_signing_key(&state.db)
                .await?
                .is_some_and(|key| {
                    key.private_key_pem.as_deref().is_some_and(|private| {
                        pero_utils::oauth::jwk::validate_signing_key(
                            &key.key.public_key_pem,
                            Some(private),
                        )
                        .is_ok()
                    })
                }),
        },
    ];
    let callback_uri = callback_uri(state);
    let verification_uri = device::verification_uri(state);
    let mut diagnostic_tenants = Vec::new();
    if let Some(c) = selected {
        checks.push(Check {
            code: "credentials",
            passed: match c.r#type {
                OauthClientType::Public => {
                    c.secret_hash.is_none() && c.previous_secret_hash.is_none()
                }
                OauthClientType::Confidential => {
                    c.secret_hash.as_ref().is_some_and(|s| !s.is_empty())
                        && c.secret_expires_at
                            .is_none_or(|end| end > time::OffsetDateTime::now_utc())
                }
            },
        });
        checks.push(Check {
            code: "client_active",
            passed: c.status == CommonStatus::Active,
        });
    }
    if let Some(c) = selected.filter(|c| {
        c.purpose == "service" || c.grant_types.iter().any(|s| s == client::DEVICE_GRANT)
    }) {
        checks.push(Check {
            code: "discovery",
            passed: pero_utils::redirect::is_valid_service_base_url(&state.config.oidc.issuer),
        });
        if c.purpose == "service" {
            checks.extend([
                Check {
                    code: "service_grant",
                    passed: !app.system
                        && c.r#type == OauthClientType::Confidential
                        && c.grant_types == [client::SERVICE_GRANT],
                },
                Check {
                    code: "service_scopes",
                    passed: !c.scopes.is_empty()
                        && c.scopes.iter().all(|s| client::service_scope(s)),
                },
                Check {
                    code: "service_ttl",
                    passed: client::service_ttl(c.access_token_ttl_seconds),
                },
            ]);
        } else {
            checks.extend([
                Check {
                    code: "device_grant",
                    passed: !app.system && c.purpose == "user",
                },
                Check {
                    code: "device_scopes",
                    passed: client::device_scopes(&c.scopes),
                },
                Check {
                    code: "verification_uri",
                    passed: pero_utils::redirect::is_valid_service_base_url(
                        &state.config.sso.base_url,
                    ),
                },
            ]);
        }
    }
    if let Some(c) = selected.filter(|c| {
        c.purpose == "user"
            && (!c.grant_types.iter().any(|s| s == client::DEVICE_GRANT)
                || c.grant_types.iter().any(|s| s == "authorization_code"))
    }) {
        if !app.system
            && c.grant_types
                .iter()
                .any(|grant| grant == "authorization_code")
        {
            diagnostic_tenants = tenant_context::choices(&state.db, admin.user.id, id).await?;
        }
        checks.extend([
            Check {
                code: "openid",
                passed: c.scopes.iter().any(|s| s == "openid"),
            },
            Check {
                code: "code_grant",
                passed: c.grant_types.iter().any(|s| s == "authorization_code"),
            },
            Check {
                code: "pkce",
                passed: c.require_pkce,
            },
            Check {
                code: "redirects",
                passed: !c.redirect_uris.is_empty()
                    && pero_utils::redirect::validate_oauth_redirect_uris(
                        &c.redirect_uris,
                        c.r#type == OauthClientType::Public,
                    )
                    .is_ok(),
            },
            Check {
                code: "membership",
                passed: crate::service::admission::access::active_app_access(
                    &state.db,
                    admin.user.id,
                    id,
                )
                .await?
                .is_some(),
            },
            Check {
                code: "test_callback",
                passed: c.redirect_uris.contains(&callback_uri),
            },
        ]);
    }
    let active_sessions = if let Some(c) = selected.filter(|c| c.purpose == "user") {
        crate::db::helper::best_effort(
            &state.db,
            std::time::Duration::from_millis(300),
            async |db| {
                tenant_context::active_client_sessions(
                    db,
                    c.id,
                    id,
                    state.config.sso.session_idle_ttl_seconds,
                )
                .await
            },
        )
        .await
    } else {
        None
    };
    let selected_client = selected.map(|c| c.id);
    let mut test = query.test.unwrap_or_default();
    let mut test_tenant_id = success.and_then(|workspace| workspace.id());
    let mut expired = query.test_error == "expired";
    let test_ready = if test.is_empty() {
        false
    } else {
        match integration::flow(state, &test, &admin.session, id).await {
            Ok(value) if Some(value.client_id) == selected_client && value.code.is_some() => {
                test_tenant_id = value.binding.workspace.id();
                if test_tenant_id.is_some_and(|id| !diagnostic_tenants.iter().any(|t| t.id == id)) {
                    test.clear();
                    test_tenant_id = None;
                    expired = true;
                    false
                } else {
                    true
                }
            }
            Ok(_) | Err(ManagementError::Invalid("integration_test_expired")) => {
                test.clear();
                expired = true;
                false
            }
            Err(e) => return Err(e),
        }
    };
    let (layout, csrf_token, jar) = admin.page(state, jar);
    Ok(util::view_response(
        "IntegrationView",
        IntegrationView {
            layout,
            csrf_token,
            app: app.into(),
            clients: clients.into_iter().map(Into::into).collect(),
            selected_client,
            token_activity: selected_client.and_then(|client| state.monitor.client_report(client)),
            active_sessions,
            issuer: state.config.oidc.issuer.clone(),
            callback_uri,
            checks,
            grant_checks: GrantChecks { verification_uri },
            test,
            test_ready,
            diagnostic_tenants,
            test_tenant_id,
            test_success: success.is_some(),
            error: if expired {
                "integration_test_expired".into()
            } else if query.test_error == "access_denied" {
                "integration_access_denied".into()
            } else if !query.test_error.is_empty() {
                "integration_authorization_failed".into()
            } else {
                String::new()
            },
        },
        jar,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    csrf_token: String,
    action: String,
    client_id: Uuid,
    tenant_id: Option<Uuid>,
    #[serde(default)]
    test: String,
    client_secret: Option<String>,
}
pub async fn post(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
    Path(id): Path<Uuid>,
    source: pero_api_axum::extractor::ClientIp,
    Form(input): Form<Input>,
) -> Response {
    util::require_csrf!(state, jar, input);
    let result = match input.action.as_str() {
        "start" => integration::start(&state, &admin.session, id, input.client_id, input.tenant_id)
            .await
            .map(|url| axum::Json(serde_json::json!({"redirect":url})).into_response()),
        "finish" if input.tenant_id.is_none() => match integration::finish(
            &state,
            &admin.session,
            id,
            input.client_id,
            &input.test,
            input.client_secret,
            &source.for_rate_limit(),
        )
        .await
        {
            Ok(workspace) => {
                page(
                    &state,
                    jar,
                    admin,
                    id,
                    ListQuery {
                        client: Some(input.client_id),
                        ..Default::default()
                    },
                    Some(workspace),
                )
                .await
            }
            Err(ManagementError::Invalid("integration_test_expired")) => {
                page(
                    &state,
                    jar,
                    admin,
                    id,
                    ListQuery {
                        client: Some(input.client_id),
                        test_error: "expired".into(),
                        ..Default::default()
                    },
                    None,
                )
                .await
            }
            Err(e) => Err(e),
        },
        _ => Err(ManagementError::Invalid("invalid_request")),
    };
    match result {
        Ok(response) => response,
        Err(e) => util::management_response(Err(e)),
    }
}

#[derive(Deserialize)]
pub struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}
/// A protocol callback, deliberately outside SPA page interception.
pub async fn callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<Callback>,
) -> Response {
    let session = match crate::web::session::extract_session(&state, &jar).await {
        Ok(Some(session)) => session,
        Ok(None) => return Redirect::to("/dashboard/apps").into_response(),
        Err(status) => return status.into_response(),
    };
    match integration::complete_callback(&state, &session, &query.state, query.code, query.error)
        .await
    {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(ManagementError::Invalid("integration_test_expired")) => {
            Redirect::to("/dashboard/apps").into_response()
        }
        Err(e) => util::management_response(Err(e)),
    }
}

#[derive(Deserialize)]
pub struct DiagnosticQuery {
    request: Uuid,
}

/// Execute the normal authorization decision for a server-created diagnostic request.
pub async fn authorize(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<DiagnosticQuery>,
) -> Response {
    let session = match crate::web::session::extract_session(&state, &jar).await {
        Ok(Some(session)) => session,
        Ok(None) => return Redirect::to("/dashboard/apps").into_response(),
        Err(status) => return status.into_response(),
    };
    let request = match integration::authorization_request(&state, &session, query.request).await {
        Ok(request) => request,
        Err(ManagementError::Invalid("integration_test_expired")) => {
            return Redirect::to("/dashboard/apps").into_response();
        }
        Err(error) => return util::management_response(Err(error)),
    };
    match crate::web::oauth2::authorize::resolve_authorization(&state, &jar, &request).await {
        Ok(response) => response.into_response(),
        Err(error) => error.into_response(),
    }
}

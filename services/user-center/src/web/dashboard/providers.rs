use crate::{
    db::enums::IdentityProviderKind,
    service::authentication::provider,
    state::app::AppState,
    web::{
        dashboard::{
            dto::{ProviderDetailView, ProviderFormData, ProviderFormView, ProviderListView},
            guard::AdminContext,
        },
        util::{self, view_response},
    },
};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use pero_api_axum::{json_error, json_ok};

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub page: Option<u64>,
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
    admin: AdminContext,
) -> util::PageResult {
    let (layout, csrf_token, jar) = admin.page(&state, jar);

    let page = crate::config::page_number(query.page);

    let (providers_list, total_pages) =
        crate::db::helper::admin::list_providers(&state.db, page).await?;

    let tpl = ProviderListView {
        layout,
        csrf_token,
        providers: providers_list.into_iter().map(Into::into).collect(),
        page,
        total_pages,
    };
    Ok(view_response("ProviderListView", tpl, jar))
}

pub async fn new_form(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: AdminContext,
) -> Response {
    let (layout, csrf_token, jar) = admin.page(&state, jar);

    let tpl = ProviderFormView {
        layout,
        csrf_token,
        mode: "create".to_owned(),
        provider_id: String::new(),
        form: ProviderFormData {
            kind: "oidc".to_owned(),
            scopes: "openid,profile,email".to_owned(),
            ..Default::default()
        },
        error: String::new(),
    };
    view_response("ProviderFormView", tpl, jar)
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    axum::Form(form): axum::Form<ProviderFormData>,
) -> Response {
    util::require_csrf!(state, jar, form);

    let kind = match IdentityProviderKind::try_from_str(&form.kind) {
        Ok(kind) => kind,
        Err(_) => return json_error("invalid_provider_kind"),
    };
    let input = match provider_input(&form) {
        Ok(input) => input,
        Err(error) => return json_error(&error),
    };
    match provider::create(
        &state.db,
        &admin.actor(&state),
        form.code.trim(),
        kind,
        input,
    )
    .await
    {
        Ok(_) => json_ok(),
        Err(error) => provider_error(error),
    }
}

pub async fn detail(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> util::PageResult {
    let Some(provider) = crate::db::helper::admin::find_provider_by_id(&state.db, id).await? else {
        return Ok(axum::http::StatusCode::NOT_FOUND.into_response());
    };

    let (keys, signing_health) =
        if provider.kind == IdentityProviderKind::Local && admin.access.super_admin {
            let (keys, health) = tokio::try_join!(
                crate::db::helper::admin::list_keys_by_provider(&state.db, id),
                crate::service::oauth2::keys::health(&state.db, id)
            )?;
            (keys, Some(health))
        } else {
            (Vec::new(), None)
        };
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let tpl = ProviderDetailView {
        signing_health,
        layout,
        csrf_token,
        provider: provider.into(),
        keys: keys.into_iter().map(Into::into).collect(),
        error: String::new(),
    };
    Ok(view_response("ProviderDetailView", tpl, jar))
}

pub async fn edit_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<uuid::Uuid>,
    admin: AdminContext,
) -> util::PageResult {
    let (layout, csrf_token, jar) = admin.page(&state, jar);
    let Some(provider) = crate::db::helper::admin::find_provider_by_id(&state.db, id).await? else {
        return Ok(axum::http::StatusCode::NOT_FOUND.into_response());
    };
    if provider.kind == IdentityProviderKind::Local {
        return Ok(Redirect::to(&format!("/dashboard/providers/{}", provider.id)).into_response());
    }

    let tpl = ProviderFormView {
        layout,
        csrf_token,
        mode: "edit".to_owned(),
        provider_id: provider.id.to_string(),
        form: ProviderFormData {
            csrf_token: String::new(),
            code: provider.code,
            name: provider.name,
            kind: provider.kind.to_string(),
            icon: provider
                .settings
                .get("icon")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            issuer: provider.issuer.unwrap_or_default(),
            authorization_endpoint: provider.authorization_endpoint.unwrap_or_default(),
            token_endpoint: provider.token_endpoint.unwrap_or_default(),
            userinfo_endpoint: provider.userinfo_endpoint.unwrap_or_default(),
            jwks_uri: provider.jwks_uri.unwrap_or_default(),
            end_session_endpoint: provider.end_session_endpoint.unwrap_or_default(),
            client_id: provider.client_id.unwrap_or_default(),
            client_secret: String::new(),
            scopes: provider.scopes.join(","),
            settings: {
                let mut s = provider.settings.clone();
                if let Some(obj) = s.as_object_mut() {
                    obj.remove("icon");
                }
                serde_json::to_string_pretty(&s).unwrap_or_default()
            },
            allow_registration: provider
                .settings
                .get("allow_registration")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            enabled: provider.enabled,
        },
        error: String::new(),
    };
    Ok(view_response("ProviderFormView", tpl, jar))
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<ProviderFormData>,
) -> Response {
    util::require_csrf!(state, jar, form);
    let input = match provider_input(&form) {
        Ok(input) => input,
        Err(error) => return json_error(&error),
    };
    match provider::update(&state.db, &admin.actor(&state), id, input).await {
        Ok(_) => json_ok(),
        Err(error) => provider_error(error),
    }
}

pub async fn set_enabled(
    State(state): State<AppState>,
    jar: CookieJar,
    admin: super::guard::AdminContext,
    Path(id): Path<uuid::Uuid>,
    axum::Form(form): axum::Form<super::dto::SetEnabled>,
) -> Response {
    util::require_csrf!(state, jar, form);
    match provider::set_enabled(&state.db, &admin.actor(&state), id, form.enabled).await {
        Ok(()) => json_ok(),
        Err(error) => provider_error(error),
    }
}

fn provider_error(error: provider::ProviderError) -> Response {
    match error {
        provider::ProviderError::Management(error) => util::management_response(Err(error)),
        provider::ProviderError::Invalid(code) => {
            util::management_response(Err(crate::service::ManagementError::Invalid(code)))
        }
        provider::ProviderError::Database(error) => util::dependency_error(error),
    }
}

fn provider_input(form: &ProviderFormData) -> Result<provider::ProviderInput, String> {
    let mut settings = parse_settings_json(&form.settings)?;
    let icon = provider::normalize_icon(&form.icon);
    if icon.is_empty() {
        settings.remove("icon");
    } else {
        settings.insert("icon".into(), icon.into());
    }
    settings.insert("allow_registration".into(), form.allow_registration.into());
    Ok(provider::ProviderInput {
        name: form.name.trim().to_owned(),
        issuer: util::empty_or_opt(&form.issuer),
        authorization_endpoint: util::empty_or_opt(&form.authorization_endpoint),
        token_endpoint: util::empty_or_opt(&form.token_endpoint),
        userinfo_endpoint: util::empty_or_opt(&form.userinfo_endpoint),
        jwks_uri: util::empty_or_opt(&form.jwks_uri),
        end_session_endpoint: util::empty_or_opt(&form.end_session_endpoint),
        client_id: util::empty_or_opt(&form.client_id),
        client_secret: form.client_secret.trim().to_owned(),
        scopes: util::parse_comma_list(&form.scopes),
        settings: settings.into(),
        enabled: form.enabled,
    })
}

fn parse_settings_json(raw: &str) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    if raw.trim().is_empty() {
        return Ok(serde_json::Map::new());
    }
    serde_json::from_str(raw).map_err(|_| "invalid_settings_json".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn provider_settings_require_a_json_object() {
        assert!(super::parse_settings_json("[]").is_err());
        assert!(super::parse_settings_json("null").is_err());
        assert!(super::parse_settings_json("{}").is_ok());
    }
}

use crate::{
    service::{
        device,
        monitor::{Outcome, Stage},
    },
    state::app::AppState,
    web::{session::extract_account, util},
};
use axum::{
    Form,
    extract::State,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use serde_json::json;

#[derive(serde::Deserialize)]
pub struct Action {
    csrf_token: String,
    action: String,
    #[serde(default)]
    user_code: String,
    #[serde(default)]
    token: String,
    tenant_id: Option<uuid::Uuid>,
}

impl Action {
    fn is_decision(&self) -> bool {
        matches!(self.action.as_str(), "allow" | "allow_takeover" | "deny")
    }
}

pub async fn get(State(s): State<AppState>, jar: CookieJar) -> Response {
    render(s, jar, None).await
}

pub async fn post(
    State(s): State<AppState>,
    jar: CookieJar,
    source: pero_api_axum::extractor::ClientIp,
    Form(form): Form<Action>,
) -> Response {
    if let Some(r) = util::verify_csrf_or_json_error(&jar, &form.csrf_token, &s) {
        return r;
    }
    let failure = |outcome| {
        if form.is_decision() {
            s.monitor.record(Stage::Device, outcome);
        }
    };
    let Ok(key) = pero_cache_redis::rate_limit_key::rl_token
        .key(&format!("device-verify:{}", source.for_rate_limit()))
    else {
        failure(Outcome::Dependency);
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match pero_cache_redis::enforce_rate_limit(&s.cache, &key, 20).await {
        Ok(_) => render(s, jar, Some(form)).await,
        Err(pero_cache_redis::RateLimitError::Denied { .. }) => {
            failure(Outcome::RateLimited);
            pero_api_axum::json_error("rate_limited")
        }
        Err(_) => {
            failure(Outcome::Dependency);
            axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
async fn render(s: AppState, jar: CookieJar, form: Option<Action>) -> Response {
    let account = match extract_account(&s, &jar, form.is_some()).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let mut data = json!({"signed_in":account.is_some()});
    if let Some((session, user)) = account {
        data["username"] = json!(user.username);
        if let Some(f) = form {
            if f.action == "lookup" {
                match device::preview(&s, &session, &f.user_code).await {
                    Ok(Some(preview)) => data["preview"] = preview,
                    Ok(None) => return pero_api_axum::json_error("invalid_device_code"),
                    Err(e) => return util::dependency_error(e),
                }
            } else {
                let decision = device::decide(&s, &session, &f.token, f.tenant_id, &f.action).await;
                if f.is_decision() {
                    s.monitor.record(
                        Stage::Device,
                        match decision.as_ref() {
                            Ok(true) if f.action == "deny" => Outcome::Cancelled,
                            Ok(true) => Outcome::Success,
                            Ok(false) => Outcome::Restricted,
                            Err(_) => Outcome::Dependency,
                        },
                    );
                }
                match decision {
                    Ok(true) => data["result"] = json!(f.action),
                    Ok(false) => return pero_api_axum::json_error("invalid_device_code"),
                    Err(e) => return util::dependency_error(e),
                }
            }
        }
    }
    s.web_security().view_with_csrf(jar, "DeviceView", |csrf| {
        data["csrf_token"] = json!(csrf);
        data
    })
}

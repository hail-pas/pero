use crate::{
    service::{
        monitor::{Outcome, Stage},
        oauth2::token::{TokenEndpointError, TokenRequest, TokenService},
    },
    state::app::AppState,
};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use pero_api_axum::oauth::{
    token_error_response, token_error_unauthorized_response, token_success_response,
};

impl IntoResponse for TokenEndpointError {
    fn into_response(self) -> Response {
        match self {
            Self::OAuth { code, desc } => token_error_response(code, desc.as_deref()),
            Self::Unauthorized => token_error_unauthorized_response("Client authentication failed"),
        }
    }
}

pub async fn token(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    body: Params,
) -> Result<Response, TokenEndpointError> {
    let result = async {
        let form = parse(body, &headers, false)?;
        TokenService::new(&state)
            .exchange(
                &form,
                &source.for_rate_limit(),
                source.0,
                crate::web::util::user_agent(&headers),
            )
            .await
    }
    .await;
    let outcome = match &result {
        Ok(_) => Outcome::Success,
        Err(error) => error.outcome(),
    };
    let stage = match outcome {
        Outcome::Pending | Outcome::SlowDown => Stage::Device,
        _ => Stage::Token,
    };
    state.monitor.record(stage, outcome);
    result.map(token_success_response)
}

type Params = Result<axum::Form<Vec<(String, String)>>, axum::extract::rejection::FormRejection>;
fn parse(
    body: Params,
    headers: &axum::http::HeaderMap,
    start: bool,
) -> Result<TokenRequest, TokenEndpointError> {
    use crate::service::applications::client::{DEVICE_GRANT, SERVICE_GRANT};
    let invalid =
        || TokenEndpointError::error(pero_error::protocol::oauth::OAuth2ErrorCode::InvalidRequest);
    let mut fields = std::collections::HashMap::new();
    for (k, v) in body.map_err(|_| invalid())?.0 {
        if fields.insert(k, v).is_some() {
            return Err(invalid());
        }
    }
    fields.retain(|_, v| !v.is_empty());
    let grant_type = if start {
        DEVICE_GRANT.to_owned()
    } else {
        fields.remove("grant_type").ok_or_else(invalid)?
    };
    if !start && grant_type == DEVICE_GRANT && fields.contains_key("tenant_id") {
        return Err(invalid());
    }
    if grant_type == SERVICE_GRANT
        && [
            "resource",
            "audience",
            "tenant_id",
            "user_id",
            "sub",
            "username",
            "password",
        ]
        .iter()
        .any(|k| fields.contains_key(*k))
    {
        return Err(invalid());
    }
    let mut client_id = fields.remove("client_id").unwrap_or_default();
    let mut client_secret = fields.remove("client_secret");
    super::client_auth::apply(headers, &mut client_id, &mut client_secret)?;
    Ok(TokenRequest {
        grant_type,
        device_code: fields.remove("device_code"),
        client_id,
        client_secret,
        scope: fields.remove("scope"),
        code: fields.remove("code"),
        code_verifier: fields.remove("code_verifier"),
        redirect_uri: fields.remove("redirect_uri"),
        refresh_token: fields.remove("refresh_token"),
    })
}

pub async fn device_authorization(
    State(state): State<AppState>,
    source: pero_api_axum::extractor::ClientIp,
    headers: axum::http::HeaderMap,
    body: Params,
) -> Result<Response, TokenEndpointError> {
    let form = parse(body, &headers, true)?;
    let client = TokenService::new(&state)
        .authenticate_endpoint(&form, &source.for_rate_limit(), 30)
        .await?;
    let result = crate::service::oauth2::device::start(
        &state,
        &client,
        form.scope.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;
    Ok((
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        axum::Json(result),
    )
        .into_response())
}

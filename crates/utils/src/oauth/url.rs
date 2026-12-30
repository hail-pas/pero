use crate::encode::append_query_param;

pub fn build_code_redirect_url(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
    let mut url = redirect_uri.to_owned();
    append_query_param(&mut url, "code", code);
    if let Some(s) = state {
        append_query_param(&mut url, "state", s);
    }
    url
}

pub fn build_error_redirect_url(
    redirect_uri: &str,
    error: &str,
    error_description: Option<&str>,
    state: Option<&str>,
) -> String {
    let mut url = redirect_uri.to_owned();
    append_query_param(&mut url, "error", error);
    if let Some(desc) = error_description {
        append_query_param(&mut url, "error_description", desc);
    }
    if let Some(s) = state {
        append_query_param(&mut url, "state", s);
    }
    url
}

/// Append an endpoint path without changing the issuer used for JWT validation.
pub fn issuer_endpoint(issuer: &str, path: &str) -> String {
    format!(
        "{}/{}",
        issuer.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Keep the one-time credential out of request URLs and proxy access logs.
/// Pero's opaque tokens and compact JWTs are already URL safe.
pub fn credential_link(base: &str, path: &str, token: &str) -> String {
    format!("{}#token={token}", issuer_endpoint(base, path))
}

#[cfg(test)]
mod tests {
    #[test]
    fn code_redirect_preserves_question_marks_in_registered_query_values() {
        let url =
            super::build_code_redirect_url("https://rp.test/cb?next=/search?", "abc", Some("xyz"));
        assert_eq!(url, "https://rp.test/cb?next=/search?&code=abc&state=xyz");
    }

    #[test]
    fn endpoints_preserve_issuer_path_prefix() {
        for issuer in ["https://id.example/tenant", "https://id.example/tenant/"] {
            assert_eq!(
                super::issuer_endpoint(issuer, "/api/oauth2/token"),
                "https://id.example/tenant/api/oauth2/token"
            );
        }
    }
    #[test]
    fn endpoint_queries_preserve_paths_and_encode_values() {
        for base in [
            "https://id.example",
            "https://id.example/",
            "https://id.example/tenant",
            "https://id.example/tenant/",
        ] {
            let mut link = super::issuer_endpoint(base, "account/profile/verify-contact");
            super::append_query_param(&mut link, "nonce", "a&b+c#d");
            let parsed = url::Url::parse(&link).unwrap();
            assert!(!parsed.path().contains("//"));
            assert_eq!(
                parsed.path().starts_with("/tenant/"),
                base.contains("tenant")
            );
            assert_eq!(
                parsed.query_pairs().collect::<Vec<_>>(),
                vec![("nonce".into(), "a&b+c#d".into())]
            );
        }
    }
}

use cookie::SameSite;

pub struct AppCookieConfig<'a> {
    pub secure: bool,
    pub same_site: &'a str,
    pub domain: &'a str,
    pub path: &'a str,
}

fn parse_same_site(s: &str) -> SameSite {
    match s {
        "Strict" => SameSite::Strict,
        "None" => SameSite::None,
        _ => SameSite::Lax,
    }
}

pub fn build_app_cookie(
    config: &AppCookieConfig<'_>,
    name: &str,
    value: &str,
    max_age: cookie::time::Duration,
) -> cookie::Cookie<'static> {
    let mut builder = cookie::Cookie::build((name.to_owned(), value.to_owned()))
        .http_only(true)
        .secure(config.secure)
        .same_site(parse_same_site(config.same_site))
        .path(config.path.to_owned())
        .max_age(max_age);
    if !config.domain.is_empty() {
        builder = builder.domain(config.domain.to_owned());
    }
    builder.into()
}

pub fn clear_app_cookie(config: &AppCookieConfig<'_>, name: &str) -> cookie::Cookie<'static> {
    build_app_cookie(config, name, "", cookie::time::Duration::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_preserves_host_cookie_requirements() {
        let config = AppCookieConfig {
            secure: true,
            same_site: "None",
            domain: "",
            path: "/",
        };
        let cookie = clear_app_cookie(&config, "__Host-session");
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.max_age(), Some(cookie::time::Duration::ZERO));
    }
}

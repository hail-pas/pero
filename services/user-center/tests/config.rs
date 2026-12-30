use user_center::config::AppConfig;

#[test]
fn shipped_configuration_remains_readable() {
    let mut defaults: toml::Table = toml::from_str(include_str!("../config/default.toml")).unwrap();
    let local: toml::Table = toml::from_str(include_str!("../config/local.toml.example")).unwrap();
    for (section, values) in local {
        if let (Some(toml::Value::Table(base)), toml::Value::Table(overrides)) =
            (defaults.get_mut(&section), &values)
        {
            base.extend(overrides.clone());
        } else {
            defaults.insert(section, values);
        }
    }
    let config: AppConfig = toml::Value::Table(defaults).try_into().unwrap();
    assert_eq!(config.server.port, 8080);
    assert_eq!(
        config.frontend.static_dir,
        std::path::Path::new("../../frontend/dist")
    );
    assert_eq!(config.sso.session_touch_interval_seconds, 10);
    assert_eq!(config.sso.mfa_challenge_ttl_seconds, 300);
    assert_eq!(config.sso.primary_auth_max_age_seconds, 1800);
    assert_eq!(config.sso.mfa_max_age_seconds, 1800);
    assert_eq!(config.retention.login_event_days, 90);
    assert_eq!(config.retention.audit_event_days, 365);
    assert_eq!(config.sso.base_url, "http://localhost:8080");
    assert!(!config.sso.cookie_secure);
    let bootstrap: toml::Table =
        toml::from_str(include_str!("../config/bootstrap.toml.example")).unwrap();
    assert!(!bootstrap.is_empty());
}

#[test]
fn shipped_production_secrets_are_not_accepted() {
    use pero_validate_core::Validatable;
    use user_center::config::{PasswordResetConfig, SsoConfig};

    let example: toml::Value =
        toml::from_str(include_str!("../../../deploy/pero/production.toml.example")).unwrap();
    let sso: SsoConfig = example["sso"].clone().try_into().unwrap();
    let reset: PasswordResetConfig = example["password_reset"].clone().try_into().unwrap();
    assert!(sso.validate().is_err());
    assert!(reset.validate().is_err());
}

#[test]
fn service_keys_are_distinct_and_never_echoed_in_validation_errors() {
    use pero_types::SecretString;
    use pero_validate_core::Validatable;

    let mut config: AppConfig = serde_json::from_value(serde_json::json!({
        "database": {"url":"postgres://localhost/test","encrypt_key":"fixture-encryption-key-unique-for-this-test"},
        "redis": {"url":"redis://localhost/"},
        "oidc": {"issuer":"http://localhost:8080"},
        "sso": {"cookie_signing_secret":"fixture-cookie-signing-key-unique-for-this-test"},
        "password_reset": {"signing_key":"fixture-recovery-key-unique-for-this-test"}
    })).unwrap();
    config.validate().unwrap();
    for invalid in [
        SecretString::new("fixture-short"),
        SecretString::new(" ".repeat(32)),
        config.sso.cookie_signing_secret.clone(),
        config.password_reset.signing_key.clone(),
    ] {
        config.database.extras.encrypt_key = invalid;
        let error = config.validate().unwrap_err();
        assert!(!format!("{error:?}").contains("fixture-"));
    }
    config.database.extras.encrypt_key =
        SecretString::new("fixture-encryption-key-unique-for-this-test");
    config.password_reset.signing_key = config.sso.cookie_signing_secret.clone();
    assert!(config.validate().is_err());
}

#[test]
fn https_base_url_requires_secure_cookies() {
    use pero_types::SecretString;
    use pero_validate_core::Validatable;
    use user_center::config::SsoConfig;

    let mut config = SsoConfig {
        cookie_signing_secret: SecretString::new("test-signing-secret-at-least-32-bytes"),
        ..Default::default()
    };
    assert!(config.validate().is_ok());

    config.base_url = "https://auth.example.test".into();
    assert!(config.validate().is_err());

    config.cookie_secure = true;
    assert!(config.validate().is_ok());
}

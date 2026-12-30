//! Credential changes share the user lock and commit with their session and audit effects.
use crate::{
    db::entity::sso_sessions,
    service::{
        ManagementError,
        accounts::{account_security, password},
        authentication::{login::LoginService, passkey, security as sec},
        monitor::{Outcome, Stage},
    },
    state::app::AppState,
};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;

// Recovery replaces the enrolled verifier and needs a fresh primary login.
pub(crate) fn recovery_requires_login(
    session: &sso_sessions::Model,
    now: time::OffsetDateTime,
) -> bool {
    !session
        .reauthenticated_at
        .is_some_and(|at| sec::within_max_age(at, now, 300))
}

pub async fn ensure_oidc_reauthentication_allowed<C: sea_orm::ConnectionTrait>(
    db: &C,
    session: &sso_sessions::Model,
) -> Result<(), ManagementError> {
    if session.recovery_pending
        || session.mfa_required
            && session.mfa_verified_at.is_none()
            && sec::mfa_enabled(db, session.user_id).await?
    {
        return Err(ManagementError::Invalid("unauthorized"));
    }
    Ok(())
}

/// Record only an already validated upstream OIDC proof for the bound identity.
/// An unenrolled administrator remains restricted until TOTP enrollment completes.
pub async fn record_oidc_reauthentication(
    state: &AppState,
    session: &sso_sessions::Model,
    provider_id: uuid::Uuid,
    subject: &str,
    authenticated_at: Option<OffsetDateTime>,
) -> Result<(String, Uuid), ManagementError> {
    use crate::db::{
        entity::identities,
        enums::{IdentityKind, IdentityProviderKind, UserStatus},
    };
    let txn = state.db.begin().await?;
    let user = password::PasswordIdentityService::lock_user(&txn, session.user_id).await?;
    if user.status != UserStatus::Active {
        return Err(ManagementError::Invalid("unauthorized"));
    }
    let current = crate::db::helper::session::valid_query(
        time::OffsetDateTime::now_utc(),
        state.config.sso.session_idle_ttl_seconds,
    )
    .filter(sso_sessions::Column::Id.eq(session.id))
    .filter(sso_sessions::Column::UserId.eq(session.user_id))
    .lock_exclusive()
    .one(&txn)
    .await?
    .ok_or(ManagementError::Invalid("unauthorized"))?;
    ensure_oidc_reauthentication_allowed(&txn, &current).await?;
    let authenticated_at = authenticated_at.ok_or(ManagementError::Invalid("reauth_required"))?;
    require_recent_primary(state, authenticated_at, OffsetDateTime::now_utc())?;
    let provider = super::provider::require_enabled_social(&txn, provider_id).await?;
    if provider.kind != IdentityProviderKind::Oidc {
        return Err(ManagementError::Invalid("provider_misconfigured"));
    }
    let bound = identities::Entity::find()
        .filter(identities::Column::UserId.eq(user.id))
        .filter(identities::Column::ProviderId.eq(provider_id))
        .filter(identities::Column::Kind.eq(IdentityKind::Oauth))
        .filter(identities::Column::Subject.eq(subject))
        .filter(identities::Column::UnboundAt.is_null())
        .one(&txn)
        .await?;
    if bound.is_none() {
        return Err(ManagementError::Invalid("invalid_credentials"));
    }
    // Only the browser receiving the callback gets the credential that can use the proof.
    let rotation = rotate_session(&txn, &current, Some(authenticated_at)).await?;
    let now = OffsetDateTime::now_utc();
    sec::RecentAuthPolicy::from(&state.config.sso).require_live(&current, now)?;
    require_recent_primary(state, authenticated_at, now)?;
    txn.commit().await?;
    Ok(rotation)
}

fn require_recent_primary(
    state: &AppState,
    authenticated_at: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), ManagementError> {
    if !sec::within_max_age(
        authenticated_at,
        now,
        state.config.sso.primary_auth_max_age_seconds,
    ) {
        return Err(ManagementError::Invalid("reauth_required"));
    }
    Ok(())
}

async fn rotate_session(
    txn: &DatabaseTransaction,
    session: &sso_sessions::Model,
    oidc_proof: Option<OffsetDateTime>,
) -> Result<(String, Uuid), ManagementError> {
    let raw = pero_utils::crypto::generate_token();
    let next_id = crate::db::helper::session::rotate(
        txn,
        session.id,
        pero_utils::crypto::sha256_hex(&raw),
        oidc_proof,
    )
    .await?;
    account_security::revoke_sessions(
        txn,
        session.user_id,
        sea_orm::Condition::all().add(sso_sessions::Column::Id.eq(session.id)),
        "security_rotation",
    )
    .await?;
    Ok((raw, next_id))
}

pub struct Change {
    pub codes: Option<Vec<String>>,
    pub session_id: uuid::Uuid,
    pub token: Option<String>,
}

pub enum Action {
    Verify {
        expires_at: time::OffsetDateTime,
        refresh: bool,
        step_up: bool,
    },
    Recover,
    Reauth {
        primary: Primary,
        challenge_expires_at: Option<OffsetDateTime>,
    },
    Setup,
    Replace,
    CancelSetup,
    Enable,
    Disable,
    Codes,
}

pub enum Primary {
    Password {
        password: String,
        ip: Option<ipnetwork::IpNetwork>,
    },
    Oidc,
    Passkey {
        proof: Box<passkey::Reauthentication>,
        credential: String,
    },
}

impl Action {
    fn audit_name(&self) -> &'static str {
        match self {
            Self::Verify { .. } => "security:verify",
            Self::Recover => "security:recover",
            Self::Reauth { .. } => "security:reauth",
            Self::Setup => "security:setup",
            Self::Replace => "security:replace_authenticator",
            Self::CancelSetup => "security:cancel_setup",
            Self::Enable => "security:enable",
            Self::Disable => "security:disable",
            Self::Codes => "security:codes",
        }
    }
}

pub async fn change(
    state: &AppState,
    s: &sso_sessions::Model,
    action: Action,
    code: &str,
) -> Result<Change, ManagementError> {
    let mut stage = match &action {
        Action::Verify { .. } => Some(Stage::Mfa),
        // OIDC already had a primary decision at the callback.
        Action::Reauth {
            primary: Primary::Oidc,
            ..
        } => None,
        Action::Reauth { .. } => Some(Stage::Primary),
        _ => None,
    };
    let result = apply_change(state, s, action, code, &mut stage).await;
    if let Some(stage) = stage {
        state.monitor.record(
            stage,
            result
                .as_ref()
                .err()
                .map_or(Outcome::Success, Outcome::management),
        );
    }
    result
}

async fn apply_change(
    state: &AppState,
    s: &sso_sessions::Model,
    action: Action,
    code: &str,
    stage: &mut Option<Stage>,
) -> Result<Change, ManagementError> {
    use pero_cache_redis::{RateLimitError, enforce_rate_limit};
    let key = crate::cache::key::mfa_attempt.key(&s.user_id.to_string())?;
    enforce_rate_limit(&state.cache, &key, 10)
        .await
        .map_err(|e| match e {
            RateLimitError::Denied { .. } => ManagementError::Invalid("rate_limited"),
            RateLimitError::Redis(e) => ManagementError::Credential(e),
        })?;
    let login = LoginService::new(&state.db, &state.cache);
    let txn = state.db.begin().await?;
    let user = password::PasswordIdentityService::lock_user(&txn, s.user_id).await?;
    if user.status != crate::db::enums::UserStatus::Active {
        return Err(ManagementError::Invalid("unauthorized"));
    }
    // Serialize factor changes and challenge completion with credential revocation.
    let current = crate::db::helper::session::valid_query(
        time::OffsetDateTime::now_utc(),
        state.config.sso.session_idle_ttl_seconds,
    )
    .filter(sso_sessions::Column::Id.eq(s.id))
    .filter(sso_sessions::Column::UserId.eq(s.user_id))
    .lock_exclusive()
    .one(&txn)
    .await?
    .ok_or(ManagementError::Invalid("unauthorized"))?;
    let policy = sec::RecentAuthPolicy::from(&state.config.sso);
    policy.require_live(&current, OffsetDateTime::now_utc())?;
    let mut primary_at = None;
    let mut passkey_deadline = None;
    let mut mfa_deadline = None;
    let mut reused_mfa = false;
    let f = sec::factor(&txn, s.user_id).await?;
    let enabled = f.as_ref().is_some_and(|f| f.enabled);
    let pending = current.mfa_required && current.mfa_verified_at.is_none();
    let mut codes = None;
    let mut password_login = false;
    let audit_name = action.audit_name();
    let rotate = matches!(
        action,
        Action::Verify { .. } | Action::Enable | Action::Reauth { .. } | Action::Recover
    );
    match action {
        Action::Verify {
            expires_at,
            refresh,
            step_up,
        } => {
            let now = time::OffsetDateTime::now_utc();
            if !current.mfa_required
                || current.recovery_pending
                || (!refresh && !pending && !step_up)
            {
                return Err(ManagementError::Invalid("unauthorized"));
            }
            if refresh && !policy.recent_primary(&current, now) {
                return Err(ManagementError::Invalid("reauth_required"));
            }
            if refresh {
                primary_at = current.reauthenticated_at;
            }
            mfa_deadline = Some(expires_at);
            if expires_at <= now {
                return Err(ManagementError::Invalid("mfa_challenge_expired"));
            }
            sec::verify(&txn, s.user_id, f.as_ref(), code, false).await?;
            sec::execute(
                &txn,
                "UPDATE sso_sessions SET mfa_verified_at=$2 WHERE id=$1",
                vec![s.id.into(), time::OffsetDateTime::now_utc().into()],
            )
            .await?;
        }
        Action::Recover => {
            if !pending || current.recovery_pending {
                return Err(ManagementError::Invalid("unauthorized"));
            }
            if recovery_requires_login(&current, time::OffsetDateTime::now_utc()) {
                return Err(ManagementError::Invalid("reauth_required"));
            }
            sec::verify(&txn, s.user_id, f.as_ref(), code, true).await?;
            account_security::revoke_sessions(
                &txn,
                s.user_id,
                sea_orm::Condition::all().add(sso_sessions::Column::Id.ne(s.id)),
                "mfa_recovery",
            )
            .await?;
            sec::execute(
                &txn,
                "UPDATE sso_sessions SET recovery_pending=true WHERE id=$1",
                vec![s.id.into()],
            )
            .await?;
            sec::notify(&txn, &user, "mfa_recovery").await?;
            codes = Some(vec![]);
        }
        Action::Reauth {
            primary,
            challenge_expires_at,
        } => {
            if (pending && enabled) || current.recovery_pending {
                return Err(ManagementError::Invalid("unauthorized"));
            }
            let authenticated_at = match primary {
                Primary::Passkey { proof, credential } => {
                    if current.mfa_required && !enabled {
                        return Err(ManagementError::Invalid("unauthorized"));
                    }
                    passkey_deadline = Some(proof.deadline);
                    passkey::verify_reauthentication(state, &txn, &current, *proof, &credential)
                        .await?;
                    OffsetDateTime::now_utc()
                }
                Primary::Oidc => policy
                    .pending_oidc_proof(&current, OffsetDateTime::now_utc())
                    .ok_or(ManagementError::Invalid("reauth_required"))?,
                Primary::Password { password, ip } => {
                    // Serialize the lockout check and failure increment with
                    // other reauth attempts. Write login events after rollback.
                    if login.is_account_locked(s.user_id).await.map_err(|_| {
                        ManagementError::Credential(pero_error::AppError::internal(
                            "password_lock_unavailable",
                            "Password lock unavailable",
                        ))
                    })? {
                        txn.rollback().await?;
                        login.record_failure(s.user_id, None, None, ip).await;
                        return Err(ManagementError::Invalid("account_locked"));
                    }
                    let identity = password::PasswordIdentityService::find(&txn, s.user_id)
                        .await?
                        .ok_or(ManagementError::Invalid("invalid_credentials"))?;
                    if !password::PasswordIdentityService::verify_password_hash(
                        &password,
                        identity.password_hash.as_deref(),
                    )
                    .await?
                    {
                        login.incr_failure(s.user_id).await;
                        txn.rollback().await?;
                        login
                            .record_failure(s.user_id, Some(identity.id), None, ip)
                            .await;
                        return Err(ManagementError::Invalid("invalid_credentials"));
                    }
                    password_login = true;
                    OffsetDateTime::now_utc()
                }
            };
            primary_at = Some(authenticated_at);
            let now = OffsetDateTime::now_utc();
            let mfa_verified_at = if enabled && !policy.recent_mfa(&current, now) {
                mfa_deadline = challenge_expires_at;
                if let Some(primary) = stage.replace(Stage::Mfa) {
                    state.monitor.record(primary, Outcome::Success);
                }
                if challenge_expires_at.is_none_or(|expires_at| expires_at <= now) {
                    return Err(ManagementError::Invalid("mfa_challenge_expired"));
                }
                sec::verify(&txn, s.user_id, f.as_ref(), code, false).await?;
                Some(OffsetDateTime::now_utc())
            } else {
                reused_mfa = enabled;
                None
            };
            sec::execute(&txn,"UPDATE sso_sessions SET reauthenticated_at=$2,mfa_verified_at=COALESCE($3,mfa_verified_at),oidc_reauthenticated_at=NULL WHERE id=$1",vec![s.id.into(), authenticated_at.into(), mfa_verified_at.into()]).await?;
        }
        Action::CancelSetup => {
            if current.recovery_pending
                || !enabled
                || f.as_ref().and_then(|v| v.setup_session) != Some(s.id)
            {
                return Err(ManagementError::Invalid("invalid_request"));
            }
            sec::execute(&txn, "UPDATE user_mfa SET pending_secret_enc=NULL,setup_session=NULL WHERE user_id=$1 AND setup_session=$2", vec![s.user_id.into(),s.id.into()]).await?;
        }
        Action::Setup | Action::Replace => {
            if matches!(action, Action::Replace) {
                policy.require_sensitive(&current, OffsetDateTime::now_utc())?;
                sec::verify(&txn, s.user_id, f.as_ref(), code, false).await?;
                reused_mfa = true;
                primary_at = current.reauthenticated_at;
            } else if enabled && !current.recovery_pending {
                return Err(ManagementError::Invalid(if pending {
                    "reauth_required"
                } else {
                    "mfa_already_enabled"
                }));
            }
            if !policy.allows_enrollment(&current, time::OffsetDateTime::now_utc()) {
                return Err(ManagementError::Invalid("reauth_required"));
            }
            let secret = totp_rs::Secret::generate().to_base32();
            sec::execute(&txn,"INSERT INTO user_mfa(user_id,secret_enc,pending_secret_enc,setup_session) VALUES($1,pgp_sym_encrypt($2,current_setting('app.encrypt_key')),pgp_sym_encrypt($2,current_setting('app.encrypt_key')),$3) ON CONFLICT(user_id) DO UPDATE SET pending_secret_enc=EXCLUDED.pending_secret_enc,setup_session=EXCLUDED.setup_session,setup_expires_at=now()+interval '5 minutes'",vec![s.user_id.into(),secret.into(),s.id.into()]).await?;
            codes = Some(vec![]);
        }
        Action::Enable => {
            let now = time::OffsetDateTime::now_utc();
            if !policy.allows_enrollment(&current, now) {
                return Err(ManagementError::Invalid("reauth_required"));
            }
            let replacing = enabled && !current.recovery_pending;
            if replacing {
                policy.require_sensitive(&current, now)?;
                reused_mfa = true;
                primary_at = current.reauthenticated_at;
            }
            let mut f = f
                .filter(|f| f.setup_session == Some(s.id) && f.setup_expires_at > now)
                .ok_or(ManagementError::Invalid("invalid_request"))?;
            mfa_deadline = Some(f.setup_expires_at);
            f.secret = f
                .pending_secret
                .take()
                .ok_or(ManagementError::Invalid("invalid_request"))?;
            f.last_step = -1;
            let step = sec::verified_step(&f, code)?;
            sec::execute(&txn,"UPDATE user_mfa SET secret_enc=pending_secret_enc,pending_secret_enc=NULL,setup_session=NULL,enabled=true,last_step=$2 WHERE user_id=$1",vec![s.user_id.into(),step.into()]).await?;
            let generated = sec::codes(&txn, s.user_id).await?;
            account_security::revoke_sessions(
                &txn,
                s.user_id,
                sea_orm::Condition::all().add(sso_sessions::Column::Id.ne(s.id)),
                "mfa_enabled",
            )
            .await?;
            let proof = policy.pending_oidc_proof(&current, now).filter(|at| {
                current
                    .reauthenticated_at
                    .is_none_or(|previous| *at > previous)
            });
            sec::execute(&txn,"UPDATE sso_sessions SET mfa_required=true,mfa_verified_at=$3,reauthenticated_at=COALESCE($2,reauthenticated_at),recovery_pending=false WHERE id=$1",vec![s.id.into(),proof.into(), time::OffsetDateTime::now_utc().into()]).await?;
            sec::notify(
                &txn,
                &user,
                if replacing {
                    "mfa_changed"
                } else {
                    "mfa_enabled"
                },
            )
            .await?;
            codes = Some(generated);
        }
        Action::Disable | Action::Codes => {
            policy.require_sensitive(&current, time::OffsetDateTime::now_utc())?;
            // Require a fresh OTP for factor changes, even within the recent-auth window.
            sec::verify(&txn, s.user_id, f.as_ref(), code, false).await?;
            if matches!(action, Action::Disable) {
                if sec::role(&txn, s.user_id).await?.is_some() {
                    return Err(ManagementError::Invalid("mfa_required"));
                }
                sec::execute(
                    &txn,
                    "DELETE FROM user_mfa WHERE user_id=$1",
                    vec![s.user_id.into()],
                )
                .await?;
                crate::service::authentication::session::SessionService::revoke_all_login_state_for_user_in_db(
                    &txn,
                    s.user_id,
                    "mfa_disabled",
                )
                .await?;
            } else {
                codes = Some(sec::codes(&txn, s.user_id).await?);
            }
            sec::notify(&txn, &user, "mfa_changed").await?;
        }
    }
    sec::execute(&txn,"INSERT INTO audit_events(actor_id,actor_username,action,target,outcome,http_status) VALUES($1,$2,$3,'/account/security','success',200)",vec![user.id.into(),user.username.into(),audit_name.into()]).await?;
    let (token, session_id) = if rotate {
        policy.require_live(&current, OffsetDateTime::now_utc())?;
        let (raw, next_id) = rotate_session(&txn, &current, None).await?;
        (Some(raw), next_id)
    } else {
        (None, s.id)
    };
    // Even audit, grant revocation and rotation can block. No updated proof,
    // counter or cookie may escape if the old session or a challenge aged out.
    let now = OffsetDateTime::now_utc();
    policy.require_live(&current, now)?;
    if passkey_deadline.is_some_and(|deadline| deadline <= now) {
        return Err(ManagementError::Invalid("passkey_expired"));
    }
    if mfa_deadline.is_some_and(|deadline| deadline <= now)
        || (reused_mfa && !policy.recent_mfa(&current, now))
    {
        return Err(ManagementError::Invalid("mfa_challenge_expired"));
    }
    if let Some(at) = primary_at {
        require_recent_primary(state, at, now)?;
    }
    txn.commit().await?;
    if password_login {
        login.clear_failures(s.user_id).await;
    }
    Ok(Change {
        codes,
        session_id,
        token,
    })
}

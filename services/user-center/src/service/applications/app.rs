// Application policy mutations hold the policy lock through grant revocation.
use crate::{
    db::{entity::apps, enums::CommonStatus},
    service::{
        ManagementError,
        administration::permissions::{self, Actor, Permission as P},
        applications::portal::management::assign_category,
        authentication::{security, session},
    },
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QuerySelect, Set, TransactionTrait,
};

pub struct AppUpdate {
    pub name: String,
    pub category_id: Option<String>,
    pub portal_revision: i64,
    pub description: Option<String>,
    pub homepage_url: Option<String>,
    pub logo_url: Option<String>,
    pub tenant_mode: String,
    pub organization_access: String,
    pub organization_auto_access: bool,
    pub max_sessions: i32,
}

/// Public portal links must never carry credentials. Keep the parsed URL for
/// both the host preview and an ASCII Location header, including Unicode paths.
pub(crate) fn homepage(raw: &str) -> Option<url::Url> {
    let url = pero_utils::redirect::parse_public_http_url(raw).ok()?;
    let sensitive = |key: &str| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "code"
                | "authorization_code"
                | "code_verifier"
                | "device_code"
                | "access_token"
                | "id_token"
                | "id_token_hint"
                | "refresh_token"
                | "token"
                | "client_secret"
                | "client_assertion"
                | "password"
        )
    };
    if url.query_pairs().any(|(key, _)| sensitive(&key))
        || url.fragment().is_some_and(|fragment| {
            fragment.split('?').any(|part| {
                url::form_urlencoded::parse(part.as_bytes()).any(|(key, _)| sensitive(&key))
            })
        })
    {
        return None;
    }
    Some(url)
}

#[test]
fn portal_homepage_rejects_credentials_in_query_or_fragment() {
    for suffix in [
        "?code=test",
        "?%74oken=x",
        "#access_token=x",
        "#/login?next=/&Client_Secret=x",
    ] {
        assert!(homepage(&format!("https://example.org/{suffix}")).is_none());
    }
    assert!(homepage("https://example.org/?product_code=abc#help").is_some());
}

impl AppUpdate {
    fn validate(&self) -> Result<(), ManagementError> {
        if self.max_sessions < 0 {
            return Err(ManagementError::Invalid("invalid_max_sessions"));
        }
        if !matches!(
            self.tenant_mode.as_str(),
            "personal" | "organization" | "both"
        ) {
            return Err(ManagementError::Invalid("invalid_tenant_mode"));
        }
        if !matches!(self.organization_access.as_str(), "open" | "restricted") {
            return Err(ManagementError::Invalid("invalid_organization_access"));
        }
        if self.name.trim().is_empty() {
            return Err(ManagementError::Invalid("name_required"));
        }
        if self.name.chars().count() > 512 {
            return Err(ManagementError::Invalid("app_name_too_long"));
        }
        if self
            .homepage_url
            .as_deref()
            .is_some_and(|url| homepage(url).is_none())
        {
            return Err(ManagementError::Invalid("invalid_url"));
        }
        if let Some(url) = &self.logo_url {
            pero_utils::redirect::validate_public_http_url(url)
                .map_err(|_| ManagementError::Invalid("invalid_url"))?;
        }
        Ok(())
    }
    fn apply(self, active: &mut apps::ActiveModel) {
        active.max_sessions = Set(self.max_sessions);
        active.tenant_mode = Set(self.tenant_mode);
        active.organization_access = Set(self.organization_access);
        active.organization_auto_access = Set(self.organization_auto_access);
        active.name = Set(self.name);
        active.description = Set(self.description);
        active.homepage_url = Set(self.homepage_url);
        active.logo_url = Set(self.logo_url);
        active.updated_at = Set(time::OffsetDateTime::now_utc());
    }
}

pub async fn create(
    db: &DatabaseConnection,
    actor: &Actor,
    code: &str,
    mut input: AppUpdate,
) -> Result<(), ManagementError> {
    if code.is_empty() || input.name.is_empty() {
        return Err(ManagementError::Invalid("code_and_name_required"));
    }
    input.validate()?;
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    if !access.super_admin {
        return Err(ManagementError::Invalid("forbidden"));
    }

    if apps::Entity::find()
        .filter(apps::Column::Code.eq(code))
        .one(&txn)
        .await?
        .is_some()
    {
        return Err(ManagementError::Invalid("code_exists"));
    }
    let mut active = apps::ActiveModel {
        id: Set(uuid::Uuid::now_v7()),
        code: Set(code.to_owned()),
        system: Set(false),
        status: Set(CommonStatus::Active),
        created_at: Set(time::OffsetDateTime::now_utc()),
        ..Default::default()
    };
    let category = input.category_id.take();
    input.apply(&mut active);
    let app = active.insert(&txn).await.map_err(|error| {
        if crate::db::error::is_unique_violation(&error) {
            ManagementError::Invalid("code_exists")
        } else {
            error.into()
        }
    })?;
    if let Some(value) = category {
        assign_category(&txn, app.id, &value, 0).await?;
    }
    txn.commit().await?;
    Ok(())
}

async fn editable(
    db: &sea_orm::DatabaseTransaction,
    id: uuid::Uuid,
) -> Result<apps::Model, ManagementError> {
    let app = apps::Entity::find_by_id(id)
        .lock_exclusive()
        .one(db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))?;
    if app.system {
        return Err(ManagementError::Invalid("system_app_protected"));
    }
    Ok(app)
}

// Close both personal entry paths so a later policy change cannot revive old links.
async fn close_personal_admission(
    txn: &sea_orm::DatabaseTransaction,
    app: uuid::Uuid,
) -> Result<(), sea_orm::DbErr> {
    crate::service::admission::application_request::close(txn, None, Some(app)).await?;
    security::execute(
        txn,
        "WITH revoked AS (
            UPDATE enrollments SET status='revoked'
            WHERE app_id=$1 AND status IN ('pending_verification','pending_approval','ready')
              AND expires_at>statement_timestamp()
            RETURNING id
         )
         DELETE FROM notification_outbox o USING revoked WHERE o.enrollment_id=revoked.id",
        vec![app.into()],
    )
    .await
}

pub async fn update(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    input: AppUpdate,
    idle_ttl: u64,
) -> Result<(), ManagementError> {
    input.validate()?;
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::app(&txn, &access, id, P::AppsManage).await?;

    let old = editable(&txn, id).await?;
    let changed = old.tenant_mode != input.tenant_mode
        || old.organization_access != input.organization_access
        || old.organization_auto_access != input.organization_auto_access;
    if changed && !access.super_admin {
        return Err(ManagementError::Invalid("forbidden"));
    }
    if let Some(value) = &input.category_id {
        assign_category(&txn, id, value, input.portal_revision).await?;
    }
    if old.tenant_mode != input.tenant_mode && input.tenant_mode == "organization" {
        close_personal_admission(&txn, id).await?;
        txn.execute_raw(crate::db::pg(
            "UPDATE registration_policies SET first_login_auto_access=false, version=DEFAULT
             WHERE app_id=$1 AND first_login_auto_access",
            [id.into()],
        ))
        .await?;
    }
    // Never let old restricted grants silently come back after the application
    // has been made open or personal-only and is later restricted again.
    let clear_grants =
        changed && (input.organization_access == "open" || input.tenant_mode == "personal");
    let limit = input.max_sessions;
    let tighten = limit > 0 && (old.max_sessions == 0 || limit < old.max_sessions);
    let mut active: apps::ActiveModel = old.into();
    input.apply(&mut active);
    active.update(&txn).await?;
    if tighten && !changed {
        crate::service::oauth2::app_session::prune(&txn, id, limit, idle_ttl).await?;
    }
    if clear_grants {
        security::execute(
            &txn,
            "DELETE FROM inbox_messages WHERE kind='tenant_app_suggested' AND app_id=$1",
            vec![id.into()],
        )
        .await?;
        txn.execute_raw(crate::db::pg(
            // App-wide policy changes already retire sessions and notify all clients.
            // Advance removed pairs together without repeating either side effect.
            "WITH removed AS (
                DELETE FROM tenant_app_grants WHERE app_id=$1 RETURNING tenant_id,app_id
             )
             INSERT INTO tenant_app_epochs(tenant_id,app_id,epoch)
             SELECT tenant_id,app_id,1 FROM removed
             ON CONFLICT (tenant_id,app_id) DO UPDATE SET epoch=tenant_app_epochs.epoch+1",
            [id.into()],
        ))
        .await?;
        txn.execute_raw(crate::db::pg("UPDATE tenant_app_requests SET status='withdrawn',updated_at=now() WHERE app_id=$1 AND status='pending'",
            [id.into()],
        ))
        .await?;
    }
    if changed {
        session::SessionService::revoke_app_grants(&txn, id, None, "tenant_mode_changed").await?;
    }
    txn.commit().await?;
    Ok(())
}

pub async fn set_mfa(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    required: bool,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let app = editable(&txn, id).await?;
    if app.enforce_mfa != required {
        let mut active: apps::ActiveModel = app.into();
        active.enforce_mfa = Set(required);
        active.updated_at = Set(time::OffsetDateTime::now_utc());
        active.update(&txn).await?;
        // Keep personal preferences intact. Old low-assurance credentials must
        // never come back to life, even after the requirement is relaxed.
        if required {
            session::SessionService::revoke_app_grants(&txn, id, None, "app_mfa_required").await?;
            security::execute(
                &txn,
                "UPDATE device_authorizations SET status='denied',decided_at=COALESCE(decided_at,clock_timestamp())
                 WHERE app_id=$1 AND status IN ('pending','approved') AND expires_at>statement_timestamp()",
                vec![id.into()],
            ).await?;
        }
    }
    txn.commit().await?;
    Ok(())
}

pub async fn set_enabled(
    db: &DatabaseConnection,
    actor: &Actor,
    id: uuid::Uuid,
    enabled: bool,
) -> Result<(), ManagementError> {
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    permissions::app(&txn, &access, id, P::AppsManage).await?;

    let app = editable(&txn, id).await?;
    let status = CommonStatus::from(enabled);
    if app.status == status {
        return Ok(());
    }
    let mut active: apps::ActiveModel = app.into();
    active.status = Set(status.clone());
    active.updated_at = Set(time::OffsetDateTime::now_utc());
    active.update(&txn).await?;
    if status == CommonStatus::Disabled {
        close_personal_admission(&txn, id).await?;
        security::execute(
            &txn,
            "DELETE FROM notification_outbox o USING user_app_access a
             WHERE a.app_id=$1 AND o.id=a.reminder_id",
            vec![id.into()],
        )
        .await?;
        session::SessionService::revoke_app_grants(&txn, id, None, "app_disabled").await?;
    }
    txn.commit().await?;
    Ok(())
}

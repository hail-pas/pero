use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, JoinType, QueryFilter, QuerySelect,
    RelationTrait,
};

use crate::db::entity::{identities, user_app_access, users};
use crate::db::enums::{IdentityKind, UserStatus};

/// Read the live grant, preserving the entity alias for joins and pagination.
pub(crate) fn effective_app_access() -> sea_orm::Select<user_app_access::Entity> {
    let mut query = user_app_access::Entity::find();
    sea_orm::QueryTrait::query(&mut query)
        .from_clear()
        .from_as("effective_user_app_access", user_app_access::Entity);
    query
}

fn active_account(identifier_type: &str, identifier: &str) -> sea_orm::Select<users::Entity> {
    let col = match identifier_type {
        "email" => users::Column::Email,
        "phone" => users::Column::Phone,
        _ => users::Column::Username,
    };
    users::Entity::find()
        .filter(col.eq(identifier))
        .filter(users::Column::Status.eq(UserStatus::Active))
        .filter(users::Column::DeletedAt.is_null())
}

pub async fn find_by_identifier<C: ConnectionTrait>(
    db: &C,
    identifier_type: &str,
    identifier: &str,
) -> Result<Option<users::Model>, sea_orm::DbErr> {
    active_account(identifier_type, identifier).one(db).await
}

/// Keep social-only users in the result for failure auditing. Verification
/// still runs at the normal cost when the account or password is absent.
pub(crate) async fn password_account(
    db: &impl ConnectionTrait,
    identifier_type: &str,
    identifier: &str,
) -> Result<Option<(users::Model, Option<identities::Model>)>, sea_orm::DbErr> {
    let password = users::Relation::Identities.def().on_condition(|_, _| {
        Condition::all()
            .add(identities::Column::Kind.eq(IdentityKind::Password))
            .add(identities::Column::UnboundAt.is_null())
    });
    active_account(identifier_type, identifier)
        .join(JoinType::LeftJoin, password)
        .select_also(identities::Entity)
        .one(db)
        .await
}

pub fn validate_username(username: &str) -> Result<(), &'static str> {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err("username_required");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("username_chars_invalid");
    }
    if !(3..=64).contains(&trimmed.len()) {
        return Err("username_length_invalid");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_username;

    #[test]
    fn username_validation_returns_message_keys() {
        assert_eq!(validate_username("  "), Err("username_required"));
        assert_eq!(validate_username("ab"), Err("username_length_invalid"));
        assert_eq!(
            validate_username(&"a".repeat(65)),
            Err("username_length_invalid")
        );
        assert_eq!(validate_username("中文"), Err("username_chars_invalid"));
        assert_eq!(
            validate_username("member.name"),
            Err("username_chars_invalid")
        );
        assert_eq!(validate_username(" member_1-name "), Ok(()));
    }
}

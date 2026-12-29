pub mod admin;
pub mod auth_code;
pub mod auth_request;
pub mod cleanup;
pub mod identity_provider;
pub mod login_event;
pub mod provider;
pub mod session;
pub mod signing_key;
pub mod user;

/// Compare RFC 3339 instants at PostgreSQL's timestamptz precision.
pub(crate) fn parse_timestamp(raw: &str) -> Option<time::OffsetDateTime> {
    let value =
        time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()?;
    value.replace_microsecond(value.microsecond()).ok()
}

/// Bound optional work both in the pool and in PostgreSQL. Dropping a pending
/// SQLx future alone can leave its connection waiting for a lock.
pub(crate) async fn best_effort<T>(
    db: &sea_orm::DatabaseConnection,
    budget: std::time::Duration,
    run: impl AsyncFnOnce(&sea_orm::DatabaseTransaction) -> Result<T, sea_orm::DbErr>,
) -> Option<T> {
    use sea_orm::{ConnectionTrait, TransactionTrait};
    let work = async {
        let tx = db.begin().await?;
        // Leave time for the driver to receive cancellation and roll back.
        let ms = (budget.as_millis() * 9 / 10).max(1);
        tx.execute_unprepared(&format!("SET LOCAL statement_timeout = {ms}"))
            .await?;
        let value = run(&tx).await?;
        tx.commit().await?;
        Ok::<_, sea_orm::DbErr>(value)
    };
    tokio::time::timeout(budget, work).await.ok()?.ok()
}

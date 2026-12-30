pub mod crypto_expr;
pub mod entity;
pub mod enums;
mod enums_ext;
pub mod error;
pub mod helper;
pub mod init;
pub mod migrate;

/// Build a PostgreSQL statement with bound values for SeaORM queries and writes.
pub(crate) fn pg(
    sql: impl Into<String>,
    values: impl IntoIterator<Item = sea_orm::Value>,
) -> sea_orm::Statement {
    sea_orm::Statement::from_sql_and_values(sea_orm::DbBackend::Postgres, sql, values)
}

/// A short first page already tells us the total. On later pages count first
/// so an out-of-range request never forces an expensive offset scan.
pub(crate) async fn page<'db, S: sea_orm::SelectorTrait + 'db>(
    db: &'db sea_orm::DatabaseConnection,
    query: impl sea_orm::PaginatorTrait<'db, sea_orm::DatabaseConnection, Selector = S>,
    page: u64,
) -> Result<(Vec<S::Item>, u64), sea_orm::DbErr> {
    use crate::config::DASHBOARD_PAGE_SIZE;
    let pages = query.paginate(db, DASHBOARD_PAGE_SIZE);
    if page <= 1 {
        let rows = pages.fetch_page(0).await?;
        let total = if rows.len() < DASHBOARD_PAGE_SIZE as usize {
            u64::from(!rows.is_empty())
        } else {
            pages.num_pages().await?
        };
        return Ok((rows, total));
    }
    let total = pages.num_pages().await?;
    let rows = if page <= total {
        pages.fetch_page(page - 1).await?
    } else {
        Vec::new()
    };
    Ok((rows, total))
}

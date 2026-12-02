use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct SsoSession {
    pub id: Uuid,
    pub created_at: time::OffsetDateTime,
    pub reauthenticated_at: Option<time::OffsetDateTime>,
    pub user_id: Uuid,
    pub identity_id: Option<Uuid>,
}

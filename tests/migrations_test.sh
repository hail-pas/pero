#!/usr/bin/env bash
set -euo pipefail
: "${PERO_TEST_DATABASE_URL:?Dedicated test database required}"
python3 - <<'PY'
import os
from urllib.parse import urlsplit

db = urlsplit(os.environ['PERO_TEST_DATABASE_URL'])
if (db.scheme not in {'postgres', 'postgresql'} or db.hostname != '127.0.0.1'
        or db.path != '/pero_security_test' or db.query or db.fragment):
    raise SystemExit('Dedicated local test database required')
PY
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCHEMA="migration_check_$$"
export DATABASE_URL="$PERO_TEST_DATABASE_URL"
export PGOPTIONS="-csearch_path=$SCHEMA,public"
cleanup() {
  psql "$PERO_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS $SCHEMA CASCADE" >/dev/null
}
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "CREATE SCHEMA $SCHEMA" >/dev/null
trap cleanup EXIT
cargo build --quiet --locked --manifest-path "$ROOT/Cargo.toml" -p user-center --bin migrate
# SQLx uses URI options rather than libpq's PGOPTIONS.
export DATABASE_URL="${DATABASE_URL}?options=-csearch_path%3D${SCHEMA},public"
RUNNER="$ROOT/target/debug/migrate"
"$RUNNER" >/dev/null &
first=$!
"$RUNNER" >/dev/null &
second=$!
wait "$first"
wait "$second"
migration_files=("$ROOT"/services/user-center/migrations/*.sql)
[[ $(psql "$DATABASE_URL" -X -Atc 'SELECT count(*) FROM schema_migrations') == "${#migration_files[@]}" ]]
"$RUNNER" >/dev/null
check_schema_drift() {
  psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "$1" >/dev/null
  if "$RUNNER" >/dev/null 2>&1; then echo "Schema drift accepted: $1" >&2; exit 1; fi
  psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "$2" >/dev/null
  "$RUNNER" >/dev/null
}

check_column() {
  check_schema_drift "ALTER TABLE $1 RENAME COLUMN $2 TO missing" "ALTER TABLE $1 RENAME COLUMN missing TO $2"
}
check_trigger() {
  check_schema_drift "ALTER TABLE $1 DISABLE TRIGGER $2" "ALTER TABLE $1 ENABLE TRIGGER $2"
}
check_column apps enforce_mfa
check_column device_authorizations next_poll_at
check_column tenant_app_epochs epoch
check_column inbox_messages published_xid
check_column tenants inbox_visible_xid
check_schema_drift 'ALTER TABLE user_app_access ALTER COLUMN inbox_visible_xid DROP NOT NULL' \
                   'ALTER TABLE user_app_access ALTER COLUMN inbox_visible_xid SET NOT NULL'
check_schema_drift 'ALTER TABLE tenant_members ALTER COLUMN active_since_xid DROP DEFAULT' \
                   'ALTER TABLE tenant_members ALTER COLUMN active_since_xid SET DEFAULT pg_current_xact_id()'
check_schema_drift 'ALTER TABLE access_group_members DROP CONSTRAINT ck_group_member_finite_expiry' \
                   'ALTER TABLE access_group_members ADD CONSTRAINT ck_group_member_finite_expiry CHECK (isfinite(expires_at))'
check_column authorization_codes diagnostic_request_id
check_trigger oauth_clients client_credential_lifetime
check_trigger enrollments organization_email_cancelled
check_trigger users bind_organization_invitee
check_trigger tenant_members organization_inviter_changed
check_trigger tenant_app_requests record_org_decision
check_trigger apps invalidate_device_requests
check_trigger user_app_access clear_access_preferences
check_trigger tenant_members inbox_member_activation
check_trigger apps inbox_app_reactivated
check_trigger user_app_access inbox_access_changed
check_trigger oauth_clients invalidate_account_resync
check_trigger sso_sessions session_backchannel_logout
for index in ix_audit_request_id ix_portal_directory ix_approval_recent ix_device_expiry ux_resync_running ix_portal_tenant; do
  check_schema_drift "ALTER INDEX $index RENAME TO missing" "ALTER INDEX missing RENAME TO $index"
done

check_schema_drift 'ALTER INDEX ux_enrollments_invitation RENAME TO original_invitation;
                    CREATE UNIQUE INDEX ux_enrollments_invitation ON enrollments(email,app_id,group_id) NULLS NOT DISTINCT WHERE invitation' \
                   'DROP INDEX ux_enrollments_invitation; ALTER INDEX original_invitation RENAME TO ux_enrollments_invitation'
check_schema_drift 'ALTER TRIGGER organization_email_cancelled ON enrollments RENAME TO original_cancel;
                    CREATE TRIGGER organization_email_cancelled AFTER UPDATE ON enrollments FOR EACH ROW EXECUTE FUNCTION record_approval()' \
                   'DROP TRIGGER organization_email_cancelled ON enrollments; ALTER TRIGGER original_cancel ON enrollments RENAME TO organization_email_cancelled'
check_schema_drift 'ALTER TABLE inbox_messages ALTER COLUMN published_xid DROP DEFAULT' \
                   'ALTER TABLE inbox_messages ALTER COLUMN published_xid SET DEFAULT pg_current_xact_id()'
check_schema_drift 'ALTER FUNCTION pero_tenant_version(bigint,bigint) RENAME TO missing' \
                   'ALTER FUNCTION missing(bigint,bigint) RENAME TO pero_tenant_version'
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "UPDATE schema_migrations SET checksum='tampered'" >/dev/null
if "$RUNNER" >/dev/null 2>&1; then echo 'Checksum mismatch accepted' >&2; exit 1; fi
# Recreate a pristine baseline, then verify unknown versions and schema drift are rejected.
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "DROP SCHEMA $SCHEMA CASCADE; CREATE SCHEMA $SCHEMA" >/dev/null
"$RUNNER" >/dev/null
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "INSERT INTO schema_migrations(version,checksum) VALUES('999_unknown.sql','unknown')" >/dev/null
if "$RUNNER" >/dev/null 2>&1; then echo 'Unknown version accepted' >&2; exit 1; fi
echo 'Migrations: concurrent startup, repeat, checksum, unknown version and schema verification passed'

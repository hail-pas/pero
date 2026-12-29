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
check_schema_drift 'ALTER TABLE device_authorizations RENAME COLUMN next_poll_at TO missing' \
                   'ALTER TABLE device_authorizations RENAME COLUMN missing TO next_poll_at'
check_schema_drift 'ALTER INDEX ix_device_expiry RENAME TO missing' 'ALTER INDEX missing RENAME TO ix_device_expiry'
check_schema_drift 'ALTER TABLE apps DISABLE TRIGGER invalidate_device_requests' \
                   'ALTER TABLE apps ENABLE TRIGGER invalidate_device_requests'
check_schema_drift 'ALTER TABLE tenant_app_epochs RENAME COLUMN epoch TO missing' \
                   'ALTER TABLE tenant_app_epochs RENAME COLUMN missing TO epoch'
check_schema_drift 'ALTER INDEX ux_resync_running RENAME TO missing' 'ALTER INDEX missing RENAME TO ux_resync_running'
check_schema_drift 'ALTER INDEX ix_portal_tenant RENAME TO missing' 'ALTER INDEX missing RENAME TO ix_portal_tenant'
check_schema_drift 'ALTER TABLE user_app_access DISABLE TRIGGER forget_portal_space' \
                   'ALTER TABLE user_app_access ENABLE TRIGGER forget_portal_space'
check_schema_drift 'ALTER TABLE inbox_messages RENAME COLUMN published_xid TO missing' \
                   'ALTER TABLE inbox_messages RENAME COLUMN missing TO published_xid'
check_schema_drift 'ALTER TABLE inbox_messages ALTER COLUMN published_xid DROP DEFAULT' \
                   'ALTER TABLE inbox_messages ALTER COLUMN published_xid SET DEFAULT pg_current_xact_id()'
check_schema_drift 'ALTER TABLE tenant_members DISABLE TRIGGER inbox_member_activation' \
                   'ALTER TABLE tenant_members ENABLE TRIGGER inbox_member_activation'
check_schema_drift 'ALTER TABLE apps DISABLE TRIGGER inbox_app_reactivated' \
                   'ALTER TABLE apps ENABLE TRIGGER inbox_app_reactivated'
check_schema_drift 'ALTER TABLE tenants RENAME COLUMN inbox_visible_xid TO missing' \
                   'ALTER TABLE tenants RENAME COLUMN missing TO inbox_visible_xid'
check_schema_drift 'ALTER TABLE user_app_access DISABLE TRIGGER inbox_access_changed' \
                   'ALTER TABLE user_app_access ENABLE TRIGGER inbox_access_changed'
check_schema_drift 'ALTER TABLE oauth_clients DISABLE TRIGGER invalidate_account_resync' \
                   'ALTER TABLE oauth_clients ENABLE TRIGGER invalidate_account_resync'
check_schema_drift 'ALTER TABLE authorization_codes RENAME COLUMN diagnostic_request_id TO missing' \
                   'ALTER TABLE authorization_codes RENAME COLUMN missing TO diagnostic_request_id'
check_schema_drift 'ALTER FUNCTION pero_tenant_version(bigint,bigint) RENAME TO missing' \
                   'ALTER FUNCTION missing(bigint,bigint) RENAME TO pero_tenant_version'
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "UPDATE schema_migrations SET checksum='tampered'" >/dev/null
if "$RUNNER" >/dev/null 2>&1; then echo 'Checksum mismatch accepted' >&2; exit 1; fi
# Recreate a pristine baseline, then verify unknown versions and schema drift are rejected.
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "DROP SCHEMA $SCHEMA CASCADE; CREATE SCHEMA $SCHEMA" >/dev/null
"$RUNNER" >/dev/null
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "INSERT INTO schema_migrations(version,checksum) VALUES('999_unknown.sql','unknown')" >/dev/null
if "$RUNNER" >/dev/null 2>&1; then echo 'Unknown version accepted' >&2; exit 1; fi
psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -c "DELETE FROM schema_migrations WHERE version='999_unknown.sql'; ALTER TABLE sso_sessions DISABLE TRIGGER session_backchannel_logout" >/dev/null
if "$RUNNER" >/dev/null 2>&1; then echo 'Disabled security trigger accepted' >&2; exit 1; fi
echo 'Migrations: concurrent startup, repeat, checksum, unknown version and schema verification passed'

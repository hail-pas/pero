-- Run on an isolated logical restore after migration 004, before admitting
-- traffic. Only committed source rows that the target XID clock cannot see
-- need a new visibility boundary. Never change read, archive or grant state.
BEGIN;
SET LOCAL lock_timeout = '5s';
SELECT pg_advisory_xact_lock(hashtext('pero-schema-migrations'));
LOCK TABLE inbox_messages, tenant_members, apps, tenants, user_app_access
    IN SHARE ROW EXCLUSIVE MODE;

UPDATE inbox_messages SET published_xid = pg_current_xact_id()
 WHERE NOT pg_visible_in_snapshot(published_xid, pg_current_snapshot());
UPDATE tenant_members SET active_since_xid = pg_current_xact_id()
 WHERE NOT pg_visible_in_snapshot(active_since_xid, pg_current_snapshot());
UPDATE apps SET inbox_visible_xid = pg_current_xact_id()
 WHERE NOT pg_visible_in_snapshot(inbox_visible_xid, pg_current_snapshot());
UPDATE tenants SET inbox_visible_xid = pg_current_xact_id()
 WHERE NOT pg_visible_in_snapshot(inbox_visible_xid, pg_current_snapshot());
UPDATE user_app_access SET inbox_visible_xid = pg_current_xact_id()
 WHERE NOT pg_visible_in_snapshot(inbox_visible_xid, pg_current_snapshot());
COMMIT;

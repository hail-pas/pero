-- No changes to existing history, credentials or grants.
CREATE TABLE portal_categories (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name citext NOT NULL UNIQUE CHECK (length(name::text) BETWEEN 1 AND 40 AND btrim(name::text)=name::text),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE TABLE app_portal_settings (
    app_id uuid PRIMARY KEY REFERENCES apps ON DELETE CASCADE,
    category_id uuid REFERENCES portal_categories,
    launch_client_id uuid,
    notice text,
    notice_from timestamptz,
    notice_until timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    CONSTRAINT fk_portal_client FOREIGN KEY (launch_client_id,app_id) REFERENCES oauth_clients(id,app_id),
    CONSTRAINT ck_portal_notice CHECK (
        (notice IS NULL AND notice_from IS NULL AND notice_until IS NULL) OR
        (notice IS NOT NULL AND length(btrim(notice)) BETWEEN 1 AND 300 AND notice_from IS NOT NULL AND notice_until IS NOT NULL AND notice_from < notice_until))
);
CREATE INDEX ix_portal_category ON app_portal_settings(category_id) WHERE category_id IS NOT NULL;

-- Row present with a NULL tenant means that the space was physically removed.
-- Even when only one other space remains, require a deliberate switch or reset.
CREATE TABLE user_portal_spaces (
    user_id uuid NOT NULL,
    app_id uuid NOT NULL,
    tenant_id uuid REFERENCES tenants ON DELETE SET NULL,
    PRIMARY KEY (user_id,app_id),
    CONSTRAINT fk_portal_access FOREIGN KEY (user_id,app_id) REFERENCES user_app_access ON DELETE CASCADE
);
CREATE INDEX ix_portal_tenant ON user_portal_spaces(tenant_id);
CREATE FUNCTION forget_portal_space() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM user_portal_spaces WHERE user_id=NEW.user_id AND app_id=NEW.app_id;
    RETURN NEW;
END $$;
CREATE TRIGGER forget_portal_space AFTER UPDATE OF status,admission_origin ON user_app_access
    FOR EACH ROW WHEN (NEW.status='disabled' AND NEW.admission_origin='explicit')
    EXECUTE FUNCTION forget_portal_space();

-- Separate the volatile default from ADD COLUMN: pre-upgrade rows are already
-- committed before the migration lock and need neither a rewrite nor backfill.
-- Use the top-level transaction, not xmin (mutable and possibly a subxid).
ALTER TABLE inbox_messages ADD COLUMN published_xid xid8;
ALTER TABLE inbox_messages ALTER COLUMN published_xid SET DEFAULT pg_current_xact_id();

-- Organization decisions disappear while the applicant is not a member.
-- A fresh membership must not reactivate an older bulk-read confirmation.
ALTER TABLE tenant_members ADD COLUMN active_since_xid xid8;
CREATE FUNCTION inbox_member_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' OR OLD.status<>'active' THEN
        NEW.active_since_xid := pg_current_xact_id();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_member_activation BEFORE INSERT OR UPDATE OF status ON tenant_members
    FOR EACH ROW WHEN (NEW.status='active') EXECUTE FUNCTION inbox_member_activation();

-- A previously published reminder or invitation can become current again.
-- NULL predates this migration or has never needed a new visibility boundary.
-- Record the top-level transaction on the source row, without inbox fan-out.
ALTER TABLE apps ADD COLUMN inbox_visible_xid xid8;
ALTER TABLE tenants ADD COLUMN inbox_visible_xid xid8;
ALTER TABLE user_app_access ADD COLUMN inbox_visible_xid xid8;

CREATE FUNCTION inbox_visibility_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.inbox_visible_xid := pg_current_xact_id();
    RETURN NEW;
END $$;

CREATE TRIGGER inbox_app_reactivated BEFORE UPDATE OF status ON apps
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();
CREATE TRIGGER inbox_tenant_reactivated BEFORE UPDATE OF status ON tenants
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();

-- A grant can be deleted and recreated with the same deadline. A non-NULL
-- explicit_until requires active status (ck_app_access_scope).
CREATE TRIGGER inbox_access_inserted BEFORE INSERT ON user_app_access
    FOR EACH ROW WHEN (NEW.explicit_until IS NOT NULL)
    EXECUTE FUNCTION inbox_visibility_changed();
CREATE TRIGGER inbox_access_changed BEFORE UPDATE OF explicit_until ON user_app_access
    FOR EACH ROW WHEN (NEW.explicit_until IS NOT NULL AND OLD.explicit_until IS DISTINCT FROM NEW.explicit_until)
    EXECUTE FUNCTION inbox_visibility_changed();

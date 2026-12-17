-- A random, stable WebAuthn user handle, independent of names and contact details.
CREATE TABLE passkey_users (
    user_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    handle uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()
);
CREATE TABLE user_passkeys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES passkey_users ON DELETE CASCADE,
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    credential jsonb NOT NULL CHECK (jsonb_typeof(credential)='object'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64 AND name=btrim(name) AND name !~ '[[:cntrl:]]'),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX ix_passkeys_user ON user_passkeys(user_id);

CREATE TABLE user_portal_apps (
    user_id uuid NOT NULL,
    app_id uuid NOT NULL,
    favorited_at timestamptz,
    last_opened_at timestamptz,
    PRIMARY KEY (user_id,app_id),
    FOREIGN KEY (user_id,app_id) REFERENCES user_app_access ON DELETE CASCADE,
    CONSTRAINT ck_portal_preference CHECK (favorited_at IS NOT NULL OR last_opened_at IS NOT NULL)
);
CREATE INDEX ix_portal_opened ON user_portal_apps(last_opened_at) WHERE last_opened_at IS NOT NULL;

-- An updated deadline becomes eligible again without resetting the external notification.
ALTER TABLE user_app_access ADD COLUMN inbox_reminded_until timestamptz;
-- A distinct search key prevents scans of already notified rows via ix_access_due.
CREATE INDEX ix_inbox_due ON user_app_access(NULLIF(explicit_until,inbox_reminded_until),app_id,user_id)
    WHERE NULLIF(explicit_until,inbox_reminded_until) IS NOT NULL;

-- Reconciliation also runs on group changes and natural expiry. An organization
-- fallback keeps the grant active, so it only retires the old reminder.
CREATE FUNCTION clear_access_preferences() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status='disabled' THEN
        DELETE FROM user_portal_apps WHERE user_id=NEW.user_id AND app_id=NEW.app_id;
    END IF;
    NEW.inbox_reminded_until := NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER clear_access_preferences BEFORE UPDATE OF status,explicit_until ON user_app_access
    FOR EACH ROW WHEN ((OLD.status='active' AND NEW.status='disabled') OR
        (OLD.inbox_reminded_until IS NOT NULL AND NEW.explicit_until IS NULL))
    EXECUTE FUNCTION clear_access_preferences();

-- The effective access query projects the same SeaORM columns as the base table.
CREATE OR REPLACE VIEW app_access_terms AS
SELECT user_id,app_id,require_mfa,token_version,created_at,updated_at,direct_granted_at,reminder_id,
       CASE WHEN direct_expires_at IS NULL OR direct_expires_at>statement_timestamp()
            THEN direct_source END AS direct_source,
       CASE WHEN direct_expires_at>statement_timestamp() THEN direct_expires_at END AS direct_expires_at,
       organization_activated,access_revision,
       CASE WHEN explicit_until>statement_timestamp() THEN explicit_until END AS explicit_until,
       CASE WHEN explicit_until<=statement_timestamp() AND NOT organization_activated
            THEN 'disabled'::common_status ELSE status END AS status,
       CASE WHEN explicit_until<=statement_timestamp()
            THEN CASE WHEN organization_activated THEN 'organization' ELSE 'none' END
            ELSE admission_origin END AS admission_origin, inbox_reminded_until
FROM user_app_access;

CREATE OR REPLACE VIEW effective_user_app_access AS
SELECT v.user_id,v.app_id,v.require_mfa,v.token_version,v.created_at,v.updated_at,
       v.direct_source,v.direct_granted_at,v.direct_expires_at,v.reminder_id,
       v.organization_activated,v.access_revision,v.explicit_until,o.eligible AS organization_eligible,
       CASE WHEN v.admission_origin='organization' AND NOT o.eligible
            THEN 'disabled'::common_status ELSE v.status END AS status,
       CASE WHEN v.admission_origin='organization' AND NOT o.eligible
            THEN 'none' ELSE v.admission_origin END AS admission_origin, v.inbox_reminded_until
FROM app_access_terms v
CROSS JOIN LATERAL (
    SELECT v.organization_activated AND pero_organization_eligible(v.user_id,v.app_id) AS eligible
) o;

-- Store event references only. Never copy delivery payloads or contact information.
CREATE TABLE inbox_messages (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    kind text NOT NULL,
    event_id uuid,
    app_id uuid REFERENCES apps ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants ON DELETE CASCADE,
    deadline timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at timestamptz,
    archived_at timestamptz,
    CONSTRAINT ck_inbox_archive_read CHECK (archived_at IS NULL OR read_at IS NOT NULL),
    CONSTRAINT ck_inbox_subject CHECK (
        CASE
            WHEN kind='tenant_invitation' THEN
                event_id IS NOT NULL AND tenant_id IS NOT NULL AND app_id IS NULL AND deadline IS NULL
            WHEN kind IN ('app_request_approved','app_request_rejected') THEN
                event_id IS NOT NULL AND tenant_id IS NULL AND app_id IS NOT NULL AND deadline IS NULL
            WHEN kind IN ('tenant_app_approved','tenant_app_rejected') THEN
                event_id IS NOT NULL AND tenant_id IS NOT NULL AND app_id IS NOT NULL AND deadline IS NULL
            WHEN kind='app_access_expiring' THEN
                event_id IS NULL AND tenant_id IS NULL AND app_id IS NOT NULL AND deadline IS NOT NULL
            ELSE kind IN ('password_changed','password_reset_completed','admin_password_reset',
                          'contact_changed','identity_linked','identity_unlinked','sessions_revoked',
                          'mfa_enabled','mfa_changed','mfa_recovery','passkey_added','passkey_removed')
                 AND event_id IS NULL AND tenant_id IS NULL AND app_id IS NULL AND deadline IS NULL
        END
    )
);
CREATE UNIQUE INDEX ux_inbox_event ON inbox_messages(event_id) WHERE event_id IS NOT NULL;
CREATE UNIQUE INDEX ux_inbox_deadline ON inbox_messages(app_id,user_id,deadline) WHERE deadline IS NOT NULL;
-- One ordered index covers both folders and unfiltered account deletion.
CREATE INDEX ix_inbox_user ON inbox_messages(user_id,(archived_at IS NOT NULL),id DESC);
CREATE INDEX ix_inbox_unread ON inbox_messages(user_id,id DESC) WHERE read_at IS NULL;
CREATE INDEX ix_inbox_created ON inbox_messages(created_at);
CREATE INDEX ix_inbox_app ON inbox_messages(app_id) WHERE app_id IS NOT NULL;
CREATE INDEX ix_inbox_tenant ON inbox_messages(tenant_id) WHERE tenant_id IS NOT NULL;

CREATE FUNCTION inbox_invitation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO inbox_messages(user_id,kind,event_id,tenant_id)
    VALUES(NEW.invitee_id,'tenant_invitation',NEW.id,NEW.tenant_id);
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_invitation AFTER INSERT ON tenant_invitations
    FOR EACH ROW WHEN (NEW.status='pending') EXECUTE FUNCTION inbox_invitation();

-- Both normal review and a direct grant may settle a pending organization request.
CREATE FUNCTION inbox_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='tenant_app_requests' THEN
        INSERT INTO inbox_messages(user_id,kind,event_id,app_id,tenant_id)
        SELECT NEW.requested_by,'tenant_app_'||NEW.status,NEW.request_id,NEW.app_id,NEW.tenant_id
        FROM tenant_members WHERE tenant_id=NEW.tenant_id AND user_id=NEW.requested_by AND status='active';
    ELSE
        INSERT INTO inbox_messages(user_id,kind,event_id,app_id)
        VALUES(NEW.user_id,'app_request_'||NEW.status,NEW.id,NEW.app_id);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_app_decision AFTER UPDATE OF status ON application_access_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status IN ('approved','rejected'))
    EXECUTE FUNCTION inbox_decision();
CREATE TRIGGER inbox_tenant_decision AFTER UPDATE OF status ON tenant_app_requests
    FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status IN ('approved','rejected'))
    EXECUTE FUNCTION inbox_decision();

CREATE VIEW account_messages AS
SELECT m.*, m.archived_at IS NOT NULL AS archived, a.name AS app_name, t.name AS tenant_name,
    CASE WHEN m.kind='tenant_invitation' THEN t.status='active' AND EXISTS (
             SELECT 1 FROM tenant_invitations i
             WHERE i.id=m.event_id AND i.invitee_id=m.user_id AND i.tenant_id=m.tenant_id
               AND i.status='pending' AND i.expires_at>statement_timestamp()
         )
         WHEN m.kind='app_access_expiring' THEN a.status='active' AND EXISTS (
             SELECT 1 FROM app_access_terms u
             WHERE u.user_id=m.user_id AND u.app_id=m.app_id AND u.explicit_until=m.deadline AND u.status='active'
         )
         -- A new application replaces the previous row for the same applicant and app.
         WHEN m.kind IN ('app_request_approved','app_request_rejected') THEN EXISTS (
             SELECT 1 FROM application_access_requests r
             WHERE r.id=m.event_id AND r.user_id=m.user_id AND r.app_id=m.app_id
         )
         WHEN m.kind IN ('tenant_app_approved','tenant_app_rejected') THEN EXISTS (
             SELECT 1 FROM tenant_app_requests r
             WHERE r.tenant_id=m.tenant_id AND r.app_id=m.app_id
               AND r.request_id=m.event_id AND r.requested_by=m.user_id
         )
         ELSE true END AS current
FROM inbox_messages m
LEFT JOIN apps a ON a.id=m.app_id
LEFT JOIN tenants t ON t.id=m.tenant_id
WHERE m.tenant_id IS NULL OR (t.status<>'deleted' AND
    (m.kind='tenant_invitation' OR EXISTS (
        SELECT 1 FROM tenant_members tm WHERE tm.tenant_id=m.tenant_id AND tm.user_id=m.user_id AND tm.status='active'
    )));

-- User grants and machine credentials have disjoint lifecycles.
ALTER TABLE registration_policies ADD COLUMN first_login_auto_access boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT ck_first_login_auto_access CHECK (NOT first_login_auto_access OR
        (app_id IS NOT NULL AND mode='self_service' AND NOT approval_required));
ALTER TABLE apps ADD COLUMN service_token_version bigint NOT NULL DEFAULT 0;
ALTER TABLE sso_sessions ADD COLUMN session_kind text NOT NULL DEFAULT 'browser'
    CONSTRAINT ck_session_kind CHECK(session_kind IN ('browser','device'));

-- COUNT(DISTINCT ...) excludes NULL. Empty grants remain valid for existing
-- clients with callbacks but no enabled flow.
CREATE FUNCTION pero_oauth_set(tokens text[], pattern text DEFAULT NULL)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT coalesce(array_ndims(tokens),1)=1 AND cardinality(tokens)=count(DISTINCT token)
           AND (pattern IS NULL OR bool_and(token COLLATE "C" ~ pattern))
    FROM unnest(tokens) token
$$;

ALTER TABLE oauth_clients
    ADD COLUMN purpose text NOT NULL DEFAULT 'user',
    ADD COLUMN service_introspection_enabled boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT uq_oauth_client_app UNIQUE (id,app_id),
    DROP CONSTRAINT ck_oauth_clients_redirect_uris_not_empty,
    ADD CONSTRAINT ck_client_service_inspection CHECK (NOT service_introspection_enabled OR
        (purpose='user' AND type='confidential')),
    ADD CONSTRAINT ck_client_purpose CHECK (
        identifier NOT LIKE 'urn:pero:app:%' AND (
          (purpose='service' AND type='confidential' AND grant_types::text[]=ARRAY['client_credentials']
           AND cardinality(redirect_uris)=0 AND cardinality(post_logout_redirect_uris)=0
           AND login_uri IS NULL AND backchannel_logout_uri IS NULL AND NOT require_pkce
           AND NOT account_sync_enabled AND cardinality(scopes)>0
           AND pero_oauth_set(scopes,'^svc([.][a-z0-9_-]+)+$')
           AND access_token_ttl_seconds BETWEEN 60 AND 900)
          OR
          (purpose='user' AND pero_oauth_set(grant_types::text[])
           AND grant_types::text[] <@ ARRAY['authorization_code','refresh_token','urn:ietf:params:oauth:grant-type:device_code']
           AND array_position(redirect_uris,NULL) IS NULL AND NOT (''=ANY(redirect_uris))
           AND CASE WHEN 'urn:ietf:params:oauth:grant-type:device_code'=ANY(grant_types::text[])
                          AND NOT ('authorization_code'=ANY(grant_types::text[]))
                    THEN login_uri IS NULL AND cardinality(post_logout_redirect_uris)=0
                    ELSE cardinality(redirect_uris)>0 END)
        )
    );

CREATE TABLE revoked_service_tokens (
    jti uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_revoked_service_tokens_expiry ON revoked_service_tokens(expires_at);
CREATE INDEX ix_revoked_service_tokens_client ON revoked_service_tokens(client_id);

CREATE TABLE device_authorizations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    client_id uuid NOT NULL,
    app_id uuid NOT NULL,
    CONSTRAINT fk_device_client_app FOREIGN KEY (client_id,app_id) REFERENCES oauth_clients(id,app_id) ON DELETE CASCADE,
    client_version bigint NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes)>0 AND array_position(scopes,NULL) IS NULL
                                  AND NOT (''=ANY(scopes))),
    device_code_hash bytea NOT NULL UNIQUE CHECK (octet_length(device_code_hash)=32),
    user_code_mac bytea NOT NULL UNIQUE CHECK (octet_length(user_code_mac)=32),
    -- Client validation may wait on a policy lock before the code is issued.
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp()+interval '600 seconds' CHECK(expires_at>created_at),
    next_poll_at timestamptz NOT NULL DEFAULT statement_timestamp()+interval '5 seconds',
    interval_seconds integer NOT NULL DEFAULT 5 CHECK (interval_seconds>=5),
    status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied','consumed','expired')),
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    approval_session_id uuid REFERENCES sso_sessions(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    tenant_version bigint,
    tenant_member_version bigint,
    access_version bigint,
    access_until timestamptz,
    evict_app_session_id uuid,
    decided_at timestamptz,
    consumed_at timestamptz,
    issued_client_session_id uuid,
    CONSTRAINT ck_device_decision CHECK ((status='pending')=(decided_at IS NULL)),
    -- A denied/expired request can have been approved before invalidation.
    CONSTRAINT ck_device_approval CHECK (
        (status NOT IN ('approved','consumed') AND
         num_nonnulls(user_id,approval_session_id,tenant_id,tenant_version,tenant_member_version,
                      access_version,access_until,evict_app_session_id)=0)
        OR (status<>'pending' AND user_id IS NOT NULL AND approval_session_id IS NOT NULL
            AND tenant_id IS NOT NULL AND tenant_version IS NOT NULL
            AND tenant_member_version IS NOT NULL AND access_version IS NOT NULL)),
    CONSTRAINT ck_device_consumption CHECK ((status='consumed')=(consumed_at IS NOT NULL) AND
           (status='consumed')=(issued_client_session_id IS NOT NULL))
) WITH (fillfactor=80); -- Leave room for HOT updates of next_poll_at and interval_seconds.
CREATE INDEX ix_device_expiry ON device_authorizations(expires_at);
CREATE INDEX ix_device_client ON device_authorizations(client_id);
CREATE INDEX ix_device_approval ON device_authorizations(approval_session_id) WHERE approval_session_id IS NOT NULL;
CREATE INDEX ix_device_app ON device_authorizations(app_id,expires_at) WHERE status IN ('pending','approved');
CREATE INDEX ix_device_user ON device_authorizations(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX ix_device_tenant ON device_authorizations(tenant_id) WHERE tenant_id IS NOT NULL;

CREATE FUNCTION invalidate_device_requests() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE device_authorizations SET status='denied',decided_at=COALESCE(decided_at,clock_timestamp())
    WHERE app_id=NEW.id AND status IN ('pending','approved') AND expires_at>statement_timestamp();
    NEW.service_token_version := OLD.service_token_version+1;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_device_requests BEFORE UPDATE OF status ON apps
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION invalidate_device_requests();

-- Organization fallback preserves token_version. Retire personal approvals
-- alongside personal authorization codes, even if access is granted again.
CREATE FUNCTION invalidate_personal_device_approvals() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE device_authorizations d SET status='denied'
    FROM tenants t
    WHERE d.user_id=NEW.user_id AND d.app_id=NEW.app_id AND d.status='approved'
      AND t.id=d.tenant_id AND t.kind='personal' AND d.expires_at>statement_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_personal_device_approvals AFTER UPDATE OF admission_origin ON user_app_access
    FOR EACH ROW WHEN (OLD.admission_origin='explicit' AND NEW.admission_origin='organization')
    EXECUTE FUNCTION invalidate_personal_device_approvals();

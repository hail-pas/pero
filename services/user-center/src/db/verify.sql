SELECT reason,request_note FROM tenant_app_requests LIMIT 0;
SELECT event_id,request_id,kind,applicant,tenant_id,app_id,reviewer,note,reason,status,requested_until,approved_until,requested_at,created_at FROM approval_history LIMIT 0;
SELECT user_id,handle FROM passkey_users LIMIT 0;
SELECT pg_visible_in_snapshot(active_since_xid,pg_current_snapshot()) FROM tenant_members LIMIT 0;
SELECT pg_visible_in_snapshot(inbox_visible_xid,pg_current_snapshot()) FROM apps LIMIT 0;
SELECT pg_visible_in_snapshot(inbox_visible_xid,pg_current_snapshot()) FROM tenants LIMIT 0;
SELECT pg_visible_in_snapshot(inbox_visible_xid,pg_current_snapshot()) FROM user_app_access LIMIT 0;
SELECT id,user_id,credential_id,credential,name,created_at,last_used_at FROM user_passkeys LIMIT 0;
SELECT id,user_id,kind,event_id,app_id,tenant_id,app_name,tenant_name,deadline,current,created_at,read_at,archived_at,archived FROM account_messages LIMIT 0;
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid='oauth_clients'::regclass AND attname='grant_types'
          AND atttypid='text[]'::regtype AND attnotnull
    ) THEN
        RAISE EXCEPTION 'Invalid OAuth grant type column';
    END IF;
    IF EXISTS (
        SELECT 1 FROM (VALUES
            ('inbox_messages', 'published_xid'), ('tenant_members', 'active_since_xid'),
            ('apps', 'inbox_visible_xid'), ('tenants', 'inbox_visible_xid'),
            ('user_app_access', 'inbox_visible_xid')
        ) AS expected(relation, col)
        WHERE NOT EXISTS (
            SELECT 1 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
            WHERE a.attrelid=format('%I.%I',current_schema(),expected.relation)::regclass
              AND a.attname=expected.col AND a.atttypid='xid8'::regtype AND a.attnotnull
              AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()'
        )
    ) THEN
        RAISE EXCEPTION 'Missing inbox transaction boundary';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='tenant_members'::regclass
        AND tgname='inbox_member_activation' AND tgenabled IN ('O','A')
        AND tgfoid='inbox_member_activation()'::regprocedure) THEN
        RAISE EXCEPTION 'Missing inbox membership guard';
    END IF;
    IF EXISTS (
        SELECT 1 FROM (VALUES
            ('apps','inbox_app_reactivated'), ('tenants','inbox_tenant_reactivated'),
            ('user_app_access','inbox_access_changed')
        ) AS expected(relation,guard)
        WHERE NOT EXISTS (SELECT 1 FROM pg_trigger t
            WHERE t.tgrelid=expected.relation::regclass AND t.tgname=expected.guard
              AND t.tgenabled IN ('O','A') AND t.tgfoid='inbox_visibility_changed()'::regprocedure)
    ) THEN
        RAISE EXCEPTION 'Missing inbox visibility guard';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        WHERE i.indexrelid='ux_enrollments_invitation'::regclass AND i.indrelid='enrollments'::regclass
          AND i.indisvalid AND i.indisunique AND i.indnullsnotdistinct AND i.indpred IS NOT NULL
          AND ARRAY(SELECT pg_get_indexdef(i.indexrelid,n,true) FROM generate_series(1,i.indnkeyatts) n)
              = ARRAY['email','app_id','group_id','tenant_id']
    ) THEN
        RAISE EXCEPTION 'Invalid invitation scope index';
    END IF;
    IF EXISTS (
        SELECT 1 FROM (VALUES
            ('application_access_requests','record_app_decision','record_approval'),
            ('tenant_app_requests','record_org_decision','record_approval'),
            ('enrollments','record_registration_decision','record_approval'),
            ('oauth_clients','client_credential_lifetime','client_credential_lifetime'),
            ('users','bind_organization_invitee','bind_organization_invitee'),
            ('tenant_members','organization_inviter_changed','invalidate_organization_enrollments'),
            ('users','organization_recipient_changed','invalidate_organization_enrollments'),
            ('tenants','organization_deleted','invalidate_organization_enrollments'),
            ('enrollments','organization_email_cancelled','cancel_organization_email')
        ) AS expected(relation,guard,handler)
        WHERE NOT EXISTS (SELECT 1 FROM pg_trigger t
            WHERE t.tgrelid=expected.relation::regclass AND t.tgname=expected.guard
              AND t.tgenabled IN ('O','A')
              AND t.tgfoid=format('%I.%I()',current_schema(),expected.handler)::regprocedure)
    ) THEN
        RAISE EXCEPTION 'Missing or invalid governance trigger';
    END IF;
END $$;
SELECT user_id,app_id,favorited_at,last_opened_at FROM user_portal_apps LIMIT 0;
SELECT id,name,enabled,revision FROM portal_categories LIMIT 0;
SELECT app_id,category_id,launch_client_id,notice,notice_from,notice_until,revision FROM app_portal_settings LIMIT 0;
SELECT user_id,app_id,tenant_id FROM user_portal_spaces LIMIT 0;
SELECT user_id, app_id, permission FROM admin_app_permissions LIMIT 0;
SELECT user_id, permission FROM admin_permissions LIMIT 0;
SELECT user_id, role, permission_revision FROM admin_roles LIMIT 0;
SELECT id, code, name, description, homepage_url, logo_url, status, system, enforce_mfa, max_sessions, created_at, updated_at FROM apps LIMIT 0;
SELECT details, id, actor_id, actor_username, action, target, ip, user_agent, request_id, outcome, http_status, created_at FROM audit_events LIMIT 0;
SELECT id, code_hash, authorization_request_id, diagnostic_request_id, user_id, app_id, client_id, session_id, redirect_uri, scopes, nonce, code_challenge, created_at, expires_at, consumed_at, admission_session_id, admission_revoked, takeover_allowed, client_session_id FROM authorization_codes LIMIT 0;
SELECT id, client_id, app_id, redirect_uri, scopes, client_state, nonce, code_challenge, prompt, max_age, login_hint, authorized_user_id, created_at, expires_at, completed_at, diagnostic_session_id FROM authorization_requests LIMIT 0;
SELECT id, session_id, client_id, user_id, endpoint, created_at, expires_at, next_attempt_at, attempts, lease_id, leased_until, delivered_at, expired_at, last_error FROM backchannel_logout_deliveries LIMIT 0;
SELECT id, user_id, change_type, new_value, status, verification_code_hash, nonce, requested_at, expires_at, verified_at, cancelled_at, created_at, updated_at FROM contact_change_requests LIMIT 0;
SELECT organization_role,invited_account,id, app_id, group_id, client_id, auth_request_id, email, phone, invitation, invited_by, manual_delivery, domain_exception, reason, token_hash, status, verified_at, approved_by, approved_at, provider_id, subject, completed_user_id, tenant_id, created_at, expires_at, last_sent_at FROM enrollments LIMIT 0;
SELECT id, user_id, provider_id, kind, subject, password_hash, password_algorithm, password_updated_at, profile, last_login_at, created_at, updated_at, unbound_at FROM identities LIMIT 0;
SELECT activate_at, last_issued_until, id, provider_id, kid, use, algorithm, public_key_pem, private_key_pem_enc, certificate_pem, active, not_before, expires_at, revoked_at, created_at, updated_at FROM identity_provider_keys LIMIT 0;
SELECT id, code, name, kind, issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, end_session_endpoint, client_id, client_secret_enc, scopes, settings, enabled, created_at, updated_at FROM identity_providers LIMIT 0;
SELECT id, user_id, identity_id, provider_id, event_type, ip, user_agent, detail, created_at FROM login_events LIMIT 0;
SELECT id, user_id, kind, channel, recipient, status, attempts, last_error, http_status, created_at, updated_at, enrollment_id FROM notification_deliveries LIMIT 0;
SELECT id, payload_enc, expires_at, next_attempt_at, attempts, user_id, kind, lease_id, leased_until, enrollment_id FROM notification_outbox LIMIT 0;
SELECT credential_owner,credential_revision,secret_ttl_days,secret_issued_at,secret_expires_at,last_secret_use,last_previous_use FROM oauth_clients LIMIT 0;
SELECT login_uri, account_sync_enabled, account_sync_uri, backchannel_logout_uri, previous_secret_expires_at, previous_secret_hash, id, app_id, identifier, secret_hash, name, type, redirect_uris, post_logout_redirect_uris, scopes, grant_types, require_pkce, access_token_ttl_seconds, refresh_token_ttl_seconds, id_token_ttl_seconds, status, token_version, created_at, updated_at FROM oauth_clients LIMIT 0;
SELECT id,user_id,app_id,sso_session_id,created_at,revoked_at,revoke_reason FROM app_sessions LIMIT 0;
SELECT id,app_session_id,client_id,tenant_id,created_at,revoked_at,revoke_reason FROM client_sessions LIMIT 0;
SELECT id, user_id, token_hash, issued_at, expires_at, consumed_at FROM password_reset_tokens LIMIT 0;
SELECT id, token_hash, user_id, app_id, client_id, session_id, scopes, created_at, expires_at, revoked_at, revoke_reason, client_session_id FROM refresh_tokens LIMIT 0;
SELECT app_id, mode, domains, approval_required, emergency_stop, version FROM registration_policies LIMIT 0;
SELECT recovery_pending, reauthenticated_at, oidc_reauthenticated_at, mfa_verified_at, mfa_required, id, token_hash, user_id, identity_id, provider_id, ip, user_agent, created_at, last_seen_at, expires_at, revoked_at, revoke_reason FROM sso_sessions LIMIT 0;
SELECT user_id, app_id, status, token_version, require_mfa, created_at, updated_at, inbox_reminded_until FROM user_app_access LIMIT 0;
SELECT user_id, client_id, scopes, granted_at FROM user_consents LIMIT 0;
SELECT assisted_recovery_expires_at, assisted_recovery_hash, user_id, secret_enc, pending_secret_enc, setup_session, enabled, setup_expires_at, last_step, recovery_hashes FROM user_mfa LIMIT 0;
SELECT id, username, email, email_verified_at, phone, phone_verified_at, nickname, avatar_url, status, created_at, updated_at, deleted_at FROM users LIMIT 0;
SELECT id,client_id,user_id,kind,endpoint,created_at,expires_at,next_attempt_at,attempts,lease_id,leased_until,delivered_at,cancelled_at,expired_at,last_error FROM account_sync_deliveries LIMIT 0;
SELECT sync_revision FROM oauth_clients LIMIT 0;
SELECT resync_id FROM account_sync_deliveries LIMIT 0;
SELECT id,client_id,revision,status,after_user,after_tenant,accounts,memberships,created_at,updated_at,finished_at FROM account_resync_jobs LIMIT 0;
-- Verify security-sensitive indexes/constraints and durable logout/cancellation hooks.
DO $$
DECLARE object_name text;
BEGIN
    -- Never satisfy application-table checks via a fallback schema on search_path.
    FOREACH object_name IN ARRAY ARRAY[
        'device_authorizations','revoked_service_tokens','user_passkeys', 'passkey_users', 'inbox_messages', 'user_portal_apps',
        'access_groups', 'access_group_members', 'access_group_apps',
        'admin_app_permissions', 'admin_permissions', 'admin_roles', 'application_access_requests',
        'account_resync_jobs',
        'portal_categories','app_portal_settings','user_portal_spaces',
        'account_sync_deliveries', 'apps', 'audit_events', 'authorization_codes', 'authorization_requests',
        'backchannel_logout_deliveries', 'contact_change_requests', 'enrollments', 'identities',
        'identity_provider_keys', 'identity_providers', 'login_events', 'notification_deliveries',
        'notification_outbox', 'oauth_clients', 'app_sessions', 'client_sessions', 'password_reset_tokens',
        'refresh_tokens', 'registration_policies', 'sso_sessions', 'user_app_access',
        'user_consents', 'user_mfa', 'users', 'tenants', 'tenant_members', 'tenant_invitations',
        'tenant_creation_policies', 'tenant_app_grants', 'tenant_app_history', 'tenant_app_requests',
        'tenant_app_epochs','approval_history'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relnamespace=current_schema()::regnamespace
                       AND relname=object_name AND relkind='r') THEN
            RAISE EXCEPTION 'Missing application table in current schema: %', object_name;
        END IF;
    END LOOP;
    FOREACH object_name IN ARRAY ARRAY[
        'device_authorizations_user_code_mac_key','device_authorizations_device_code_hash_key','revoked_service_tokens_pkey','passkey_users_handle_key', 'user_passkeys_credential_id_key',
        'uq_oauth_client_app', 'ux_inbox_event', 'ux_inbox_deadline', 'user_portal_apps_pkey',
        'portal_categories_pkey','portal_categories_name_key','app_portal_settings_pkey','user_portal_spaces_pkey','ix_portal_category','ix_portal_tenant','ix_portal_directory',
        'ix_device_expiry', 'ix_device_app', 'ix_device_approval', 'ix_device_client', 'ix_device_user', 'ix_device_tenant',
        'ix_revoked_service_tokens_expiry', 'ix_revoked_service_tokens_client', 'ix_passkeys_user', 'ix_portal_opened',
        'ix_audit_request_id',
        'approval_history_pkey','ix_approval_recent','ix_approval_app','ix_approval_user','ix_enrollment_approval','ix_client_expiry','ix_inbox_suggestions','ix_inbox_created', 'ix_inbox_due', 'ix_inbox_user', 'ix_inbox_unread', 'ix_inbox_app', 'ix_inbox_tenant',
        'account_resync_jobs_pkey','ux_resync_running','ix_resync_client','ix_resync_next','ix_resync_finished',
        'ix_sync_priority','ix_sync_resync_pending','ix_sync_client_history','ix_sync_history','ix_logout_history',
        'ix_backchannel_logout_deliveries_due','ix_backchannel_logout_deliveries_pending_expiry',
        'ix_logout_client_history','ix_sync_undelivered_history','ix_logout_undelivered_history',
        'ix_access_due', 'ix_access_request_expiry', 'ix_access_group_members_user', 'ix_access_group_apps_app',
        'ux_users_email_alive', 'ux_users_phone_alive', 'ux_users_username_alive',
        'ux_sso_sessions_token_hash', 'ux_identity_provider_keys_active_signing', 'ux_identity_providers_local',
        'ux_refresh_tokens_token_hash', 'ux_app_sessions_active', 'ux_client_sessions_active', 'ux_contact_change_nonce',
        'ux_contact_change_one_pending_per_type', 'ux_contact_change_value_pending',
        'ux_password_reset_tokens_hash', 'ix_organization_invitee','ix_organization_enrollments','ux_enrollments_invitation', 'uq_registration_policies_app',
        'ux_tenant_personal_owner', 'ux_tenant_organization_slug', 'ux_tenant_invitation_pending',
        'tenant_app_epochs_pkey'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
                       WHERE c.relnamespace=current_schema()::regnamespace AND c.relname=object_name
                       AND i.indisvalid AND (i.indisunique OR starts_with(object_name,'ix_'))) THEN
            RAISE EXCEPTION 'Missing/invalid security index: %', object_name;
        END IF;
    END LOOP;
    FOREACH object_name IN ARRAY ARRAY['ck_session_kind','fk_device_client_app','ck_device_decision','ck_device_approval','ck_device_consumption',
                                      'ck_credential_policy','ck_enrollment_organization','ck_identity_binding','ck_inbox_subject','ck_inbox_archive_read','ck_portal_preference',
                                      'ck_group_member_finite_expiry','ck_group_app_finite_expiry','ck_app_name_length','ck_oauth_clients_confidential_secret',
                                      'ck_client_purpose','ck_client_service_inspection','ck_first_login_auto_access','assisted_recovery_pair','ck_previous_client_secret','ck_account_sync_confidential',
                                      'ck_tenant_owner_shape', 'tenants_max_members_check', 'apps_organization_access_check',
                                      'ck_tenant_app_epoch',
                                      'ck_app_access_scope','ck_direct_access_dates','ck_app_admission_origin', 'apps_max_sessions_check', 'ck_enrollment_contact',
                                      'ck_enrollment_group', 'ck_registration_policies_emergency_stop', 'ck_application_access_request_decision',
                                      'ck_application_access_request_term',
                                      'ck_resync_status',
                                      'fk_portal_client','fk_portal_access','ck_portal_notice',
                                      'ck_notification_outbox_owner', 'account_sync_deliveries_kind_check'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE connamespace=current_schema()::regnamespace
                       AND conname=object_name AND convalidated AND conenforced) THEN
            RAISE EXCEPTION 'Missing security constraint: %', object_name;
        END IF;
    END LOOP;
    FOREACH object_name IN ARRAY ARRAY['clear_access_preferences','invalidate_device_requests','invalidate_personal_device_approvals',
                                      'inbox_invitation','inbox_app_decision','inbox_tenant_decision','session_backchannel_logout','session_delete_backchannel_logout','app_backchannel_logout','access_reminder_changed','access_renewal_changed',
                                      'client_backchannel_logout','client_session_backchannel_logout','app_session_revocation',
                                      'tenant_session_revocation','tenant_member_session_revocation','notification_outbox_deleted',
                                      'tenant_invitation_notification_cancelled','user_access_notifications_changed',
                                      'invalidate_account_resync',
                                      'user_account_sync','membership_account_sync','client_account_sync','app_account_sync',
                                      'tg_pero_personal_tenant','tenant_membership_sync','tenant_status_sync','tenant_member_count_sync',
                                      'aa_tenant_app_history_access','aa_tenant_app_history_member',
                                      'aa_tenant_app_history_tenant','aa_tenant_app_history_app',
                                      'aa_tenant_app_history_grant','aa_tenant_app_history_user'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
                       WHERE c.relnamespace=current_schema()::regnamespace AND t.tgname=object_name
                       AND t.tgenabled IN ('O','A')) THEN
            RAISE EXCEPTION 'Missing/disabled security trigger: %', object_name;
        END IF;
    END LOOP;
    FOREACH object_name IN ARRAY ARRAY['pero_tenant_version(bigint,bigint)',
                                      'pero_change_tenant_app_grant(uuid,uuid,boolean)'] LOOP
        IF to_regprocedure(format('%I.%s',current_schema(),object_name)) IS NULL THEN
            RAISE EXCEPTION 'Missing admission function in current schema: %', object_name;
        END IF;
    END LOOP;
    IF pgp_sym_decrypt(pgp_sym_encrypt('migration-check','migration-check'),'migration-check') <> 'migration-check' THEN
        RAISE EXCEPTION 'pgcrypto verification failed';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM registration_policies WHERE app_id IS NULL) THEN
        RAISE EXCEPTION 'Global registration policy missing';
    END IF;
END $$;

SELECT id,kind,name,slug,owner_user_id,status,platform_suspended,auth_version,created_at,updated_at,max_members FROM tenants LIMIT 0;
SELECT tenant_id,user_id,role,status,auth_version,joined_at,updated_at FROM tenant_members LIMIT 0;
SELECT id,tenant_id,client_id,invitee_id,role,token_hash,status,invited_by,expires_at,accepted_at,created_at,notification_id FROM tenant_invitations LIMIT 0;
SELECT tenant_mode,organization_access,organization_auto_access FROM apps LIMIT 0;
SELECT inbox_reminded_until,admission_origin,explicit_until,direct_source,direct_granted_at,direct_expires_at,organization_activated,organization_eligible,access_revision FROM effective_user_app_access LIMIT 0;
SELECT group_id,deadline FROM access_group_sources LIMIT 0;
SELECT id,stored_status,status,expires_at FROM current_app_requests LIMIT 0;
SELECT intent,requested_until,approved_until,request_note,renewal_base FROM application_access_requests LIMIT 0;
SELECT pero_reconcile_access(user_id,app_id),pero_access_summary(v,false),reminder_id FROM effective_user_app_access v LIMIT 0;
SELECT id, user_id, app_id, status, decided_by, reason, created_at, updated_at FROM application_access_requests LIMIT 0;
SELECT tenant_id,app_id FROM tenant_app_grants LIMIT 0;
SELECT tenant_id,app_id,epoch FROM tenant_app_epochs LIMIT 0;
SELECT tenant_id FROM authorization_requests LIMIT 0;
SELECT tenant_id FROM authorization_codes LIMIT 0;
SELECT tenant_id FROM refresh_tokens LIMIT 0;

SELECT tenant_version,tenant_member_version FROM authorization_codes LIMIT 0;
SELECT tenant_version,tenant_member_version FROM refresh_tokens LIMIT 0;

SELECT tenant_id FROM account_sync_deliveries LIMIT 0;

SELECT created_by FROM tenants LIMIT 0;
SELECT user_id,enabled,max_tenants,updated_by,updated_at FROM tenant_creation_policies LIMIT 0;

SELECT app_id,tenant_id,user_id FROM tenant_app_history LIMIT 0;
SELECT request_id,tenant_id,app_id,requested_by,status,reviewed_by,reviewed_at,created_at,updated_at FROM tenant_app_requests LIMIT 0;

SELECT purpose,service_introspection_enabled FROM oauth_clients LIMIT 0;
SELECT service_token_version FROM apps LIMIT 0;
SELECT session_kind FROM sso_sessions LIMIT 0;
SELECT first_login_auto_access FROM registration_policies LIMIT 0;
SELECT jti,client_id,expires_at,revoked_at FROM revoked_service_tokens LIMIT 0;
SELECT id,client_id,app_id,client_version,scopes,device_code_hash,user_code_mac,created_at,
       expires_at,next_poll_at,interval_seconds,status,user_id,approval_session_id,tenant_id,
       tenant_version,tenant_member_version,access_version,access_until,evict_app_session_id,
       decided_at,consumed_at,issued_client_session_id FROM device_authorizations LIMIT 0;

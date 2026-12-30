-- Only stable policy data participates in the preview; clock ticks and
-- delivery retries should not invalidate a confirmation.
SELECT jsonb_build_object(
  'id',u.id,'username',u.username,'status',u.status,'admin',r.role,'revision',r.permission_revision,
  'can_create',coalesce(p.enabled,false),
  'sessions',(SELECT count(*) FROM sso_sessions s WHERE s.user_id=u.id AND s.revoked_at IS NULL
        AND (s.session_kind='browser' OR EXISTS(SELECT 1 FROM app_sessions a WHERE a.sso_session_id=s.id AND a.revoked_at IS NULL))
        AND s.expires_at>statement_timestamp() AND s.last_seen_at>statement_timestamp()-$2*interval '1 second'),
  'pending',(SELECT count(*) FROM current_app_requests q WHERE q.user_id=u.id AND q.status='pending')
          +(SELECT count(*) FROM tenant_app_requests q WHERE q.requested_by=u.id AND q.status='pending'),
  'groups',coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'name',g.name,'code',g.code,
      'revision',g.revision,'until',m.expires_at,'enabled',g.status='active'
      AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())) ORDER BY g.id)
    FROM access_group_members m JOIN access_groups g ON g.id=m.group_id WHERE m.user_id=u.id),'[]'),
  'organizations',coalesce((SELECT jsonb_agg(jsonb_build_object('id',t.id,'name',t.name,'role',m.role,
      'version',m.auth_version,'handoff',m.role='owner' AND NOT EXISTS(
          SELECT 1 FROM tenant_members o JOIN users owner ON owner.id=o.user_id
          WHERE o.tenant_id=t.id AND o.user_id<>u.id AND o.role='owner' AND o.status='active'
            AND owner.status='active' AND owner.deleted_at IS NULL)) ORDER BY t.id)
    FROM tenant_members m JOIN tenants t ON t.id=m.tenant_id
    WHERE m.user_id=u.id AND m.status='active' AND t.kind='organization' AND t.status<>'deleted'),'[]'),
  'apps',coalesce((SELECT jsonb_agg(jsonb_build_object('id',a.id,'name',a.name,'system',a.system,
      'enabled',a.status='active','access',pero_access_summary(v,true)) ORDER BY a.id)
    FROM effective_user_app_access v JOIN apps a ON a.id=v.app_id WHERE v.user_id=u.id),'[]')
) AS snapshot
FROM users u LEFT JOIN admin_roles r ON r.user_id=u.id LEFT JOIN tenant_creation_policies p ON p.user_id=u.id
WHERE u.id=$1 AND u.deleted_at IS NULL

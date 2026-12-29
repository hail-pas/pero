WITH platform AS MATERIALIZED (
    SELECT mode,approval_required,emergency_stop,domains FROM registration_policies WHERE app_id IS NULL
), directory AS (
    SELECT a.id, a.name, a.code::text AS code, a.description, a.homepage_url, a.logo_url,
           a.tenant_mode='organization' AS organization_only, c.name::text AS category,
           s.launch_client_id,
           CASE WHEN s.notice_from<=statement_timestamp() AND statement_timestamp()<s.notice_until THEN s.notice END AS notice,
           CASE WHEN s.notice_from>statement_timestamp() THEN s.notice_from
                WHEN s.notice_until>statement_timestamp() THEN s.notice_until END AS notice_change
    FROM apps a
    LEFT JOIN app_portal_settings s ON s.app_id=a.id
    LEFT JOIN portal_categories c ON c.id=s.category_id AND c.enabled
    WHERE NOT a.system AND a.status='active' AND ($2::uuid IS NULL OR a.id=$2)
      AND ($3::text='' OR strpos(lower(concat_ws(' ',a.name,a.code,a.description)),lower($3))>0)
      AND ($4::uuid IS NULL OR c.id=$4) AND (NOT $5 OR c.id IS NULL)
    {directory_limit}
), candidates AS (
    SELECT a.*, admission.mode<>'managed' AND NOT platform.emergency_stop
             AND (admission.mode='open' OR prev.id IS NULL OR (retry.at<=statement_timestamp()) IS TRUE) AS self_service_open,
           admission.mode='open' AS opens_immediately, COALESCE(p.domains,platform.domains) AS domains,
           prev.id AS request_id, prev.status AS request_status, prev.reason AS request_reason,
           prev.intent AS request_intent, prev.requested_until AS request_until,
           CASE WHEN prev.status='pending' THEN prev.expires_at END AS request_expiry,
           CASE WHEN admission.mode='approval' AND NOT platform.emergency_stop
                     AND retry.at>statement_timestamp() THEN retry.at END AS request_retry_at,
           pref.favorited_at IS NOT NULL AS favorite,
           -- Keep filter predicates on the indexed columns. Mask old timestamps
           -- only after pagination so PostgreSQL can start from personal rows.
           pref.last_opened_at, pref.last_opened_at>statement_timestamp()-interval '30 days' AS recent,
           u.user_id IS NOT NULL AND u.status='active' AS active,
           COALESCE(u.require_mfa,false) AS require_mfa,
           COALESCE(u.admission_origin='organization',false) AS organization_admission,
           CASE WHEN u.admission_origin<>'none' THEN u.status::text END AS status,
           COALESCE(u.status='active' AND u.explicit_until<=statement_timestamp()+interval '24 hours',false) AS expiring
    FROM directory a CROSS JOIN platform
    LEFT JOIN registration_policies p ON p.app_id=a.id
    CROSS JOIN LATERAL (SELECT {mode} AS mode) admission
    LEFT JOIN effective_user_app_access u ON u.app_id=a.id AND u.user_id=$1
    LEFT JOIN user_portal_apps pref ON pref.user_id=u.user_id AND pref.app_id=u.app_id AND u.status='active'
    LEFT JOIN current_app_requests prev ON prev.user_id=$1 AND prev.app_id=a.id
    CROSS JOIN LATERAL (SELECT {resubmit_at} AS at) retry
), page AS MATERIALIZED (
    SELECT * FROM candidates WHERE {filter} ORDER BY {order} {filtered_limit}
), cards AS (
SELECT page.id, page.name, code, page.description, homepage_url, logo_url, organization_only,
       category, notice, notice_change, self_service_open, opens_immediately, domains,
       request_id, request_status, request_reason, request_intent, request_until, request_expiry, request_retry_at,
       favorite, CASE WHEN recent THEN last_opened_at END AS last_opened_at,
       page.require_mfa, organization_admission, page.status, expiring,
       {access} AS access, page.launch_client_id IS NOT NULL AS uses_client,
       CASE WHEN page.active THEN {has_space} ELSE false END AS has_space,
       cl.login_uri, sp.app_id IS NOT NULL AS remembered, sp.tenant_id AS default_tenant_id
FROM page
-- Projecting the entire grant in candidates forces PostgreSQL to check the
-- organization fallback for every match, even for explicit grants.
LEFT JOIN effective_user_app_access grant_row ON grant_row.user_id=$1 AND grant_row.app_id=page.id
LEFT JOIN oauth_clients cl ON cl.id=page.launch_client_id AND cl.app_id=page.id AND {client}
LEFT JOIN user_portal_spaces sp ON $2::uuid IS NOT NULL AND page.active AND sp.user_id=$1 AND sp.app_id=page.id
)
{projection}
ORDER BY {order}

-- REPEATABLE READ fixes row visibility, not statement_timestamp(). Evaluate all
-- time-dependent evidence here so an expiry cannot split a single verdict.
-- Include inactive sources for full reports. Derive the same live set as
-- access_group_sources from these rows instead of joining all three tables twice.
WITH group_terms AS (
    SELECT g.id, CASE WHEN $3 THEN g.name END AS name, g.status='active' AS enabled,
           NULLIF(LEAST(m.expires_at,b.expires_at),'infinity'::timestamptz) AS deadline,
           CASE WHEN $3 THEN NULLIF(m.expires_at,'infinity'::timestamptz) END AS member_until,
           CASE WHEN $3 THEN NULLIF(b.expires_at,'infinity'::timestamptz) END AS binding_until
    FROM access_group_members m
    JOIN access_group_apps b USING(group_id)
    JOIN access_groups g ON g.id=m.group_id
    WHERE m.user_id=$1 AND b.app_id=$2
), group_state AS (
    SELECT *, enabled AND (deadline IS NULL OR deadline>statement_timestamp()) AS live
    FROM group_terms
), sources AS (
    SELECT * FROM group_state WHERE $3 OR live
    ORDER BY live DESC, deadline, id LIMIT $4 OFFSET $5
)
SELECT statement_timestamp() AS checked_at, COALESCE(e.admission_origin,'none') AS origin,
       (e.status='active') IS TRUE AS grant_active, e.direct_source, e.direct_expires_at, e.explicit_until,
       (SELECT jsonb_build_object('groups', COALESCE(jsonb_agg(s ORDER BY s.live DESC,s.deadline,s.id),'[]'))
        FROM sources s) AS sources,
       prev.status AS personal_request,
       (prev.id IS NULL OR (({resubmit_at})<=statement_timestamp()) IS TRUE) AS resubmit,
       CASE WHEN $3 AND p.id IS NOT NULL AND NOT p.active THEN EXISTS ({super_admin}) ELSE false END AS admin_candidate,
       CASE WHEN $3 AND p.id IS NOT NULL AND t.kind='personal' AND NOT p.active
            THEN EXISTS ({first_login}) ELSE false END AS personal_candidate,
       t.id,t.kind,t.name,t.status,m.role,m.status AS membership,
       g.tenant_id IS NOT NULL AS granted,r.status AS request,
       p.id IS NOT NULL AS eligible,p.active IS TRUE AS active,p.candidate IS TRUE AS candidate
FROM (VALUES (1)) seed
LEFT JOIN effective_user_app_access e ON e.user_id=$1 AND e.app_id=$2
LEFT JOIN current_app_requests prev ON $3 AND prev.user_id=$1 AND prev.app_id=$2
LEFT JOIN tenants t ON $3 AND NOT $7 AND (
    (t.id=$6 AND (t.kind='organization' OR t.owner_user_id=$1))
    OR ($6::uuid IS NULL AND t.kind='personal' AND t.owner_user_id=$1)
)
LEFT JOIN tenant_members m ON m.tenant_id=t.id AND m.user_id=$1
LEFT JOIN tenant_app_grants g ON g.tenant_id=t.id AND g.app_id=$2
LEFT JOIN tenant_app_requests r ON r.tenant_id=t.id AND r.app_id=$2
LEFT JOIN ({admission}) p ON p.id=t.id

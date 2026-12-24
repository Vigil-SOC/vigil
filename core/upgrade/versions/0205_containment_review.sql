-- A containment carried out from now on with no end time gets ``review_at`` a week
-- later (#7015). The ones already in force with no end time get one too, between 7
-- and 30 days after this upgrade, oldest first and spread evenly, so months of old
-- items do not arrive at once. Data only; a row that has a ``review_at`` is skipped,
-- so running it again changes nothing.
WITH due AS (
    SELECT action_id,
           row_number() OVER (ORDER BY created_at, action_id) - 1 AS n,
           count(*) OVER () AS total
    FROM public.approval_actions
    WHERE status = 'executed'
      AND parameters->>'undoes' IS NULL
      AND parameters->>'until' IS NULL
      AND parameters->>'review_at' IS NULL
      AND COALESCE(execution_result->>'undone_by', '') = ''
      AND execution_result->>'state' IN (
          CASE action_type
              WHEN 'isolate_host' THEN 'contained'
              WHEN 'disable_user' THEN 'disabled'
              WHEN 'block_ip' THEN 'blocked'
              WHEN 'block_domain' THEN 'blocked'
              WHEN 'quarantine_file' THEN 'quarantined'
              WHEN 'block_agent' THEN 'blocked'
              WHEN 'slow_agent' THEN 'slowed'
              WHEN 'block_tool' THEN 'blocked'
              WHEN 'revoke_grant' THEN 'revoked'
          END,
          'requested')
      AND action_type IN ('isolate_host', 'disable_user', 'block_ip', 'block_domain',
                          'quarantine_file', 'block_agent', 'slow_agent', 'block_tool',
                          'revoke_grant')
)
UPDATE public.approval_actions a
SET parameters = jsonb_set(
        a.parameters,
        '{review_at}',
        to_jsonb(to_char(
            (now() AT TIME ZONE 'utc')
                + interval '7 days'
                + interval '23 days' * (due.n::numeric / GREATEST(due.total - 1, 1)),
            'YYYY-MM-DD"T"HH24:MI:SS"Z"')))
FROM due
WHERE a.action_id = due.action_id;

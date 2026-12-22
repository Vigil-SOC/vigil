-- How a run ended (#6503): its disposition, the word it asked for, and who stopped
-- it, one JSONB on the row so a list can read an ending without the ledger. Every key
-- is present only when known; null on a run that said none. No index: the read owns it.
ALTER TABLE public.workflow_runs
    ADD COLUMN IF NOT EXISTS ending JSONB;

-- Filled once, for finished investigate runs on cases still open, from the run's own
-- ledger: its terminal, its last review's guard, and the abort that stopped it. Why a
-- call was held is worded in TypeScript and is not reconstructed here, and no timeline
-- entry is written. A completed run whose ledger holds no terminal gets the word a
-- person must read it as: needs_review, asked unknown. A run that failed before it
-- started has no ledger and stays null.
WITH ledgered AS (
    SELECT r.run_id, r.status,
           CASE WHEN r.run_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                THEN CAST(r.run_id AS uuid) END AS ledger_id
    FROM public.workflow_runs r
    JOIN public.cases c ON c.case_id = r.trigger_context->>'case_id'
    WHERE r.trigger_context->>'run_kind' = 'investigate'
      AND r.finished_at IS NOT NULL
      AND r.ending IS NULL
      AND c.status <> 'closed'
), read AS (
    SELECT l.run_id, l.status,
           (SELECT e.payload FROM public.agent_events e
             WHERE e.run_id = l.ledger_id AND e.kind = 'terminal'
             ORDER BY e.seq DESC LIMIT 1) AS terminal,
           (SELECT e.payload->'guarded' FROM public.agent_events e
             WHERE e.run_id = l.ledger_id AND e.kind = 'review'
             ORDER BY e.seq DESC LIMIT 1) AS guarded,
           (SELECT d.actor FROM public.agent_directives d
             WHERE d.run_id = l.ledger_id AND d.kind = 'abort'
             ORDER BY d.created_at LIMIT 1) AS aborter
    FROM ledgered l
), said AS (
    SELECT run_id, status, terminal IS NOT NULL AS readable,
           jsonb_strip_nulls(jsonb_build_object(
               'disposition', NULLIF(btrim(terminal->>'disposition'), ''),
               'asked', CASE WHEN guarded->>'asked' IS DISTINCT FROM guarded->>'final'
                             THEN NULLIF(btrim(guarded->>'asked'), '') END,
               'stopped_by', CASE WHEN terminal->>'outcome' = 'aborted'
                                  THEN NULLIF(btrim(aborter), '') END
           )) AS ending
    FROM read
)
UPDATE public.workflow_runs r
SET ending = CASE WHEN NOT s.readable THEN
                      jsonb_build_object('disposition', 'needs_review', 'asked', 'unknown')
                  ELSE s.ending END
FROM said s
WHERE r.run_id = s.run_id
  AND ((NOT s.readable AND s.status = 'completed')
       OR (s.readable AND s.ending <> '{}'::jsonb));

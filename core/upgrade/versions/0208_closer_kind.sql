-- Who closed a case is one word everywhere (#7056). A Vigil workflow run's own id
-- goes on the closure row, because ``closed_by_text`` can be erased and chat's
-- claims carry a run id too. The kind itself is not a column: it is the channel
-- (cookie, agent, jira, and now chat, api_token, mcp and local) plus this id on
-- the agent channel.
ALTER TABLE public.case_closure_info
    ADD COLUMN IF NOT EXISTS closed_by_run_id character varying(80);

ALTER TABLE public.case_closure_info
    DROP CONSTRAINT IF EXISTS case_closure_info_close_channel_check;
ALTER TABLE public.case_closure_info
    ADD CONSTRAINT case_closure_info_close_channel_check
    CHECK (close_channel IN
        ('cookie', 'agent', 'jira', 'chat', 'api_token', 'mcp', 'local'));

-- A run's close kept its id as ``closed_by`` (and as ``closed_by_text``, if that
-- was not erased). Where either is the id of a run that exists, that is the run.
-- Anything else is left null and read as "agent channel, closer not recorded":
-- nothing is guessed. Stored channels are not rewritten.
UPDATE public.case_closure_info ci
SET closed_by_run_id = wr.run_id
FROM public.workflow_runs wr
WHERE ci.close_channel = 'agent'
  AND ci.closed_by_run_id IS NULL
  AND wr.run_id IN (ci.closed_by, ci.closed_by_text);

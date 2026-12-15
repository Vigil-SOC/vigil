-- Where delivery of a run's ending got to: 'pending' once the ending is written
-- to the row and the report, proposals and handoffs are still being filed,
-- 'done' once all of them are. NULL is a row delivered before this column, which
-- is never delivered again.
ALTER TABLE public.workflow_runs ADD COLUMN delivery text;

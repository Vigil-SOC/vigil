-- Proof Report (#5464). Two more trigger values on the same rows, and the
-- edition (7 or 30 days after Production Start) on the run row: a failed run
-- has no record, and "once" means a run row of that edition exists.
ALTER TABLE public.report_runs ADD COLUMN IF NOT EXISTS edition SMALLINT
    CONSTRAINT report_runs_edition_check CHECK (edition IN (7, 30));

ALTER TABLE public.report_runs DROP CONSTRAINT report_runs_trigger_check;
ALTER TABLE public.report_runs
    ADD CONSTRAINT report_runs_trigger_check
    CHECK (trigger IN (
        'readiness', 'fallback', 'on_demand', 'recurring',
        'production', 'production_on_demand', 'proof', 'proof_on_demand'
    ));

ALTER TABLE public.report_records DROP CONSTRAINT report_records_trigger_check;
ALTER TABLE public.report_records
    ADD CONSTRAINT report_records_trigger_check
    CHECK (trigger IN (
        'readiness', 'fallback', 'on_demand', 'recurring',
        'production', 'production_on_demand', 'proof', 'proof_on_demand'
    ));

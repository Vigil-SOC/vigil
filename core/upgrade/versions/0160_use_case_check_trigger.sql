-- Use case check (#6050). One more trigger value on the same rows. A check's
-- run row also says why it ended with no record (reason) and when it last
-- moved (progressed_at), so a second start can tell a running check from one
-- that stopped without a word.
ALTER TABLE public.report_runs ADD COLUMN IF NOT EXISTS reason TEXT;
ALTER TABLE public.report_runs ADD COLUMN IF NOT EXISTS progressed_at TIMESTAMP WITHOUT TIME ZONE;
-- The rows stay insert-only for vigil_app (0108) but for these two columns.
GRANT UPDATE (reason, progressed_at) ON TABLE public.report_runs TO vigil_app;

ALTER TABLE public.report_runs DROP CONSTRAINT report_runs_trigger_check;
ALTER TABLE public.report_runs
    ADD CONSTRAINT report_runs_trigger_check
    CHECK (trigger IN (
        'readiness', 'fallback', 'on_demand', 'recurring',
        'production', 'production_on_demand', 'proof', 'proof_on_demand',
        'use_case_check'
    ));

ALTER TABLE public.report_records DROP CONSTRAINT report_records_trigger_check;
ALTER TABLE public.report_records
    ADD CONSTRAINT report_records_trigger_check
    CHECK (trigger IN (
        'readiness', 'fallback', 'on_demand', 'recurring',
        'production', 'production_on_demand', 'proof', 'proof_on_demand',
        'use_case_check'
    ));

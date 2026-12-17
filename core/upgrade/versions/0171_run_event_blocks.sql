-- What Microsoft Defender's PsExec/WMI attack surface reduction rule recorded on a
-- compose run's T1047 hosts with no alert (#6452): the block and audit rows read
-- (audits are history only), and per WMI step whether the read ran and when, or
-- why not. Written by the Caught pass; NULL is a run never searched.
ALTER TABLE public.workflow_runs ADD COLUMN event_blocks jsonb;

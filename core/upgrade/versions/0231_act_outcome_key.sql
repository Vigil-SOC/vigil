-- One key for an act's tested result (#7677): a weakness retest's
-- parameters.weakness_outcome becomes parameters.outcome, the key a
-- contain_workload's test writes. A row that already has outcome keeps it.
UPDATE public.approval_actions
SET parameters = CASE
        WHEN parameters ? 'outcome' THEN parameters - 'weakness_outcome'
        ELSE (parameters - 'weakness_outcome')
             || jsonb_build_object('outcome', parameters -> 'weakness_outcome')
    END
WHERE parameters ? 'weakness_outcome';

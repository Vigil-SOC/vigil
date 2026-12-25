-- A close a Vigil run made and that was drawn for a person to check (``sampled_at``)
-- keeps the person's answer beside the draw: the stored outcome they concluded
-- with, who, and when. A reopen no longer clears the draw, and never the answer.
-- Null until a person's attack or no-attack conclusion gives one (#7057).
ALTER TABLE public.case_closure_info
    ADD COLUMN IF NOT EXISTS sample_answer character varying(32),
    ADD COLUMN IF NOT EXISTS sample_answered_by character varying(100),
    ADD COLUMN IF NOT EXISTS sample_answered_at timestamp without time zone;

-- Until now a draw was answered by the person's close that stood on the row. Keep
-- what that said, where it took a side; a duplicate or an undecided close does not
-- answer. Dated by that close, so the figures can tell these from later answers.
UPDATE public.case_closure_info
SET sample_answer = closure_category,
    sample_answered_by = closed_by,
    sample_answered_at = closed_at
WHERE sampled_at IS NOT NULL
  AND sample_answer IS NULL
  AND close_channel = 'cookie'
  AND closure_category IN ('attack_confirmed', 'attack_blocked', 'resolved',
                           'expected_activity', 'false_alarm', 'false_positive');

-- The time of this upgrade, stored once and never overwritten on a re-run. A
-- figure the new rules count and the old ones did not lowers a workflow only
-- when its own event is after this time.
INSERT INTO public.system_config (key, value, description, config_type)
VALUES (
    'autonomy.agreement_rules_from',
    to_jsonb(to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    'When agreement and sample figures began to keep an agent''s errors (#7057)',
    'autonomy'
)
ON CONFLICT (key) DO NOTHING;

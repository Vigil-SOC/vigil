-- ``closed_at`` now moves only when a case goes from open to closed. The time of
-- the conclusion that stands is its own column, and every close that determines
-- moves it. A closed case was concluded when it closed, so it starts equal.
ALTER TABLE public.case_closure_info
    ADD COLUMN IF NOT EXISTS concluded_at timestamp without time zone DEFAULT now();
UPDATE public.case_closure_info SET concluded_at = closed_at;
ALTER TABLE public.case_closure_info ALTER COLUMN concluded_at SET NOT NULL;

-- Memory dates a Verdict by ``concluded_at`` now, so a marker records the case
-- edit it last saw apart from that date. The date the marker held was the later of
-- the close and the last edit: that is the most any edit it saw can be.
ALTER TABLE public.episodic_distil_markers
    ADD COLUMN IF NOT EXISTS case_updated_at timestamp without time zone;
UPDATE public.episodic_distil_markers
SET case_updated_at = concluded_at AT TIME ZONE 'UTC'
WHERE investigation_kind = 'case' AND case_updated_at IS NULL;

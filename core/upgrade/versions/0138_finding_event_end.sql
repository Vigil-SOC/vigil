-- A Finding's stored end (entity_context.event_end_time, epoch ms) when it is a
-- JSON number (#5372). The window reads that feed the emulation join load a span
-- Finding that began before the window by it; the expression and predicate match
-- EVENT_END_MS and EVENT_END_IS_NUMBER in core/storage/models/finding.py.
CREATE INDEX IF NOT EXISTS idx_finding_event_end
    ON public.findings ((CASE WHEN jsonb_typeof(entity_context -> 'event_end_time') = 'number'
        THEN (entity_context ->> 'event_end_time')::numeric END))
    WHERE jsonb_typeof(entity_context -> 'event_end_time') = 'number';

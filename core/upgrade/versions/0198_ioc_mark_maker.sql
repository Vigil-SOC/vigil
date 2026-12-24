-- Who made a false-positive mark, how they signed in, and when (#6890); the
-- Case's own signal that a mark or clear reached its closed Verdict; and the
-- value of that signal the Case memory job last wrote from.
ALTER TABLE public.case_iocs
    ADD COLUMN marked_by character varying(100),
    ADD COLUMN marked_channel character varying(16),
    ADD COLUMN marked_at timestamp without time zone;
ALTER TABLE public.cases
    ADD COLUMN ioc_marks_at timestamp without time zone;
ALTER TABLE public.episodic_distil_markers
    ADD COLUMN ioc_marks_at timestamp without time zone;

-- A mark made before this has no recorded channel, which reads as agent trust.
-- Its maker and time come from the trail's newest entry for the row, where there
-- is one; otherwise the time is the row's last change and the maker is unknown
-- (so is an unbound caller, which the trail spells `agent`).
UPDATE public.case_iocs AS i
SET marked_at = COALESCE(t.occurred_at AT TIME ZONE 'UTC', i.updated_at),
    marked_by = NULLIF(left(t.actor_text, 100), 'agent')
FROM (SELECT ioc_id FROM public.case_iocs WHERE is_false_positive) AS m
LEFT JOIN LATERAL (
    SELECT a.occurred_at, a.actor_text
    FROM public.audit_trail AS a
    WHERE a.payload ->> 'action' = 'case.ioc.false_positive'
      AND a.payload -> 'ioc_ids' @> to_jsonb(m.ioc_id)
    ORDER BY a.seq DESC
    LIMIT 1
) AS t ON true
WHERE i.ioc_id = m.ioc_id;

-- Every closed Case that holds a mark and was closed as resolved, unable to
-- resolve or with no category is offered to the memory job once. A false-positive
-- or duplicate closure agrees with the mark, or has no Verdict, and stays as it is.
-- The Case's own last-updated time is left where it was.
UPDATE public.cases AS c
SET ioc_marks_at = now() AT TIME ZONE 'UTC',
    updated_at = c.updated_at
WHERE c.status = 'closed'
  AND EXISTS (
      SELECT 1 FROM public.case_iocs AS i
      WHERE i.case_id = c.case_id AND i.is_false_positive
  )
  AND COALESCE(
      NULLIF(btrim((SELECT ci.closure_category FROM public.case_closure_info AS ci
                    WHERE ci.case_id = c.case_id)), ''),
      'unspecified'
  ) IN ('resolved', 'unable_to_resolve', 'unspecified');

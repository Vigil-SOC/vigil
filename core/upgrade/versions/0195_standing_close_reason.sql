-- The reason of the close that stands (#6870). The text, who gave it as an id
-- (names are looked up when shown), and which of three things it is:
-- 'before' (closed before this change; text may be from an earlier close),
-- 'none' (closed with no reason), 'given'. Null while the case is open.
ALTER TABLE public.case_closure_info
    ADD COLUMN standing_reason text,
    ADD COLUMN standing_reason_by character varying(100),
    ADD COLUMN standing_reason_state character varying(16);

-- A case that is closed now keeps the text the case page picked until now,
-- by the same order, without the recommendations block close_case appends (a
-- block is its heading line, the date, and lines up to the next blank line).
-- A case open at the upgrade keeps none: a reopen cleared it.
UPDATE public.case_closure_info AS ci
SET standing_reason_state = 'before',
    standing_reason = coalesce(
        nullif(btrim(ci.false_positive_reason, E' \t\r\n'), ''),
        nullif(btrim(ci.root_cause, E' \t\r\n'), ''),
        nullif(btrim(ci.executive_summary, E' \t\r\n'), ''),
        nullif(btrim(regexp_replace(
            ci.closure_notes,
            E'(^|\n)Vigil recommendations\n[^\n]*(\n[^\n]+)*', '', 'g'
        ), E' \t\r\n'), '')
    )
FROM public.cases AS c
WHERE c.case_id = ci.case_id AND c.status = 'closed';

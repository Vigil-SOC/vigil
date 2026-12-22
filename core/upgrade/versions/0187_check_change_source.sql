-- What a Sees result named, kept on its change row (#6775): the data source it
-- searched and the required fields no event held. The rule-health bell reads a
-- flag's cause from these when listed. Rows from before stay NULL (no backfill);
-- other checks write NULL. The table stays append-only: grants are unchanged.
ALTER TABLE public.detection_rule_check_changes
    ADD COLUMN IF NOT EXISTS data_source text,
    ADD COLUMN IF NOT EXISTS missing_fields jsonb;

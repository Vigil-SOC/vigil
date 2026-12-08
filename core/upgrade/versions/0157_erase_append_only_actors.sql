-- The only rewrite of the append-only detection records: an account's username
-- to 'erased-' || principal_id, which the function derives itself. vigil_app may
-- call it and still holds no UPDATE on these columns. The account must still
-- carry the old username: erasure renames the records before the account.

CREATE OR REPLACE FUNCTION public.detection_proposal_events_append_only()
    RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    -- Erasure's rewrite only: just the actor changed, to the erased form that
    -- erase_append_only_actors set for this transaction.
    IF TG_OP = 'UPDATE'
       AND NEW.actor LIKE 'erased-%'
       AND NEW.actor = current_setting('vigil.erasing_actor', true)
       AND to_jsonb(NEW) - 'actor' = to_jsonb(OLD) - 'actor' THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'detection_proposal_events is append-only: % refused', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE FUNCTION public.erase_append_only_actors(principal text, old_username text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  erased text := 'erased-' || principal;
BEGIN
  IF coalesce(principal, '') = '' OR coalesce(old_username, '') = ''
     OR old_username = erased THEN
    RAISE EXCEPTION 'erasure rewrite needs a principal and its username'
      USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM public.users AS u
  WHERE u.principal_id = principal
    AND u.username = old_username;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'erasure rewrite refused: not that account''s username'
      USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('vigil.erasing_actor', erased, true);
  UPDATE public.detection_proposal_events SET actor = erased WHERE actor = old_username;
  PERFORM set_config('vigil.erasing_actor', '', true);
  UPDATE public.detection_rule_stages SET actor = erased WHERE actor = old_username;
  UPDATE public.detection_rule_exceptions SET created_by = erased
  WHERE created_by = old_username;
END;
$$;

REVOKE ALL ON FUNCTION public.erase_append_only_actors(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.erase_append_only_actors(text, text) TO vigil_app;

-- A run's record holds one ending, whoever writes it. A trigger, not a unique
-- index: it checks the insert and never the rows already there, so a record
-- written with two terminals before this still upgrades, and is read by its
-- first. Terminals and the opening insert take the lock repository.ts takes
-- for a run, so a racing pair queue and the second sees the first. It fires
-- after agent_events_assign_hashes (by name); a refusal rolls the row back
-- whole. SQLSTATE VR001 is its own, so a writer tells it from the
-- unique-violation a seq collision raises.
CREATE FUNCTION public.agent_events_one_terminal() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'public'
    AS $$
BEGIN
  IF NEW.kind NOT IN ('terminal', 'run') THEN
    RETURN NEW;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext(NEW.run_id::text)::bigint);
  IF EXISTS (SELECT 1 FROM agent_events
              WHERE run_id = NEW.run_id AND kind = 'terminal') THEN
    RAISE EXCEPTION 'run % has already ended: a % event is refused', NEW.run_id, NEW.kind
      USING ERRCODE = 'VR001';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER agent_events_one_terminal BEFORE INSERT ON public.agent_events
    FOR EACH ROW EXECUTE FUNCTION public.agent_events_one_terminal();

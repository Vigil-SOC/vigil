-- A run that ends takes its open child runs with it (#6410). A child record's opening
-- event names its parent (payload.parent.run_id); a child parked on an approval is
-- resumed by nobody once the parent is over, so its record would stay open for good.
-- One rule for every writer, here: after any terminal lands, each record that names the
-- run as its parent and holds no terminal gets `abandoned`, cause `parent_ended`. The
-- child's terminal is itself a terminal insert, so this fires again for its own
-- children. Append only. AFTER, so the parent's terminal is already in; the child rows
-- still pass agent_events_assign_hashes and agent_events_one_terminal, which fire
-- before them. The child's lock is taken here, ahead of the check, so a child ending
-- itself at the same moment is seen and left alone rather than refused (VR001) and
-- taking the parent's ending down with it.
CREATE FUNCTION public.agent_events_end_children() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'public'
    AS $$
DECLARE
  child record;
BEGIN
  FOR child IN
    SELECT run_id, run_kind, schema_version FROM agent_events
     WHERE kind = 'run' AND (payload->'parent'->>'run_id') = NEW.run_id::text
  LOOP
    PERFORM pg_advisory_xact_lock(hashtext(child.run_id::text)::bigint);
    IF NOT EXISTS (SELECT 1 FROM agent_events
                    WHERE run_id = child.run_id AND kind = 'terminal') THEN
      INSERT INTO agent_events (run_id, run_kind, seq, kind, payload, schema_version)
      VALUES (child.run_id, child.run_kind,
              (SELECT max(seq) FROM agent_events WHERE run_id = child.run_id) + 1,
              'terminal',
              jsonb_build_object('outcome', 'abandoned', 'stop_cause', 'parent_ended',
                                 'reason', 'its parent run ' || NEW.run_id || ' ended'),
              child.schema_version);
    END IF;
  END LOOP;
  RETURN NULL;
END;
$$;

CREATE TRIGGER agent_events_end_children AFTER INSERT ON public.agent_events
    FOR EACH ROW WHEN (NEW.kind = 'terminal')
    EXECUTE FUNCTION public.agent_events_end_children();

-- The lookup above runs for every terminal; this serves it by the parent's id. Partial,
-- so the rest of the ledger is not indexed for it.
CREATE INDEX IF NOT EXISTS idx_agent_events_parent
    ON public.agent_events (((payload->'parent'->>'run_id'))) WHERE kind = 'run';

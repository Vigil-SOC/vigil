-- A request shape a gateway route refused, learned by the agent (#6333): one row per
-- route (wire_model) and kind (forced_tool, answer_tools, output_cap), holding the rung
-- stepped down to and its evidence. A worker writes a step-down at once and re-reads the
-- table each minute; a success on the rung above deletes the row. first_seen, last_seen
-- and count are the whole record: there is no history.
CREATE TABLE public.agent_route_step_downs (
    wire_model text NOT NULL,
    kind text NOT NULL,
    shape text NOT NULL,
    -- The status the rung above was refused with.
    status integer NOT NULL,
    -- The last worker to see it, as hostname:pid.
    worker text NOT NULL,
    first_seen timestamp with time zone NOT NULL DEFAULT now(),
    last_seen timestamp with time zone NOT NULL DEFAULT now(),
    -- Refusals seen across every worker.
    count integer NOT NULL DEFAULT 1,
    CONSTRAINT agent_route_step_downs_pkey PRIMARY KEY (wire_model, kind)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.agent_route_step_downs TO vigil_agent;

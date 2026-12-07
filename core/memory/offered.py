"""Which memory a read is offered, as SQL fragments (#4358, #4717).

Its own module, importing nothing, so a writer that reads memory as recall
does (the hunt Distil's undeclared-agent step) can share the rule without
importing ``core.memory.recall`` and everything that reaches.
"""

# Restricted cases (#4358): an entry keyed to a case that names any reader is
# offered only to a read on that same case (``:own_case``). Not the read rule:
# a built-in reader is no exception, and memory not keyed to a case is unaffected.
# A hunt's entries follow the case its run was on (#4717): Distil marker ->
# origin run -> trigger_context.case_id, the join gaps._unreadable_runs uses.
# Applied to the total too, so the dropped count says nothing about such entries.
_RESTRICTED_CASE = """(coalesce(cardinality(rc.reader_principal_ids), 0) > 0
               OR coalesce(cardinality(rc.reader_team_ids), 0) > 0)"""
_OFFERED = f"""NOT ({{alias}}.investigation_kind = 'case'
    AND {{alias}}.investigation_id IS DISTINCT FROM CAST(:own_case AS text)
    AND EXISTS (
        SELECT 1 FROM cases AS rc
        WHERE rc.case_id = {{alias}}.investigation_id
          AND {_RESTRICTED_CASE}))
    AND NOT ({{alias}}.investigation_kind = 'hunt'
    AND EXISTS (
        SELECT 1 FROM episodic_distil_markers AS hm
        JOIN workflow_runs AS hr ON hr.run_id = CAST(hm.origin_run_id AS text)
        JOIN cases AS rc ON rc.case_id = hr.trigger_context->>'case_id'
        WHERE hm.investigation_kind = 'hunt'
          AND hm.investigation_id = {{alias}}.investigation_id
          AND rc.case_id IS DISTINCT FROM CAST(:own_case AS text)
          AND {_RESTRICTED_CASE}))"""

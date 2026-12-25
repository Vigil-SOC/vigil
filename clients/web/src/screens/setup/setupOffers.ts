import { useAuth } from '../../contexts/AuthContext'

/** What setup offers this person: each control on every route it calls (epic #6852, decision 5). */
export function useSetupOffers() {
  const { can, hasPermission } = useAuth()
  // a source is saved, then its server switched on: both, and the reads the save merges into
  const connect =
    can('get /api/config/integrations') &&
    can('post /api/config/integrations') &&
    can('get /api/mcp/servers') &&
    can('put /api/mcp/servers/{server_name}/enabled')
  const upload = can('post /api/ingest/upload')
  const history = can('post /api/ingest/history/connected')
  const demo = can('get /api/config/demo-mode') && can('post /api/config/demo-mode')
  // the example card reads its status before it offers a load
  const example = can('get /api/ingest/sample-alerts') && can('post /api/ingest/sample-alerts')
  // the Bifrost proxy checks platform.write inside the route (services/api/routers/bifrost_config.py,
  // _require_settings_admin), where the route table can't see it
  const ai = can('get /api/llm/providers') && hasPermission('platform.write')
  const workflows = can('get /api/workflows') && can('put /api/workflows/{workflow_id}/enabled')
  // every orchestrator save reads the config first, then writes the whole of it
  const orchestrator = can('get /api/config/orchestrator') && can('post /api/config/orchestrator')
  // put /api/autonomy checks by value inside the route (core/api/v1/autonomy_router.py, write_ceiling):
  // lowering needs ai_autonomy.stop, raising ai_autonomy.write; the table lists only ai_autonomy.read
  const autonomy = can('put /api/autonomy')
  const lower = autonomy && hasPermission('ai_autonomy.stop')
  const raise = autonomy && hasPermission('ai_autonomy.write')
  const steps = {
    checks: true,
    data: connect || upload || demo || example,
    ai,
    workflows: workflows || orchestrator || lower || raise,
    limits: orchestrator,
    done: true,
  }
  return {
    connect,
    upload,
    history,
    demo,
    example,
    ai,
    workflows,
    orchestrator,
    lower,
    raise,
    steps,
    // progress is shared with the install only for a person who may write it
    progress: can('put /api/config/setup-state'),
    // no step that changes anything: the wizard has nothing to offer
    none: !(steps.data || steps.ai || steps.workflows || steps.limits),
  }
}

export type SetupOffers = ReturnType<typeof useSetupOffers>

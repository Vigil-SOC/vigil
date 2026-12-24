import { useEffect, useState } from 'react'
import { aiConfigApi, autonomyApi, configApi, llmProviderApi, workflowApi } from '../../services/api'
import { anyActs } from '../../shared/autonomy'
import { getAllIntegrations, loadDefinitions } from '../../config/integrations'
import { matchesProfile, type InvestigationProfiles } from '../settings/useSettings'
import { refusalOf } from '../../shared/decisionOffer'

export type SummaryTarget = 'data' | 'ai' | 'workflows' | 'limits'

type Cell = { phase: 'loading' } | { phase: 'ready'; text: string } | { phase: 'error' | 'refused' }

const ROWS: { key: string; label: string; target: SummaryTarget }[] = [
  { key: 'data', label: 'Data', target: 'data' },
  { key: 'ai', label: 'AI', target: 'ai' },
  { key: 'workflows', label: 'Workflows', target: 'workflows' },
  { key: 'autonomy', label: 'On their own', target: 'workflows' },
  { key: 'limits', label: 'Limits', target: 'limits' },
]

/** Each row reads its own API, so one failing leaves the others standing. */
export default function SummaryStep({
  offered,
  onChange,
}: {
  /** the steps this person can use: Change goes only to those */
  offered: Record<SummaryTarget, boolean>
  onChange: (target: SummaryTarget) => void
}) {
  const [cells, setCells] = useState<Record<string, Cell>>({})

  useEffect(() => {
    let live = true
    const orchestrator = configApi.getOrchestrator()
    const read = (key: string, load: () => Promise<string>) => {
      load()
        .then((text) => live && setCells((prev) => ({ ...prev, [key]: { phase: 'ready', text } })))
        .catch(
          (e) =>
            live &&
            setCells((prev) => ({ ...prev, [key]: { phase: refusalOf(e) === 'permission' ? 'refused' : 'error' } })),
        )
    }

    read('data', async () => {
      const [{ data }] = await Promise.all([configApi.getIntegrations(), loadDefinitions()])
      const ids = (data?.enabled_integrations ?? []) as string[]
      // catalog names, falling back to the id for one the catalog does not know
      const catalog = new Map(getAllIntegrations().map((i) => [i.id, i.name]))
      return ids.length ? ids.map((id) => catalog.get(id) ?? id).join(', ') : 'Nothing connected yet'
    })
    read('ai', async () => {
      // Mirrors ModelRegistry.resolve_model_for_component('chat_default'). A failed
      // config read falls back to the provider rows rather than failing the row.
      const [list, config] = await Promise.all([
        llmProviderApi.list(),
        // a refused read is said, not filled in from the provider rows
        aiConfigApi.getConfig().catch((e) => (refusalOf(e) === 'permission' ? Promise.reject(e) : null)),
      ])
      const providers = list.data ?? []
      const assigned = config?.data?.assignments?.chat_default
      if (assigned) {
        const name = providers.find((p) => p.provider_id === assigned.provider_id)?.name
        return `${name ?? assigned.provider_id} · ${assigned.model_id}`
      }
      const active = providers.filter((p) => p.is_active)
      const provider = active.find((p) => p.is_default) ?? active[0]
      if (!provider) return 'No provider'
      return provider.default_model ? `${provider.name} · ${provider.default_model}` : provider.name
    })
    read('workflows', async () => {
      const [list, orch] = await Promise.all([workflowApi.listAll(), orchestrator])
      const workflows = (list.data?.workflows ?? []) as { enabled?: boolean }[]
      const on = workflows.filter((w) => w.enabled !== false).length
      const auto = orch.data?.enabled
        ? 'investigates new alerts automatically'
        : 'starts only when asked'
      return `${on} of ${workflows.length} on · ${auto}`
    })
    read('autonomy', async () => {
      const { data } = await autonomyApi.get()
      // the header chip's rule: either act flag, or any workflow, means Act
      if (!anyActs(data)) return 'Assist · asks before changes'
      return data.act_irreversible
        ? 'Act · reversible and irreversible changes on its own'
        : 'Act · reversible changes on its own'
    })
    read('limits', async () => {
      const { data } = await orchestrator
      const profiles = (data?.profiles ?? {}) as InvestigationProfiles
      const match = Object.values(profiles).find((p) => matchesProfile(data, p.values))
      return match?.label ?? 'Custom'
    })

    return () => {
      live = false
    }
  }, [])

  return (
    <div>
      {ROWS.map(({ key, label, target }, i) => {
        const cell = cells[key] ?? { phase: 'loading' }
        return (
          <div
            key={key}
            className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5 text-sm"
            style={i ? { borderTop: '1px solid var(--line-soft)' } : undefined}
          >
            <span className="w-full sm:w-24 shrink-0 text-xs font-semibold text-tx-2">{label}</span>
            <span
              className={`flex-1 min-w-0 break-words ${cell.phase === 'error' ? 'text-high' : cell.phase === 'ready' ? 'text-tx' : 'text-tx-3'}`}
            >
              {cell.phase === 'ready'
                ? cell.text
                : cell.phase === 'error'
                  ? 'Could not read this.'
                  : cell.phase === 'refused'
                    ? 'Not shown: your role can’t read this.'
                    : 'Loading…'}
            </span>
            {offered[target] && (
              <button
                type="button"
                className="btn shrink-0"
                aria-label={`Change ${label}`}
                onClick={() => onChange(target)}
              >
                Change
              </button>
            )}
          </div>
        )
      })}
    </div>
  )
}

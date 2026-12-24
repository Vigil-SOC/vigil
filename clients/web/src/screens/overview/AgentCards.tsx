import { Link } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { LevelBadge } from '../../shared/LevelBadge'
import { stopCauseOf } from '../../shared/stopCause'
import type { ConsoleScreenProps } from '../../shared/types'
import type { OverviewAgent, OverviewPayload } from '../../services/api'
import { useOpensScreen } from '../../shell/consoleNav'

const CONNECT_DATA = '/settings?section=data'

const pct = (n: number) => Math.round(n * 100)

function fmtRate(rate: number | null): string {
  if (rate === null) return '—'
  return `${(rate * 100).toFixed(1)}%`
}

// One agent run alone has no workflow to open, so its card opens the agent
const AGENT_RUN = 'agent-run-'
const agentHref = (id: string) => id.startsWith(AGENT_RUN)
  ? `/workflows?tab=agents&agent=${encodeURIComponent(id.slice(AGENT_RUN.length))}`
  : `/workflows?workflow=${encodeURIComponent(id)}`

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** The secondary lines under the level: platform faults left out, stopped-short runs counted, agreement. */
function AgentNotes({ agent }: { agent: OverviewAgent }) {
  const faults = agent.platform_faults.map((f) => ({ ...f, read: stopCauseOf(f.cause) }))
  const faultCount = faults.reduce((n, f) => n + f.count, 0)
  const { budget, no_data: noData } = agent.stopped_short
  const short = budget + noData
  const ag = agent.agreement
  return (
    <>
      {faultCount > 0 && (
        <span
          className="ov-agent-note"
          title={`Left out of completion as platform faults, last 30 days:\n${faults
            .map((f) => `${f.count} ${f.read?.badge ?? f.cause}: ${f.read?.sentence ?? ''}`)
            .join('\n')}`}
        >
          {plural(faultCount, 'platform fault')}: {faults.map((f) => f.read?.badge ?? f.cause).join(', ')}
        </span>
      )}
      {short > 0 && (
        <span
          className="ov-agent-note"
          title={`Counted against completion, last 30 days: ${plural(budget, 'run')} stopped at its budget, ${plural(noData, 'run')} answered without its data.`}
        >
          {short} stopped short:{' '}
          {[budget > 0 && `${budget} budget`, noData > 0 && `${noData} no data`].filter(Boolean).join(', ')}
        </span>
      )}
      {ag && (
        <span
          className="ov-agent-note"
          title={`The agent's verdict matched a person's closure ${ag.agreed} of ${ag.agreed + ag.disagreed} times, closures in the last 30 days.`}
        >
          Agrees with people {fmtRate(ag.rate)} ({ag.agreed} of {ag.agreed + ag.disagreed})
        </span>
      )}
    </>
  )
}

/** The name links to the workflow on Agents & workflows; the link covers the card. */
function AgentCard({ agent }: { agent: OverviewAgent }) {
  const doing = agent.current_step ? `${agent.running} running · ${agent.current_step}` : `${agent.running} running`
  const measured = agent.sample_size > 0 && agent.level !== null
  return (
    <div role="listitem" className={`ov-agent${agent.level === 'fair' || agent.level === 'poor' ? ` ${agent.level}` : ''}`}>
      <b title={agent.name}>
        <Link className="ov-agent-open" to={agentHref(agent.workflow_id)}>{agent.name}</Link>
      </b>
      <span className="ov-agent-doing" title={doing}>{doing}</span>
      <div className="ov-agent-rate">
        {measured ? (
          <>
            <LevelBadge level={agent.level} variant="pill" />
            <span title={`Completion: ${fmtRate(agent.rate)} of ${agent.sample_size} runs completed, last 30 days`}>{fmtRate(agent.rate)}</span>
          </>
        ) : (
          <span title="No finished runs counted in the last 30 days">—</span>
        )}
      </div>
      <AgentNotes agent={agent} />
    </div>
  )
}

/** "Agents running now": one card per workflow, with its level pill, 30-day completion, and agreement. */
export default function AgentCards({ data, go, autoOpsOff }: { data: OverviewPayload; autoOpsOff: boolean | null } & Pick<ConsoleScreenProps, 'go'>) {
  const agents = [...data.agents].sort((a, b) => b.running - a.running || a.name.localeCompare(b.name))
  const idle = agents.every((a) => a.running === 0 && a.sample_size === 0 && a.platform_faults.length === 0)
  const opens = useOpensScreen()
  return (
    <section className="ov-agents">
      <div className="ov-agents-h">
        <div>
          <div className="ov-agents-t">
            <h2>Agents running now</h2>
            <InfoTip
              align="start"
              label="About agents running now"
              source={`${data.running_source} ${data.step_source}`}
              calculation={data.rate_info}
            />
          </div>
          <p>
            Completion: Good means it completes {pct(data.good_at)}% or more of its runs; Fair {pct(data.fair_at)} to {pct(data.good_at)}%; Poor under{' '}
            {pct(data.fair_at)}%. Platform faults are left out; runs stopped short count against it.
          </p>
        </div>
        {opens('/workflows') && (
          <button type="button" className="ov-agents-link" onClick={() => go('workflows')}>
            Agents &amp; workflows →
          </button>
        )}
      </div>
      {idle ? (
        <div className="ov-agents-empty">
          <span className="ov-tile accent"><Icon name="bot" size={18} /></span>
          <div className="ov-txt">
            <b>{autoOpsOff ? 'No agents running: AutoOps is off' : 'No agents running yet'}</b>
            <span>
              {autoOpsOff
                ? 'Agents pick up alerts only while AutoOps is on.'
                : 'Agents pick up work on their own once alerts arrive from a connected source.'}
            </span>
          </div>
          {data.empty && <Link className="btn primary no-underline" to={CONNECT_DATA}>Connect data</Link>}
        </div>
      ) : (
        <div className="ov-agents-grid" role="list">
          {agents.map((a) => <AgentCard key={a.workflow_id} agent={a} />)}
        </div>
      )}
    </section>
  )
}

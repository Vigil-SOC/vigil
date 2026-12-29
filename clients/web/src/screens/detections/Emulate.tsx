import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { orchestratorApi } from '../../services/api'

/** The MITRE analyst's agent run; a skill it holds (attack-emulation unless named) states its goal. */
const EMULATE_WORKFLOW = 'agent-run-mitre_analyst'

/** "Emulate": queues the MITRE analyst with ``goal`` as its brief, opening no Case. The
 * agent picks the host from the listed ones, and its execute call waits in Approvals.
 * Hidden from anyone who can't queue a run (POST /orchestrator/investigations).
 * ``skill``, ``label`` and ``title`` name another skill and button (Evaluate this scope, a campaign). */
export default function Emulate({
  goal, className = 'de-link', skill = 'attack-emulation', label = 'Emulate', queued = 'Emulation queued',
  title = 'Run the MITRE analyst to emulate this on a listed host; its execute call waits for an approval', disabled = false,
}: { goal: string; className?: string; skill?: string; label?: string; queued?: string; title?: string; disabled?: boolean }) {
  const { can, refreshUser } = useAuth()
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ text: string; bad?: boolean } | null>(null)
  // Hidden unless the queue route is allowed; a refusal's line stays once said.
  if (!can('post /api/orchestrator/investigations') && !said) return null
  const go = () => {
    setBusy(true)
    orchestratorApi.investigate({ workflow_id: EMULATE_WORKFLOW, hypothesis: `${goal} Read the ${skill} skill.`, no_case: true })
      .then(() => setSaid({ text: queued }))
      .catch((e) => {
        if (refusalOf(e) !== 'permission') return setSaid({ text: errorText(e, 'The emulation was not queued.'), bad: true })
        void refreshUser()
        setSaid({ text: 'Your role can no longer start agent runs.', bad: true })
      })
      .finally(() => setBusy(false))
  }
  if (said) {
    return (
      <span className="de-emulate-said" role="status">
        {said.bad ? <span className="de-x-err">{said.text}</span> : <>{said.text} · its execute call waits in <Link state={{ backTo: 'Detection engineering' }} className="de-link" to="/home">Needs your attention</Link></>}
      </span>
    )
  }
  return (
    <button type="button" className={className} disabled={busy || disabled} title={title} onClick={go}>
      {busy ? 'Queuing…' : label}
    </button>
  )
}

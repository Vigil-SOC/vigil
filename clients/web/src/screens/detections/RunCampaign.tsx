import { useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { autonomyApi } from '../../services/api'
import { skillsApi, type ApiSkill } from '../../services/skillsApi'
import Emulate from './Emulate'

// A campaign is a skill whose name begins campaign-; only the console reads the prefix.
const CAMPAIGN = 'campaign-'
const rolesOf = (s?: ApiSkill) => (s?.metadata?.roles ?? '').split(/\s+/).filter(Boolean)

/** "Run a campaign": pick a campaign skill and a listed host for each of its roles, then
 * queue the MITRE analyst through Emulate with a brief naming each role's host. Hidden
 * unless the skills, the host list and the queue call are all allowed, and when no
 * campaign is loaded or no host is listed. */
export default function RunCampaign() {
  const { can } = useAuth()
  const allowed = can('get /api/skills') && can('get /api/autonomy/emulation') && can('post /api/orchestrator/investigations')
  const [campaigns, setCampaigns] = useState<ApiSkill[]>([])
  const [hosts, setHosts] = useState<string[]>([])
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [picked, setPicked] = useState<Record<string, string>>({})

  useEffect(() => {
    if (!allowed) return
    let live = true
    // Either read failing leaves the control hidden: there is nothing to start. Silent is
    // safe here: can() above already hid it from anyone these reads would refuse.
    Promise.all([skillsApi.list(), autonomyApi.emulation()])
      .then(([skills, emulation]) => {
        if (!live) return
        // A held skill is kept from agents: the run could not read the campaign.
        const found = skills.filter((s) => s.name.startsWith(CAMPAIGN) && !s.scan?.held)
        setCampaigns(found)
        setHosts(emulation.data.hosts)
        setName((n) => n || found[0]?.name || '')
      })
      .catch(() => {})
    return () => { live = false }
  }, [allowed])

  if (!allowed || !campaigns.length || !hosts.length) return null
  if (!open) {
    return <button type="button" className="btn ghost" onClick={() => setOpen(true)}>Run a campaign</button>
  }
  const skill = campaigns.find((c) => c.name === name)
  const roles = rolesOf(skill)
  const ready = roles.length > 0 && roles.every((r) => hosts.includes(picked[r] ?? ''))
  const goal = `Run the ${name} campaign with ${roles.map((r) => `${r} on ${picked[r]}`).join(' and ')}.`
  return (
    <div className="de-lay-campaign" role="group" aria-label="Run a campaign">
      <label className="de-lay-compare">
        <span className="x1-muted">Campaign</span>
        <select className="de-x-in" value={name} onChange={(e) => { setName(e.target.value); setPicked({}) }}>
          {campaigns.map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
        </select>
      </label>
      {roles.length === 0 && <span className="x1-muted">This campaign names no roles (metadata.roles).</span>}
      {roles.map((r) => (
        <label key={r} className="de-lay-compare">
          <span className="x1-muted">{r}</span>
          <select className="de-x-in" value={picked[r] ?? ''} onChange={(e) => setPicked({ ...picked, [r]: e.target.value })}>
            <option value="">Pick a listed host</option>
            {hosts.map((h) => <option key={h} value={h}>{h}</option>)}
          </select>
        </label>
      ))}
      <Emulate
        key={goal} className="btn" goal={goal} skill={name} label="Start campaign" queued="Campaign queued" disabled={!ready}
        title={ready ? 'Run the MITRE analyst through this campaign on the hosts named; each execute call waits for an approval' : 'Pick a listed host for every role'}
      />
      <button type="button" className="x1-link" onClick={() => setOpen(false)}>Cancel</button>
    </div>
  )
}

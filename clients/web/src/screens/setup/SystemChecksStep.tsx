import { useEffect, useState } from 'react'
import { Icon, type IconName } from '../../shared/icons'
import { configApi } from '../../services/api'
import { saveRouteOut } from '../../shared/routeOut'
import { errorText } from '../../shared/errorText'
import ChoiceCard from './ChoiceCard'
import { SettingsCard } from '../../shared/ui'
import type { CheckPhase } from './CheckMark'
import CheckTable from './CheckTable'
import type { SystemChecks } from './useSystemChecks'

export type { CheckPhase }

const NEEDS: { icon: IconName; title: string; sub: string }[] = [
  {
    icon: 'link',
    title: 'Access to one alert source',
    sub: 'A SIEM, EDR or identity tool, or a file export to upload',
  },
  {
    icon: 'bot',
    title: 'A local model, or an AI provider key',
    sub: 'An Ollama server for fully local use; or Anthropic, OpenAI or your cloud',
  },
  { icon: 'clock', title: 'About 15 minutes', sub: 'Nothing runs on its own until you finish' },
]

type Props = Pick<SystemChecks, 'checks' | 'warnings' | 'rerun'>

export default function SystemChecksStep({ checks, warnings, rerun }: Props) {
  return (
    <>
      <SettingsCard
        title="System checks"
        desc="Vigil checked this server before you start."
        actions={
          <button className="btn ghost" onClick={rerun}>
            <Icon name="refresh" size={14} /> Check again
          </button>
        }
      >
        <CheckTable
          rows={checks}
          label="System checks"
          summary={
            warnings
              ? {
                  tone: 'fair',
                  text: `${warnings} ${warnings === 1 ? 'warning' : 'warnings'}. You can continue; fix them before you rely on alerts.`,
                }
              : undefined
          }
        />
      </SettingsCard>
      <RouteOutCard />
      <SettingsCard title="What you'll need">
        <ul className="su-needs">
          {NEEDS.map((need) => (
            <li key={need.title}>
              <span className="su-needs-icon">
                <Icon name={need.icon} size={16} />
              </span>
              <span>
                <span className="su-needs-t">{need.title}</span>
                <span className="su-needs-s">{need.sub}</span>
              </span>
            </li>
          ))}
        </ul>
      </SettingsCard>
    </>
  )
}

/** "Does this site reach the internet?" An answer, not a probe: Vigil never checks. */
function RouteOutCard() {
  // null until read; a refused read hides the card
  const [routeOut, setRouteOut] = useState<boolean | null>(null)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    configApi
      .getRouteOut()
      .then((res) => live && setRouteOut(res.data.route_out))
      .catch(() => live && setRouteOut(null))
    return () => {
      live = false
    }
  }, [])
  if (routeOut === null) return null
  const pick = async (next: boolean) => {
    if (next === routeOut || saving) return
    setSaving(true)
    setErr(null)
    try {
      setRouteOut((await saveRouteOut(next)).route_out)
    } catch (e) {
      setErr(errorText(e, 'Not saved.'))
    } finally {
      setSaving(false)
    }
  }
  return (
    <SettingsCard
      title="Does this site reach the internet?"
      desc="With no route out, setup and Home leave out what needs one. You can change this later in Settings › General."
    >
      <div role="group" aria-label="Does this site reach the internet?" className="su-choices two">
        <ChoiceCard title="Yes" selected={routeOut} disabled={saving} onSelect={() => void pick(true)} />
        <ChoiceCard title="No, it has no route out" selected={!routeOut} disabled={saving} onSelect={() => void pick(false)} />
      </div>
      {err && <p className="su-note err">{err}</p>}
    </SettingsCard>
  )
}

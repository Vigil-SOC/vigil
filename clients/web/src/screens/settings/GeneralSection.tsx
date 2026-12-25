import { useEffect, useState } from 'react'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, SettingsCard, ToggleRow } from '../../shared/ui'
import { casesApi, configApi, findingsApi, orchestratorApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { saveRouteOut } from '../../shared/routeOut'
import { utcDayClock } from '../../shared/utc'
import { stepUpDetailOf } from '../../services/stepUp'
import { notificationService } from '../../services/notifications'
import { useAuth } from '../../contexts/AuthContext'
import { useGeneralSettings } from './useSettings'
import { notifyCasesChanged } from '../cases/useCases'
import { AccessNote, CHANGES_PLATFORM, useWriteFailure } from './access'
import type { SectionProps } from './types'

type ClearAction = 'findings' | 'investigations' | 'cases' | 'workspace'

export default function GeneralSection({ notify }: SectionProps) {
  const { config, setConfig, phase, error, refused, reload, save } = useGeneralSettings()
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canSave = can('post /api/config/general')
  // Each button matches the route it calls; Clear Workspace Data calls all three.
  const canClearFindings = can('delete /api/findings/all')
  const canClearInvestigations = can('post /api/orchestrator/investigations/purge')
  const canClearCases = can('delete /api/cases/all')
  const canClearWorkspace = canClearFindings && canClearInvestigations && canClearCases

  const [saving, setSaving] = useState(false)
  // a save refused for a missing permission: the switches read as values, and say they weren't saved
  const [lost, setLost] = useState(false)
  const [clearAction, setClearAction] = useState<ClearAction | null>(null)
  const [clearing, setClearing] = useState(false)

  if (phase === 'loading') {
    return <div className="text-sm text-tx-3 py-16 text-center">Loading general settings…</div>
  }
  if (phase === 'error' && refused) {
    return <div className="text-sm text-tx-3 py-16 text-center">General settings not shown: your role can’t read them.</div>
  }
  if (phase === 'error') {
    return (
      <div className="py-16 text-center flex flex-col items-center gap-2.5">
        <span className="text-sm text-tx-3">Couldn’t load general settings: {error}</span>
        <button className="btn ghost" onClick={reload}>Retry</button>
      </div>
    )
  }

  const handleSave = async () => {
    setSaving(true)
    try {
      await save(config)
      notify('ok', 'General settings saved.')
    } catch (e) {
      // a missing permission re-reads the person, so Save goes and the switches show as set
      if (stepUpDetailOf(e)) return
      const failure = writeFailure(e, 'Your role can no longer change general settings. Your changes were not saved.', 'Failed to save general settings.')
      if (failure.refused) setLost(true)
      notify('err', failure.text)
    } finally {
      setSaving(false)
    }
  }

  const handleNotificationToggle = async (next: boolean) => {
    if (next) {
      const granted = await notificationService.requestPermission()
      if (!granted) {
        notify('err', 'Browser denied notification permission.')
        return
      }
    }
    // keep the shared service in sync so show()-gating takes effect immediately
    // (the findings poll that fires them starts on next load — see
    // useDesktopNotifications)
    notificationService.setEnabled(next)
    setConfig({ ...config, show_notifications: next })
  }

  const handleClear = async () => {
    if (!clearAction) return
    setClearing(true)
    try {
      if (clearAction === 'findings') {
        const res = await findingsApi.deleteAll()
        const data = res.data as { deleted?: number; deleted_count?: number }
        const count = data.deleted ?? data.deleted_count
        notify('ok', count != null ? `Cleared ${count} findings.` : 'All findings cleared.')
      } else if (clearAction === 'investigations') {
        const res = await orchestratorApi.purgeAll()
        const count = (res.data as { deleted?: number })?.deleted
        notify('ok', count != null ? `Cleared ${count} investigations.` : 'All investigations cleared.')
      } else if (clearAction === 'cases') {
        const res = await casesApi.deleteAll()
        notifyCasesChanged()
        const count = res.data.deleted
        const kept = res.data.restricted_kept ?? 0
        notify(
          'ok',
          (count != null ? `Cleared ${count} cases and case metrics.` : 'Cases and metrics cleared.') +
            (kept ? ` ${kept} restricted case${kept === 1 ? '' : 's'} kept.` : ''),
        )
      } else {
        const steps = [
          ['investigations', () => orchestratorApi.purgeAll()],
          ['cases', () => casesApi.deleteAll()],
          ['findings', () => findingsApi.deleteAll()],
        ] as const
        const cleared: string[] = []
        for (let i = 0; i < steps.length; i++) {
          const [label, clear] = steps[i]
          try {
            await clear()
            cleared.push(label)
            // the cases are gone even if a later step fails
            if (label === 'cases') notifyCasesChanged()
          } catch (e) {
            // Stop here: a refused or cancelled investigations step must not
            // go on to delete cases and findings. A missing permission re-reads the person.
            writeFailure(e, '', '')
            notify('err', workspaceClearFailed(cleared, steps.slice(i).map(([name]) => name)))
            setClearAction(null)
            return
          }
        }
        notify('ok', 'Workspace data cleared.')
      }
      setClearAction(null)
    } catch (e) {
      const failure = writeFailure(e, 'Your role can no longer clear this data.', 'Failed to clear data.')
      notify('err', failure.text)
      if (failure.refused) setClearAction(null)
    } finally {
      setClearing(false)
    }
  }

  return (
    <>
      <SettingsCard
        title="General"
        desc="Notification and secret storage preferences."
        actions={
          canSave && (
            <button className="btn primary" onClick={handleSave} disabled={saving}>
              <Icon name="check2" /> {saving ? 'Saving…' : 'Save'}
            </button>
          )
        }
      >
        {canSave ? (
          <>
            <ToggleRow
              label="Desktop notifications"
              hint="Browser notifications for new findings and case updates."
              checked={config.show_notifications}
              onChange={handleNotificationToggle}
            />
            <ToggleRow
              label="Use OS Keyring"
              hint="Store secrets in the operating system keyring when available."
              checked={config.enable_keyring}
              onChange={(v) => setConfig({ ...config, enable_keyring: v })}
            />
          </>
        ) : (
          <>
            <ValueRow label="Desktop notifications" hint="Browser notifications for new findings and case updates." on={config.show_notifications} />
            <ValueRow label="Use OS Keyring" hint="Store secrets in the operating system keyring when available." on={config.enable_keyring} />
            <AccessNote>{lost ? `These are the values you chose; they were not saved. ${CHANGES_PLATFORM}` : CHANGES_PLATFORM}</AccessNote>
          </>
        )}
      </SettingsCard>

      <RouteOutCard notify={notify} />

      <SettingsCard
        title="Data Management"
        desc="Clear generated findings, investigations, cases, and metrics while preserving configuration."
      >
        <div className="flex gap-2 flex-wrap">
          {canClearFindings && (
            <button className="btn danger" onClick={() => setClearAction('findings')} disabled={clearing}>
              <Icon name="trash" /> Clear Findings
            </button>
          )}
          {canClearInvestigations && (
            <button className="btn danger" onClick={() => setClearAction('investigations')} disabled={clearing}>
              <Icon name="trash" /> Clear Investigations
            </button>
          )}
          {canClearCases && (
            <button className="btn danger" onClick={() => setClearAction('cases')} disabled={clearing}>
              <Icon name="trash" /> Clear Cases &amp; Metrics
            </button>
          )}
          {canClearWorkspace && (
            <button className="btn danger" onClick={() => setClearAction('workspace')} disabled={clearing}>
              <Icon name="trash" /> Clear Workspace Data
            </button>
          )}
          {!canClearFindings && !canClearInvestigations && !canClearCases && (
            <span className="text-sm text-tx-3">
              Clearing data takes access to delete findings or cases, or to change platform settings.
            </span>
          )}
        </div>
      </SettingsCard>

      <ConfirmDialog
        open={clearAction != null}
        title={clearDialogTitle(clearAction)}
        body={clearDialogBody(clearAction)}
        confirmLabel="Yes, clear"
        busy={clearing}
        onConfirm={handleClear}
        onClose={() => setClearAction(null)}
      />
    </>
  )
}

/** Whether the site reaches the internet, and who said so when. Saved on change, apart from Save above. */
function RouteOutCard({ notify }: Pick<SectionProps, 'notify'>) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canChange = can('put /api/config/route-out')
  const [fact, setFact] = useState<Schema<'RouteOut'> | null>(null)
  const [saving, setSaving] = useState(false)
  useEffect(() => {
    let live = true
    configApi
      .getRouteOut()
      .then((res) => live && setFact(res.data))
      .catch(() => live && setFact(null))
    return () => {
      live = false
    }
  }, [])
  // a role that can't read it sees no row
  if (!fact) return null
  const label = 'This site reaches the internet'
  const when = utcDayClock(fact.updated_at)
  const hint = fact.updated_at
    ? `${fact.route_out ? 'Yes' : 'No, it has no route out'}. Set by ${fact.updated_by_name ?? 'a removed account'}${when ? ` on ${when} UTC` : ''}.`
    : 'Nobody has said otherwise, so Vigil assumes it does.'
  const change = async (next: boolean) => {
    setSaving(true)
    try {
      setFact(await saveRouteOut(next))
      notify('ok', next ? 'Saved: this site has a route out.' : 'Saved: this site has no route out.')
    } catch (e) {
      if (stepUpDetailOf(e)) return
      notify('err', writeFailure(e, 'Your role can no longer change this.', 'Failed to save.').text)
    } finally {
      setSaving(false)
    }
  }
  return (
    <SettingsCard title="Site" desc="With no route out, setup and Home stop offering what needs the internet, and the console says why.">
      {canChange ? (
        <ToggleRow label={label} hint={hint} checked={fact.route_out} onChange={change} disabled={saving} />
      ) : (
        <>
          <ValueRow label={label} hint={hint} on={fact.route_out} yes />
          <AccessNote>{CHANGES_PLATFORM}</AccessNote>
        </>
      )}
    </SettingsCard>
  )
}

/** A switch shown as its value, for a reader who can't change it. */
function ValueRow({ label, hint, on, yes }: { label: string; hint: string; on: boolean; yes?: boolean }) {
  return (
    <div className="toggle-row">
      <div className="toggle-row-text">
        <span className="toggle-row-label">{label}</span>
        <span className="toggle-row-hint">{hint}</span>
      </div>
      <span className="text-sm text-tx-2">{yes ? (on ? 'Yes' : 'No') : on ? 'On' : 'Off'}</span>
    </div>
  )
}

function joinAnd(items: string[]): string {
  if (items.length <= 1) return items[0] ?? ''
  if (items.length === 2) return `${items[0]} and ${items[1]}`
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`
}

function workspaceClearFailed(cleared: string[], notCleared: string[]): string {
  if (!cleared.length) return 'Nothing was cleared.'
  return `Cleared ${joinAnd(cleared)}, but ${joinAnd(notCleared)} were not.`
}

function clearDialogTitle(action: ClearAction | null): string {
  switch (action) {
    case 'findings':
      return 'Clear findings?'
    case 'investigations':
      return 'Clear investigations?'
    case 'cases':
      return 'Clear cases and metrics?'
    case 'workspace':
      return 'Clear workspace data?'
    default:
      return 'Clear data?'
  }
}

function clearDialogBody(action: ClearAction | null): string {
  switch (action) {
    case 'findings':
      return 'This will permanently delete all findings from the database. Cases and settings are not deleted.'
    case 'investigations':
      return 'This will kill running investigations and permanently delete investigation records, logs, and working directories.'
    case 'cases':
      return 'This will permanently delete all cases and case-derived metrics. Findings and settings are not deleted.'
    case 'workspace':
      return 'This will permanently delete generated findings, investigations, cases, and case-derived metrics. Users, providers, integrations, credentials, and settings are preserved.'
    default:
      return 'This action cannot be undone.'
  }
}

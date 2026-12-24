import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Icon } from './icons'
import { InfoTip } from './InfoTip'
import { fmtCost } from './cost'
import { useOrchestratorStatus } from './useOrchestratorStatus'
import type { ConsoleScreenProps } from './types'
import { approvalsApi, type OrchestratorStatus } from '../services/api'
import { pollWhileVisible } from './pollWhileVisible'

type GoSettings = ConsoleScreenProps['goSettings']

function LimitsLink({ goSettings }: { goSettings: GoSettings }) {
  return (
    <button type="button" className="btn primary" onClick={() => goSettings('autoinvestigate')}>
      Open Limits &amp; autonomy →
    </button>
  )
}

/** Said wherever work would otherwise look like it is moving: with AutoOps off, nothing picks alerts up. */
export function AutoOpsOffBanner({ goSettings }: { goSettings: GoSettings }) {
  return (
    <div className="autoops-off" role="status">
      <Icon name="alert" size={17} />
      <span>
        <b>AutoOps is off.</b> No agent investigates new alerts, and alerts that wait 4 hours expire without being investigated.
      </span>
      <LimitsLink goSettings={goSettings} />
    </div>
  )
}

function HourlyPauseBanner({ cost, goSettings }: { cost: OrchestratorStatus['cost']; goSettings: GoSettings }) {
  const spent = cost.hourly_cost_usd ?? 0
  const limit = cost.hourly_limit_usd ?? 0
  return (
    <div className="autoops-off poor" role="status">
      <Icon name="alert" size={17} />
      <span>
        <b>New agent launches are paused at the hourly cost limit.</b>{' '}
        {spent >= limit
          ? `${fmtCost(spent)} of ${fmtCost(limit)} spent in the last hour. Alerts that wait 4 hours in the queue expire without being investigated.`
          : 'Spend in the last hour could not be read, so it counts as over the limit. Alerts that wait 4 hours in the queue expire without being investigated.'}{' '}
        <InfoTip
          label="How the hourly cost limit is worked out"
          source="The recorded cost of each run, and the limit saved in Limits & autonomy."
          calculation="The sum over runs active in the last hour. A run waiting on a person stops counting an hour after it parked."
        />
      </span>
      <LimitsLink goSettings={goSettings} />
    </div>
  )
}

/** The Needs you count, from the read the shell's nav count shares; null until known or when the read fails. */
function useNeedsYouCount(): number | null {
  const [count, setCount] = useState<number | null>(null)
  useEffect(() => {
    let live = true
    const read = () =>
      approvalsApi
        .needsYou()
        .then((res) => live && setCount(res.data.count))
        .catch(() => live && setCount(null))
    read()
    const stop = pollWhileVisible(read, 20_000)
    return () => {
      live = false
      stop()
    }
  }, [])
  return count
}

function NeedsYouBanner({ count }: { count: number }) {
  return (
    <div className="autoops-off poor" role="status">
      <Icon name="clock" size={17} />
      <span>
        <b>{count} case{count === 1 ? '' : 's'} waiting on a person.</b> Each one is in Needs you.{' '}
        <InfoTip
          label="How cases waiting on a person are counted"
          source="Open cases waiting on a person — an alarm, a run that did not settle, or a held dismissal — plus pending approvals and hunts stopped at a limit, matched to their cases."
          calculation="Open cases in that set. A case counts once. The same number as Needs you on Cases and beside Cases in the menu."
        />
      </span>
      <Link className="btn primary no-underline" to="/cases?needs_you=1">Open Needs you →</Link>
    </div>
  )
}

/** No worker is running: runs wait, and nothing is failed for it. */
function NoWorkersBanner() {
  return (
    <div className="autoops-off poor" role="status">
      <Icon name="alert" size={17} />
      <span>
        <b>No agent worker is running.</b> Runs wait in the queue and start when a worker is back. Nothing is failed for the wait.{' '}
        <InfoTip
          label="How running workers are counted"
          source="Each agent worker marks itself present every 30 seconds, for 60 seconds."
          calculation="The number of workers present now. None means runs wait; it is not a failure of any run."
        />
      </span>
      <Link className="btn primary no-underline" to="/health">Open Health →</Link>
    </div>
  )
}

/** The record of runs cannot be read: no run changes status until it can. */
function RecordOutageNotice() {
  return (
    <div className="autoops-off poor" role="status">
      <Icon name="alert" size={17} />
      <span>
        <b>The record of runs cannot be read.</b> Run statuses shown here may be out of date, and no run is ended until it can be read again.
      </span>
      <Link className="btn primary no-underline" to="/health">Open Health →</Link>
    </div>
  )
}

/** The same notice for a screen that does not show the intake banners, such as a case. */
export function RecordOutageBanner() {
  const status = useOrchestratorStatus()
  return status?.record_unreadable ? <RecordOutageNotice /> : null
}

/** Every reason alerts are not moving, on one surface. A failed read claims nothing. */
export function IntakeBanners({ autoOpsOff, goSettings }: { autoOpsOff: boolean | null; goSettings: GoSettings }) {
  const status = useOrchestratorStatus()
  const needsYou = useNeedsYouCount()
  return (
    <>
      {autoOpsOff && <AutoOpsOffBanner goSettings={goSettings} />}
      {!autoOpsOff && status?.cost?.hourly_paused && <HourlyPauseBanner cost={status.cost} goSettings={goSettings} />}
      {status?.workers_running === 0 && <NoWorkersBanner />}
      {status?.record_unreadable && <RecordOutageNotice />}
      {needsYou !== null && needsYou > 0 && <NeedsYouBanner count={needsYou} />}
    </>
  )
}

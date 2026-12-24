import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import '../../../../../docs/design/console/tokens/tokens.css'
import '../../styles.css'
import '../../shell/shell.css'
import './setup.css'
import { useColorScheme } from '../../contexts/ColorSchemeContext'
import { Icon } from '../../shared/icons'
import { SettingsCard } from '../../shared/ui'
import { useSetupOffers, type SetupOffers } from './setupOffers'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { ToastProvider, useToast } from '../../shell/toast'
import ConfirmItHost from '../../shell/ConfirmItDialog'
import SetupProviderStep from './SetupProviderStep'
import DataSourceDialog from './DataSourceDialog'
import { configApi } from '../../services/api'
import { DEMO_ENV_NOTICE, turnOnDemoMode } from './demoMode'
import SystemChecksStep from './SystemChecksStep'
import WorkflowsStep from './WorkflowsStep'
import LimitsStep from './LimitsStep'
import SummaryStep, { type SummaryTarget } from './SummaryStep'
import { Rail, TopBar, type RailMark } from './SetupChrome'
import { useSystemChecks, type SystemChecks } from './useSystemChecks'
import {
  SETUP_STEP_COUNT,
  markSetupDismissed,
  mergeSetupProgress,
  readSetupProgress,
  writeSetupProgress,
  type SetupProgress,
} from './setupDismissed'

// the done page follows the five numbered steps and is never counted in "n of 5"
const STEPS = ['checks', 'data', 'ai', 'workflows', 'limits', 'done'] as const

type StepId = (typeof STEPS)[number]

const DONE = STEPS.length - 1

interface StepCopy {
  rail: string
  sub: string
  title: string
  desc: string
  /** the existing panel's own card; absent when the step renders its own cards */
  card?: { title: string; desc?: string }
}

const STEP_COPY: Record<StepId, StepCopy> = {
  checks: {
    rail: 'Before you start',
    sub: 'System checks',
    title: 'Welcome to Vigil',
    desc: 'Vigil investigates your security alerts with AI agents and asks you before it changes anything. Setup takes about 15 minutes, and your progress is saved if you leave.',
  },
  data: {
    rail: 'Connect your data',
    sub: 'At least one alert source',
    title: 'Connect your data',
    desc: 'Pick where your alerts live. Vigil reads alerts from it and asks before it changes anything there. You can add more sources later.',
  },
  ai: {
    rail: 'Choose where AI runs',
    sub: 'A model provider and key',
    title: 'Choose where AI runs',
    desc: 'Agents and chat need a language model. Pick where it runs. You can choose a different model for each agent later in Settings.',
  },
  workflows: {
    rail: 'Agents and workflows',
    sub: 'What runs, and what may act alone',
    title: 'Choose what Vigil does on its own',
    desc: 'Each workflow tests possible explanations for an alert and gathers evidence for and against each one. Below the workflows, choose whether Vigil may make changes that can be undone without asking.',
    card: {
      title: 'Workflows and autonomy',
      desc: 'Turn off any workflow you do not want. The first switch lets Vigil start them on new alerts.',
    },
  },
  limits: {
    rail: 'Limits',
    sub: 'Investigation limits and spend caps',
    title: 'Set investigation limits',
    desc: 'Limits cap what one investigation may cost, how long it runs and how many agents work at once, so a run cannot get away from you. You can change them later in Settings.',
    card: {
      title: 'Investigation limits',
      desc: 'A profile sets the default case limits and the hourly spend cap.',
    },
  },
  done: {
    rail: '',
    sub: '',
    title: 'Vigil is ready',
    desc: 'The console works from here. Reopen this pass from the account menu.',
    card: { title: 'Summary' },
  },
}

function stepPanel(
  id: StepId,
  checks: SystemChecks,
  offers: SetupOffers,
  onAdvance: () => void,
  onRoutable: () => void,
  onChange: (target: SummaryTarget) => void,
) {
  switch (id) {
    case 'checks':
      return <SystemChecksStep {...checks} />
    case 'data':
      return <DataSourceDialog offers={offers} onAdvance={onAdvance} />
    case 'ai':
      return <SetupProviderStep onRoutable={onRoutable} />
    case 'workflows':
      return <WorkflowsStep offers={offers} />
    case 'limits':
      return <LimitsStep />
    case 'done':
      return <SummaryStep offered={offers.steps} onChange={onChange} />
    default: {
      const _exhaustive: never = id
      return _exhaustive
    }
  }
}

const Shell = ({ children }: { children: React.ReactNode }) => {
  const { scheme } = useColorScheme()
  return (
    <div
      className={`soc-console su-root ${scheme === 'light' ? 'vg-light' : 'vg-dark'}`}
      data-theme={scheme}
    >
      <ToastProvider>
        {children}
        {/* setup's saves are privileged writes: api.ts asks here and retries once confirmed */}
        <ConfirmItHost />
      </ToastProvider>
    </div>
  )
}

const SetupWizard = () => {
  const navigate = useNavigate()
  const { notify } = useToast()
  const offers = useSetupOffers()
  const { refreshUser } = useAuth()
  const [progress, setProgress] = useState<SetupProgress>(readSetupProgress)
  const [picked, setIndex] = useState(progress.furthest - 1)
  const [demoBusy, setDemoBusy] = useState(false)
  const checks = useSystemChecks()
  // only the steps this person can use; numbers stay the install's, so progress means the same to everyone
  const usable = STEPS.map((_, i) => i).filter((i) => i !== DONE && offers.steps[STEPS[i]])
  // a step not offered opens the next one that is, else the last before it. The step on screen
  // stays when a role change takes it away, so its refusal is read before the person moves on.
  const onScreen = useRef<number | null>(null)
  const index =
    usable.includes(picked) || picked === DONE || picked === onScreen.current
      ? picked
      : (usable.find((i) => i > picked) ?? [...usable].reverse().find((i) => i < picked) ?? DONE)
  onScreen.current = index
  const numbered = usable.includes(index) || index === DONE ? usable : [...usable, index].sort((x, y) => x - y)
  const offered = [...numbered, DONE]
  const step = STEPS[index]
  const copy = STEP_COPY[step]
  const done = step === 'done'
  const position = numbered.indexOf(index)
  const next = offered.find((i) => i > index) ?? DONE
  const previous = [...offered].reverse().find((i) => i < index)
  const last = next === DONE
  const rail = numbered.map((i) => ({ index: i, title: STEP_COPY[STEPS[i]].rail, sub: STEP_COPY[STEPS[i]].sub }))

  const canWrite = offers.progress

  // pick up where another admin or browser left off; a lost read keeps this browser's copy
  useEffect(() => {
    let live = true
    configApi
      .getSetupState()
      .then(({ data }) => {
        if (!live) return
        setProgress((local) => {
          const merged = mergeSetupProgress(local, { furthest: data.furthest ?? 1, passed: data.passed ?? [] })
          writeSetupProgress(merged)
          if (merged.furthest > local.furthest) setIndex(merged.furthest - 1)
          return merged
        })
      })
      .catch(() => undefined)
    return () => {
      live = false
    }
  }, [])

  // Progress is best effort: this browser's copy is already saved. Finishing is not.
  const share = (update: { furthest?: number; passed?: number[] }) => {
    if (canWrite) configApi.putSetupState(update).catch(() => undefined)
  }

  const dismiss = () => {
    markSetupDismissed()
    navigate('/', { replace: true })
  }

  // Only the done step records setup as finished. A failed write stays on the page; someone who
  // may not record it goes on, and this browser remembers.
  const goToConsole = () => {
    if (!canWrite) return dismiss()
    configApi.putSetupState({ finished: true }).then(
      () => dismiss(),
      () => notify('err', 'Could not record that setup finished'),
    )
  }

  const save = (next: SetupProgress) => {
    writeSetupProgress(next)
    setProgress(next)
    share(next)
  }

  const advance = () => {
    const n = next
    const saved = {
      furthest: Math.max(progress.furthest, Math.min(n + 1, SETUP_STEP_COUNT)),
      passed: [...new Set([...progress.passed, index + 1])],
    }
    writeSetupProgress(saved)
    setProgress(saved)
    const moved = () => setIndex(n)
    if (!canWrite) {
      moved()
      return
    }
    const write = configApi.putSetupState(saved)
    // The done step's finish must not race this write: a late progress save
    // would replace the row from a copy that was not finished.
    if (!last) {
      write.catch(() => undefined)
      moved()
      return
    }
    write.then(moved, () => notify('err', 'Could not save setup progress'))
  }

  // step 3 counts as passed once any provider can route, however the person got there
  const markRoutable = () => {
    if (!progress.passed.includes(3)) save({ ...progress, passed: [...progress.passed, 3] })
  }

  // step 1's mark follows the latest run, never the stored tick: no tick while a run is in flight
  const railMark = (n: number): RailMark => {
    const continued = done || progress.passed.includes(n)
    if (!continued) return 'number'
    if (n !== 1) return 'tick'
    if (!checks.finished) return 'number'
    return checks.warnings ? 'warning' : 'tick'
  }

  const finishLater = () => {
    const next = { ...progress, furthest: Math.max(progress.furthest, index + 1) }
    writeSetupProgress(next)
    share(next)
    dismiss()
  }

  // epic decision 7, guard 20: a server-set DEMO_MODE=false cannot be overridden from here
  const lookAroundWithDemo = async () => {
    setDemoBusy(true)
    try {
      if ((await turnOnDemoMode()) === 'environment') notify('err', DEMO_ENV_NOTICE)
      else dismiss()
    } catch (e) {
      // a missing permission re-reads who this is, so the button goes
      if (refusalOf(e) === 'permission') {
        void refreshUser()
        notify('err', 'Your role can no longer turn demo data on')
      } else notify('err', 'Demo data could not be turned on')
    } finally {
      setDemoBusy(false)
    }
  }

  const panel = stepPanel(step, checks, offers, advance, markRoutable, (target) =>
    setIndex(STEPS.indexOf(target)),
  )

  if (offers.none) {
    return (
      <>
        <TopBar />
        <div className="su-body">
          <aside className="su-rail" aria-hidden="true" />
          <div className="su-main">
            <div className="su-scroll">
              <div className="su-col">
                <SettingsCard title="Setup" desc="Access needed">
                  <p className="text-tx-2 text-sm">
                    Setup changes data sources, AI providers, workflows and investigation limits.
                    Your role can change none of them, so ask someone who can. You can open the
                    console in the meantime.
                  </p>
                  <div className="flex justify-end mt-4">
                    <button className="btn primary" onClick={dismiss}>
                      Continue to console
                      <Icon name="arrowR" size={15} />
                    </button>
                  </div>
                </SettingsCard>
              </div>
            </div>
          </div>
        </div>
      </>
    )
  }

  return (
    <>
      <TopBar />
      <div className="su-body">
        <Rail
          steps={rail}
          active={done ? -1 : index}
          mark={railMark}
          onPick={setIndex}
          onDemo={offers.demo ? lookAroundWithDemo : null}
          demoBusy={demoBusy}
        />
        <div className="su-main">
          <div className="su-scroll">
            <div className="su-col">
              <div className="su-head">
                <span className="su-eyebrow">{done ? 'Setup complete' : `Step ${position + 1} of ${numbered.length}`}</span>
                <h1>{copy.title}</h1>
                <p>{copy.desc}</p>
              </div>
              {copy.card ? (
                // the workflows card's how-to is for someone who can switch them
                <SettingsCard title={copy.card.title} desc={step === 'workflows' && !offers.workflows ? undefined : copy.card.desc}>
                  {panel}
                </SettingsCard>
              ) : (
                panel
              )}
            </div>
          </div>
          <footer className="su-foot">
            <span className="su-foot-note">
              {!done && `Step ${position + 1} of ${numbered.length} · your progress is saved`}
            </span>
            {done ? (
              <button className="btn primary" onClick={goToConsole}>
                Go to console
                <Icon name="arrowR" size={15} />
              </button>
            ) : (
              <>
                {previous !== undefined && (
                  <button className="btn ghost" onClick={() => setIndex(previous)}>
                    Back
                  </button>
                )}
                <button className="btn ghost" onClick={finishLater}>
                  Save and finish later
                </button>
                <button className="btn primary" onClick={advance}>
                  {last ? 'Finish setup' : 'Continue'}
                  <Icon name="arrowR" size={15} />
                </button>
              </>
            )}
          </footer>
        </div>
      </div>
    </>
  )
}

const SetupScreen = () => (
  <Shell>
    <SetupWizard />
  </Shell>
)

export default SetupScreen

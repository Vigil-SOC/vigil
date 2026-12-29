import { Fragment, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { Breadcrumb } from '../../shared/Breadcrumb'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { utcDay, utcWhen } from '../../shared/utc'
import { spanText } from '../../shared/duration'
import { ago } from '../supervisory/words'
import { LevelBadge } from '../../shared/LevelBadge'
import { EmptyState, Popup, Select, TextInput, Toggle, activateOnKey, useOverlayFocus } from '../../shared/ui'
import { Markdown } from '../../shared/Markdown'
import { type Workflow, type AgentTemplate, type Skill, prettyHandle, skillUsageText } from '../../data/appData'
import { useWorkflows, useAgents, useAgentMeta, AgentRowsProvider, useSkills, workflowsOffered, modelSource, type Phase } from './useWorkflowsData'
import { TITLES } from '../../data/data'
import { approvalsApi, configApi, workflowApi, type DecoyCoverage, type DecoyPath, type DeclaredDecoy, type InsiderLeads, type InsiderLeadsRead, type LeadList, type LeadOutcome, type LeadYieldRow, type LeadCounts, type DecoyYieldRow, type DecoyPastCap, type DecoyReaderTimes, type DecoyMeasure, type DecoyBait, type DecoyTest, type DecoySteps, type DecoyPlace, type DecoyReader, type DecoyStep, agentsApi, findingsApi, casesApi, detectionEngineeringApi, type GeneratedDraft, type HuntDetections as HuntDetectionsRead, type ReplayReport } from '../../services/api'
import { HuntDetections } from './HuntDetections'
import DescribeDialog from './DescribeDialog'
import WorkflowReaderPane from './WorkflowReaderPane'
import { AgentDrawer } from './AgentDrawer'
import { AgentBuilder, type Imported } from './AgentBuilder'
import { CreateAgentDialog } from './CreateAgentDialog'
import { SkillDeleteModal, SkillDrawer } from './SkillDrawer'
import { SkillLibraryPanel } from './SkillLibraryPanel'
import { SkillImportDialog } from './SkillImportDialog'
import { skillsApi, skillsManagedText } from '../../services/skillsApi'
import { useAuth } from '../../contexts/AuthContext'
import { useToast } from '../../shell/toast'
import { readRefused, useFailText } from './refused'
import { NEEDS_APPROVER, refusalOf } from '../../shared/decisionOffer'
import { ReaderPicker, useReaderNames } from '../cases/RestrictCase'
import type { ConsoleScreenProps } from '../../shared/types'
import { Cost, fmtOver } from '../../shared/cost'
import { endingText, runEnding } from '../../shared/runEnding'
import { reviewWords, type ApprovalReview } from '../../shared/review'
import { StopLine } from '../../shared/StopLine'
import { COMMANDS, LIVE_COMMANDS, useAgentCommands, type LiveCommand } from '../../shell/commandBarModel'
import { WatchRun } from './WatchRun'
import { decisionRows, type DecisionRow, type V3Move, type V3Query } from './decisionRows'
import { openSections, shortLabel, type OpenItem, type V3OpenRef, type V3Question } from './openQuestions'
import { explanationColor, explanationWord } from '../cases/caseFold'
import { HypothesisWord, KeepGoing, OpenCheckpoint, RefusedSubjects, bearings, liveGap, provenanceTag, type Bearing } from './huntParts'
import { pickId } from './runTarget'
import { withoutHeader } from '../../shared/reportMarkdown'
import { subjectRefusal } from './subjects'
import { LooksRecordPanel } from './LooksRecord'
import { LOOK_COUNTS, SEQUENCE_LINE, byProvider, runModelKey, runModelOf, runModelWords, suggestionLine, useLooksSuggestion, useRunModels, type RunModel } from '../../shared/runModels'
import type { AIModelInfo, LooksSuggestion } from '../../services/api'
import {
  IN_FLIGHT, STOP_NEEDS_APPROVER, callLine, errMsg, fmtDuration, investigationOf, runStatusColor, useInvestigateReplay, useRunDetail, verdictOf,
  type HuntCheckpoint, type HuntEvidence, type HuntGap, type HuntHandoff, type HuntMove,
  type HuntQuestion, type HuntRecall, type HuntStanding, type HuntStrength, type HuntView,
  type InvestigateDecisionView, type RecalledFrom, type RecalledWindow,
  type WfRun, type WfRunDetail, PHASE_WORD, recordOf, shownPhaseStatus, shownStatus,
} from './runRead'

/** The body of POST /workflows/custom for a draft, so the server checks it as it would any other. */
const draftPayload = (d: GeneratedDraft) => ({
  name: (d.name ?? '').trim(),
  description: (d.description ?? '').trim(),
  use_case: d.use_case ?? '',
  trigger_examples: d.trigger_examples ?? [],
  phases: d.phases,
})

type WfTab = 'workflows' | 'agents' | 'skills' | 'commands'

/** One list's hook result. The screen owns the three lists so a tab chip counts
 *  the same rows the tab shows, and a mutation in a tab updates the chip. */
export interface Feed<T> {
  rows: T[]
  phase: Phase
  error: string | null
  reload: () => void
}

const [PAGE_TITLE, PAGE_DESC] = TITLES.workflows

const tabFrom = (wanted: string | null): WfTab =>
  wanted === 'agents' || wanted === 'skills' || wanted === 'commands' ? wanted : 'workflows'

/** The item a tab has open, named in the address: `?workflow=<id>`, `?tab=agents&agent=<id>`
 *  or `?tab=skills&skill=<name>`, so search and the Overview can link to one. Opening or
 *  closing one replaces the entry rather than adding a step for Back. */
function useOpenItem(key: 'workflow' | 'agent' | 'skill', tab: WfTab): [string | null, (id: string | null) => void] {
  const [params, setParams] = useSearchParams()
  const set = useCallback((id: string | null) => {
    const next = new URLSearchParams(tab === 'workflows' ? undefined : { tab })
    if (id) next.set(key, id)
    setParams(next, { replace: true })
  }, [key, tab, setParams])
  return [params.get(key), set]
}

export default function WorkflowsScreen({ goSettings, openChat }: ConsoleScreenProps) {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = tabFrom(searchParams.get('tab'))
  const setTab = (next: WfTab) => {
    if (next !== tab) setSearchParams(next === 'workflows' ? {} : { tab: next })
  }
  // lifted so the header's "New workflow" opens the same dialog from any tab; the text it opens with, null when closed
  const [describing, setDescribing] = useState<string | null>(null)
  const [drafted, setDrafted] = useState<{ description: string; draft: GeneratedDraft } | null>(null)
  const { can } = useAuth()
  // drafting a workflow is generate, then save: both or neither
  const canNew = can('post /api/workflows/generate') && can('post /api/workflows/custom')
  const workflows = useWorkflows()
  const agents = useAgents()
  const skills = useSkills()
  // read again on each tab change, so a command given on the Agents tab is listed here
  const agentCommands = useAgentCommands(tab)
  // ?run=<id> opens one run in place of the catalog, so a case activity can deep-link to it.
  const runId = searchParams.get('run')
  const saveDraft = () => workflowApi.createCustom(draftPayload(drafted!.draft)).then(() => { setDrafted(null); workflows.reload() })
  // no chip while a list is loading or failed: a count of 0 would read as empty
  const count = (feed: { rows: unknown[]; phase: Phase }) => (feed.phase === 'ready' ? feed.rows.length : null)
  const tabs: [WfTab, string, number | null][] = [
    ['workflows', 'Workflows', count(workflows)],
    ['agents', 'Agents', count(agents)],
    ['skills', 'Skills', count(skills)],
    ['commands', 'Commands', COMMANDS.length + agentCommands.length],
  ]
  // the Watch a run page carries its own header, as the board has it; the tab strip comes back with the catalog
  const watching = tab === 'workflows' && !!runId
  // the agent builder is a page too: a custom agent, a new one, or /build
  const building = tab === 'agents' && (!!searchParams.get('agent')?.startsWith('custom-') || searchParams.has('new') || searchParams.has('build'))
  return (
    <AgentRowsProvider value={agents.rows}>
      <div className={`flex flex-col gap-3.5 px-[26px] pt-5${watching || building ? ' hidden' : ''}`}>
        <div className="wf-head flex items-end justify-between gap-5">
          <div className="flex flex-col gap-[5px] min-w-0">
            {/* inline weight: the shell's unlayered h1 rule would beat a utility class */}
            <h1 className="m-0 text-[20px] leading-[1.25] tracking-[-0.2px] text-tx" style={{ fontWeight: 700 }}>{PAGE_TITLE}</h1>
            <p className="m-0 text-[13px] leading-[1.5] text-tx-2 max-w-[var(--text-max)]">{PAGE_DESC}</p>
          </div>
          {/* the Agents tab has its own Create agent */}
          {tab !== 'agents' && canNew && <button className="btn primary wf-new" onClick={() => setDescribing('')}><Icon name="plus" /> New workflow</button>}
        </div>
        <div className="wf-tabs" role="tablist" aria-label="Workflow views">
          {tabs.map(([k, label, n]) => (
            <button
              key={k}
              role="tab"
              aria-selected={tab === k}
              aria-label={n === null ? label : `${label} ${n}`}
              className="wf-tab"
              onClick={() => setTab(k)}
            >
              {label}
              {n !== null && <span className="wf-count">{n}</span>}
            </button>
          ))}
        </div>
      </div>
      {tab === 'workflows' && drafted && <WorkflowReaderPane draft={drafted.draft} grants={agents.grants} onBack={() => setDrafted(null)} onSave={saveDraft} onChangeDescription={() => setDescribing(drafted.description)} />}
      {tab === 'workflows' && !drafted && (runId ? <RunView key={runId} runId={runId} /> : <WorkflowCatalog feed={workflows} onCreate={canNew ? () => setDescribing('') : undefined} goSettings={goSettings} />)}
      {tab === 'agents' && <AgentsTab feed={agents} onToggled={workflows.reload} openChat={openChat} />}
      {tab === 'skills' && <SkillsTab feed={skills} workflows={workflows} agents={agents} />}
      {tab === 'commands' && <CommandsTab agentCommands={agentCommands} />}
      {describing !== null && <DescribeDialog initial={describing} onClose={() => setDescribing(null)} onDrafted={(description, draft) => { setDescribing(null); setTab('workflows'); setDrafted({ description, draft }) }} />}
    </AgentRowsProvider>
  )
}

const CMD_GRID = 'grid grid-cols-[150px_minmax(0,2fr)_minmax(0,1.6fr)_170px_56px] gap-3 px-4 min-w-[640px]'

/** The command bar's rows, read from COMMANDS and the agents' commands. Later rows
 *  are marked and carry nothing focusable; nothing in the table runs a command. */
function CommandsTab({ agentCommands }: { agentCommands: LiveCommand[] }) {
  return (
    <div className="px-[22px] py-5 flex flex-col gap-3">
      <span className="text-xs leading-[1.45] text-[var(--tx2)]">
        Type a command in search or in Ask Vigil. Each command runs a workflow or an action; anything that changes something still asks you.
      </span>
      {/* rows keep their columns and the table scrolls in its card when narrow; no row opens, so no cell clips its text */}
      <div role="table" aria-label="Commands" className="bg-[var(--bg1)] border border-[var(--ln0)] rounded-[14px] overflow-x-auto">
        <div role="row" className={`${CMD_GRID} py-[11px] text-[11px] font-bold text-[var(--tx2)]`}>
          <span role="columnheader">Command</span>
          <span role="columnheader">What it does</span>
          <span role="columnheader">Runs</span>
          <span role="columnheader">Arguments</span>
          <span role="columnheader" className="sr-only">Status</span>
        </div>
        {[...COMMANDS, ...agentCommands].map((command) => (
          <div
            key={command.id}
            role="row"
            aria-disabled={command.later || undefined}
            className={`${CMD_GRID} items-center py-[11px] border-t border-[var(--ln0)]`}
          >
            <span role="cell" className="font-mono text-[13px] text-[var(--ac)] break-words">{command.name}</span>
            <span role="cell" className="text-xs text-[var(--tx1)]">{command.desc}</span>
            <span role="cell" className="text-xs font-[650] text-[var(--tx0)]">{command.runs}</span>
            <span role="cell" className="font-mono text-[11px] text-[var(--tx2)] break-words">{command.hint}</span>
            <span role="cell" className="text-[11px] font-semibold text-[var(--tx2)]">{command.later ? 'Later' : ''}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

/** One run reached by URL rather than through History, opened as the Watch a run
 *  page. Same hook as RunRow, so the run polls while in flight and stops at
 *  terminal. Keyed on the id by the caller, so a new ?run= starts clean rather
 *  than over the old detail.
 *  No seed: the hook will not poll until getRun says the run is in flight, so a
 *  missing run is asked for once. */
function RunView({ runId }: { runId: string }) {
  const { state } = useLocation()
  const health = typeof state?.healthKind === 'string' ? `/health?failedKind=${encodeURIComponent(state.healthKind)}` : null
  const { detail, dphase, setDphase, load } = useRunDetail(runId, true, undefined, 1000, 1000)
  useEffect(() => {
    setDphase('loading')
    void load()
  }, [load, setDphase])
  return (
    <div className="flex flex-col gap-3.5 px-[22px] pt-5 pb-[110px]">
      <Breadcrumb parent={<Link className="vg-side-link" to={health ?? '/workflows'} replace={!!health}>{health ? 'Health' : 'Workflows'}</Link>}>
        Run <span className="mono">{runId}</span>
      </Breadcrumb>
      {dphase === 'ready' && detail ? <WatchRun d={detail} onSteered={load} /> : (
        <div className="muted">{dphase === 'error' ? `Couldn’t load run ${runId}. It may have been removed, or the id may be wrong.` : 'Loading run detail…'}</div>
      )}
    </div>
  )
}

function StateMsg({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ padding: '10px 22px 22px' }}>
      {children}
    </div>
  )
}

const KIND_LABEL: Record<string, string> = {
  investigate: 'Investigation',
  hunt: 'Hunt',
  root_cause: 'Root cause',
  adjudicate: 'Adjudication',
  compose: 'Playbook',
}
// shared with setup's workflow rows
export const TRIGGER_LABEL: Record<string, string> = {
  alerts: 'On alerts',
  schedule: 'On a schedule',
  shadow: 'Runs alongside',
}

type WfModal = { kind: 'run' | 'history' | 'edit' | 'delete'; wf: Workflow }

/** One workflow on the board's card column. Clicking the card shows it in the
 *  reader beside the column, whose header holds the actions. */
function WorkflowCard({ wf: w, selected, onSelect }: { wf: Workflow; selected: boolean; onSelect: () => void }) {
  const commands = LIVE_COMMANDS.filter((c) => c.workflowId === w.id)
  // an absent triggers list (older backend) draws no chip at all, not "started by hand"
  const triggers = w.triggers?.map((t) => TRIGGER_LABEL[t] ?? t) ?? []
  if (w.triggers?.length === 0) triggers.push('Started by hand')
  const agentMeta = useAgentMeta()
  // a switched-off workflow reads "Off"; a blocked one is on but refused at Run
  const blocked = w.enabled ? (w.blockedBy ?? []).map((id) => agentMeta(id).label) : []
  const blockedText = `Can't run · ${blocked.join(', ')} ${blocked.length === 1 ? 'is' : 'are'} off`
  return (
    <div className={`wfk${w.enabled ? '' : ' off'}${selected ? ' sel' : ''}`}>
      <div
        role="button"
        tabIndex={0}
        className="wfk-main"
        aria-pressed={selected}
        onClick={onSelect}
        onKeyDown={activateOnKey(onSelect)}
      >
        <span className="wfk-head">
          <span className="wfk-name" title={w.name}>{w.name}</span>
          {blocked.length === 0 && <LevelBadge variant="pill" level={w.successLevel} />}
        </span>
        <span className="wfk-chips">
          {blocked.length > 0 && (
            <span className="wfk-chip warn" title={blockedText}>{blockedText}</span>
          )}
          <span className="wfk-chip">{KIND_LABEL[w.runKind] ?? prettyHandle(w.runKind)}</span>
          {triggers.map((t) => <span key={t} className="wfk-chip acc">{t}</span>)}
          {commands.map((c) => <span key={c.id} className="wfk-chip acc">{c.name}</span>)}
        </span>
        <span className="wfk-line">
          {w.enabled ? (
            // each part is one unbreakable run, so a wrap lands between them
            <>
              <span>Ran {w.runs7d} {w.runs7d === 1 ? 'time' : 'times'} this week</span>
              {' · '}<span>{w.successRate === null ? '—' : `${(w.successRate * 100).toFixed(1)}%`} succeeded</span>
              {(w.rejected7d ?? 0) > 0 && <>{' · '}<span title="Stopped by a person at an approval; not counted as a failure">{w.rejected7d} rejected</span></>}
              {' · '}<span>{w.meanCostUsd === null ? '—' : <Cost usd={w.meanCostUsd} />} per run</span>
            </>
          ) : 'Off · not running'}
        </span>
      </div>
    </div>
  )
}

/** Sizes an element to reach the bottom of the console's scrolling view, so the
 *  card column and the reader each scroll on their own instead of the page. */
function useFillHeight<T extends HTMLElement>() {
  const ref = useRef<T | null>(null)
  useEffect(() => {
    const el = ref.current
    const view = el?.closest('.view') as HTMLElement | null
    if (!el || !view) return
    const fit = () => {
      const top = el.getBoundingClientRect().top - view.getBoundingClientRect().top + view.scrollTop
      el.style.height = `${Math.max(320, view.clientHeight - top)}px`
    }
    fit()
    const ro = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(fit)
    ro?.observe(view)
    window.addEventListener('resize', fit)
    return () => { ro?.disconnect(); window.removeEventListener('resize', fit) }
  })
  return ref
}

/** `onCreate` is absent when the person may not draft and save a workflow. */
function WorkflowCatalog({ feed, onCreate, goSettings }: { feed: Feed<Workflow>; onCreate?: () => void; goSettings: ConsoleScreenProps['goSettings'] }) {
  const { rows, phase, error, reload } = feed
  const [modal, setModal] = useState<WfModal | null>(null)
  // the pane replaces the table; read from the rows so an edit or a delete shows in it
  const [openId, setOpenId] = useOpenItem('workflow', 'workflows')
  const open = rows.find((w) => w.id === openId)
  // bumped by a save, so the pane reads the edited definition again
  const [saves, setSaves] = useState(0)
  const close = () => setModal(null)
  const list = rows
  // the board always shows one workflow in the reader; the first row until one is chosen
  const shown = open ?? (phase === 'ready' ? list[0] : undefined)
  const layoutRef = useFillHeight<HTMLDivElement>()
  // stacked below 700px, the reader sits under every card: bring it into view on a pick
  const pick = (id: string) => {
    setOpenId(id)
    const layout = layoutRef.current
    if (layout && getComputedStyle(layout).flexDirection === 'column') {
      requestAnimationFrame(() => layout.querySelector('.wfk-reader')?.scrollIntoView({ block: 'start' }))
    }
  }
  return (
    <>
      {phase === 'loading' && <StateMsg><EmptyState loading compact icon="flow" title="Loading workflows…" /></StateMsg>}
      {phase === 'error' && <StateMsg><EmptyState error icon="alert" title="Couldn’t load workflows" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></StateMsg>}
      {phase === 'refused' && <StateMsg><EmptyState icon="lock" title="Workflows are not shown" body={error} /></StateMsg>}
      {phase === 'ready' && list.length === 0 && (
        <StateMsg>
          <EmptyState
            icon="flow"
            title="No workflows yet"
            body={onCreate ? 'Create a workflow manually or generate one with AI from a plain-language investigation goal.' : 'Someone who can create workflows can add one here.'}
            primary={onCreate && { label: 'New workflow', onClick: onCreate, icon: 'plus' }}
            secondary={onCreate && { label: 'Generate with AI', onClick: onCreate, icon: 'sparkle' }}
          />
        </StateMsg>
      )}
      {phase === 'ready' && list.length > 0 && (
        <div className="wfk-layout" ref={layoutRef}>
          <div className="wfk-col pl-[26px] pr-0 py-5">
            {list.map((w) => (
              <WorkflowCard key={w.id} wf={w} selected={shown?.id === w.id} onSelect={() => pick(w.id)} />
            ))}
            {onCreate && (
              <div className="wfk-new">
                <span className="text-[13px] font-semibold leading-[1.35] text-tx">Start from a description</span>
                <span className="text-[12px] leading-[1.45] text-tx-2">Describe how your team works a case and Vigil drafts the workflow for you to edit.</span>
                <button className="btn ghost wfk-btn self-start" onClick={onCreate}><Icon name="sparkle" /> Generate with AI</button>
              </div>
            )}
          </div>
          {shown && (
            <div className="wfk-reader">
              <WorkflowReaderPane
                key={`${shown.id}:${saves}`}
                wf={shown}
                onHistory={() => setModal({ kind: 'history', wf: shown })}
                onRun={() => setModal({ kind: 'run', wf: shown })}
                onEdit={() => setModal({ kind: 'edit', wf: shown })}
                onDelete={() => setModal({ kind: 'delete', wf: shown })}
                onToggled={reload}
              >
                {shown.id === 'threat-hunt' && <InsiderLeadsPanel />}
              </WorkflowReaderPane>
            </div>
          )}
        </div>
      )}
      {modal?.kind === 'run' && <RunModal wf={modal.wf} onClose={close} onStarted={() => setModal({ kind: 'history', wf: modal.wf })} />}
      {modal?.kind === 'history' && <HistoryModal wf={modal.wf} onClose={close} />}
      {modal?.kind === 'edit' && <EditModal wf={modal.wf} onClose={close} onSaved={() => { close(); setSaves((n) => n + 1); reload() }} />}
      {modal?.kind === 'delete' && <DeleteModal wf={modal.wf} onClose={close} onDeleted={() => { close(); reload() }} />}
      {phase === 'ready' && rows.length === 0 && (
        <div className="px-[22px] pb-5">
          <button className="btn ghost" onClick={() => goSettings('ai-config')}><Icon name="gear" /> Configure AI models</button>
        </div>
      )}
    </>
  )
}

const lines = (text: string) => text.split('\n').map((l) => l.trim()).filter(Boolean)
const EMPTY_LIST: LeadList = { sources: [], rule_names: [], readers: [], teams: [] }
type LeadKind = 'insider' | 'decoy' | 'credential'
type LeadDraft = { sources: string; rule_names: string; readers: string[]; teams: string[] }
const toDraft = (l: LeadList): LeadDraft => ({ sources: l.sources.join('\n'), rule_names: l.rule_names.join('\n'), readers: l.readers, teams: l.teams })
const fromDraft = (d: LeadDraft): LeadList => ({ sources: lines(d.sources), rule_names: lines(d.rule_names), readers: d.readers, teams: d.teams })
const OUTCOME_WORDS: [LeadOutcome, string][] = [
  ['proven', 'proven'], ['disproven', 'disproven'], ['inconclusive', 'inconclusive'],
  ['handed_off', 'handed off'], ['running', 'still running'], ['none', 'no outcome'],
]
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** A yield's lead counts on one line: leads, how their hunts ended, how many a person changed. */
function CountsLine({ c }: { c: LeadCounts }) {
  return (
    <>
      {plural(c.leads.opened + c.leads.joined, 'lead')} ({c.leads.opened} opened, {c.leads.joined} joined)
      {' · '}{OUTCOME_WORDS.filter(([k]) => c.outcomes[k] > 0).map(([k, w]) => `${c.outcomes[k]} ${w}`).join(', ')}
      {c.changed > 0 && ` · ${c.changed} changed by a person`}
      {c.steps.proposed > 0 && ` · ${plural(c.steps.proposed, 'step')} proposed, ${c.steps.carried_out} carried out, ${c.steps.undone} undone by a person`}
    </>
  )
}

/** Matching findings that started no hunt, the newest few with the reason. */
function NotStarts({ n }: { n: LeadCounts['not_starts'] }) {
  if (n.count === 0) return null
  return (
    <div className="flex flex-col gap-0.5 text-[12px] text-tx-3">
      <span>{plural(n.count, 'matching finding')} started no hunt{n.count > n.recent.length ? `; the newest ${n.recent.length}` : ''}:</span>
      <ul className="m-0 flex list-disc flex-col gap-0.5 pl-4">
        {n.recent.map((r, i) => (
          <li key={i} className="min-w-0 break-words">
            <span className="font-mono">{r.finding_id ?? 'unknown finding'}</span>, {ago(r.at)}: {r.reason}
          </li>
        ))}
      </ul>
    </div>
  )
}

const CUT_WORDS = { stopped: 'cut short: a stop was carried out', closed: 'cut short: its Case closed within an hour' }
const measureText = (label: string, m: DecoyMeasure) =>
  m.median !== null ? `${label}: median ${spanText(m.median)} over ${plural(m.counted, 'reader')}` : `${label}: ${plural(m.counted, 'reader')} counted, no median under 3`
const stepText = (s: DecoyReaderTimes['steps'][number]) =>
  s.status === 'executed'
    ? `${s.act} carried out${s.undone ? ', undone by a person' : ''}${s.to_last_activity !== null ? `, ${spanText(s.to_last_activity)} to last activity` : ''}`
    : `${s.act} ${s.status.replace('_', ' ')}`

/** Each reader on a decoy's Cases (#7595): first read, steps, last activity, as Vigil saw them in findings. */
function ReaderTimes({ readers, times }: { readers: DecoyReaderTimes[]; times: { read_to_last_activity: DecoyMeasure; step_to_last_activity: DecoyMeasure } }) {
  return (
    <div className="flex flex-col gap-0.5 text-[12px] text-tx-3">
      <span>Times observed in findings, not time a reader spent:</span>
      <span className="min-w-0 break-words text-tx-2">
        {measureText('First read to last activity', times.read_to_last_activity)}
        {times.step_to_last_activity.counted > 0 && ` · ${measureText('Step carried out to last activity', times.step_to_last_activity)}`}
      </span>
      <ul className="m-0 flex list-disc flex-col gap-0.5 pl-4" aria-label="Each reader">
        {readers.map((r) => (
          <li key={r.key} className="min-w-0 break-words">
            <span className="font-mono break-all text-tx-2">{r.key}</span>
            {' · '}first read {utcWhen(r.first_read) ?? 'unknown'} · last activity {utcWhen(r.last_activity) ?? 'unknown'}
            {r.read_to_last_activity !== null && ` · ${spanText(r.read_to_last_activity)}`}
            {r.active && <span className="text-tx-2"> · active, not final</span>}
            {r.cut_short && <span className="text-tx-2"> · {CUT_WORDS[r.cut_short]}</span>}
            {r.steps.length > 0 && ` · ${r.steps.map(stepText).join('; ')}`}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** What a planted bait linked (#7595): its links and their reasons, those a person removed, how the Cases ended. */
function BaitLinks({ b }: { b: DecoyBait }) {
  const label = <>Planted bait <span className="font-mono break-all text-tx-2">{b.value}</span></>
  if (b.shown === 'not_shown_to_you') return <span className="min-w-0 break-words text-[12px] text-tx-3">{label}: not shown to you</span>
  const outcome = (o: string) => OUTCOME_WORDS.find(([k]) => k === o)?.[1] ?? o
  return (
    <div className="flex flex-col gap-0.5 text-[12px] text-tx-3">
      <span className="min-w-0 break-words">
        {label}: {plural(b.readers_linked, 'reader')} linked · {plural(b.links.length, 'link')}{b.removed > 0 && `, ${b.removed} removed by a person`}
      </span>
      {b.links.length > 0 && (
        <ul className="m-0 flex list-disc flex-col gap-0.5 pl-4" aria-label="Links">
          {b.links.map((l) => (
            <li key={`${l.cases.join('-')}-${l.type}`} className="min-w-0 break-words">
              <span className="font-mono break-all text-tx-2">{l.cases[0]}</span> and <span className="font-mono break-all text-tx-2">{l.cases[1]}</span>
              {' · '}{l.type}, by {l.by}{l.reason ? `: ${l.reason}` : ''}
              {l.removed && <span className="text-tx-2"> · removed by {l.removed.by ?? 'a person'}{l.removed.reason ? `: ${l.removed.reason}` : ''}</span>}
            </li>
          ))}
        </ul>
      )}
      {b.cases.length > 0 && (
        <span className="min-w-0 break-words">
          How the linked Cases ended:{' '}
          {b.cases.map((c, i) => (
            <Fragment key={c.case_id}>
              {i > 0 && '; '}<span className="font-mono break-all text-tx-2">{c.case_id}</span> {c.status ?? 'unknown'}, {outcome(c.outcome)}
            </Fragment>
          ))}
        </span>
      )}
    </div>
  )
}

/** Reads past a push source's cap (#7631): a count of posts, never of readers, none of them kept. */
function PastCap({ p }: { p: DecoyPastCap }) {
  const first = utcWhen(p.first) ?? 'unknown'
  const last = utcWhen(p.last, p.first) ?? 'unknown'
  return (
    <span className="min-w-0 break-words text-[12px] text-tx-3" title={p.note}>
      {p.reads.toLocaleString()} more {p.reads === 1 ? 'read' : 'reads'} past the source's cap, {first === last ? first : `${first}–${last}`}, not kept; readers unknown
    </span>
  )
}

/** Each declared decoy a decoy entry reports, from the reads tied to it (#6354). */
function DecoyYield({ rows }: { rows: DecoyYieldRow[] }) {
  return (
    <ul className="m-0 mt-1 flex list-none flex-col gap-1.5 border-l border-line-soft p-0 pl-3" aria-label="Each decoy">
      {rows.map((d) => (
        <li key={d.name} className="flex min-w-0 flex-col gap-0.5">
          <span className="min-w-0 break-words">
            <span className="text-tx-3">Decoy </span><span className="font-mono break-all text-tx">{d.name}</span>
            {d.shown !== 'not_shown_to_you' && <span className="text-tx-3"> · {plural(d.reads, 'read')}</span>}
          </span>
          {d.shown === 'not_shown_to_you' && <span className="text-tx-3">Not shown to you</span>}
          {d.shown === 'no_leads' && d.not_starts.count === 0 && <span className="text-tx-3">No reads yet</span>}
          {d.shown === 'counted' && <span className="text-tx-2"><CountsLine c={d} /></span>}
          {d.shown !== 'not_shown_to_you' && d.noisy.length > 0 && (
            <span className="min-w-0 break-words text-[12px]" style={{ color: 'var(--poor)' }}>
              Noisy: every lead from <span className="font-mono break-all">{d.noisy.join(', ')}</span> was disproven
            </span>
          )}
          {d.shown === 'counted' && (d.readers?.length ?? 0) > 0 && <ReaderTimes readers={d.readers} times={d.times} />}
          {d.shown !== 'not_shown_to_you' && d.readers_shown === 'not_shown_to_you' && <span className="text-[12px] text-tx-3">Reader times: not shown to you</span>}
          {d.shown !== 'not_shown_to_you' && d.bait && <BaitLinks b={d.bait} />}
          {d.shown !== 'not_shown_to_you' && d.past_cap && <PastCap p={d.past_cap} />}
          {d.shown !== 'not_shown_to_you' && <NotStarts n={d.not_starts} />}
        </li>
      ))}
    </ul>
  )
}

/** What each source and rule name of one kind yielded (#5874): leads, how their hunts ended, how
 *  many a person changed, and matching findings that started nothing; a decoy entry also each
 *  declared decoy it reports. The server decides what the caller may see; "Not shown to you" is
 *  never a zero. */
function LeadYield({ rows }: { rows: LeadYieldRow[] }) {
  if (rows.length === 0) return null
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">What each entry yielded</span>
      <ul className="m-0 flex list-none flex-col gap-2 p-0">
        {rows.map((r) => (
          <li key={`${r.by}:${r.value}`} className="flex min-w-0 flex-col gap-0.5 rounded-[9px] border border-line-soft bg-bg px-3 py-2 text-[12.5px] leading-[1.45]">
            <span className="min-w-0 break-words text-tx">
              <span className="text-tx-3">{r.by === 'source' ? 'Source' : 'Rule name'} </span>
              <span className={r.by === 'source' ? 'font-mono break-all' : ''}>{r.value}</span>
            </span>
            {r.shown === 'not_shown_to_you' && <span className="text-tx-3">Not shown to you</span>}
            {r.shown === 'no_leads' && <span className="text-tx-3">No leads yet</span>}
            {r.shown === 'counted' && <span className="text-tx-2"><CountsLine c={r} /></span>}
            {r.shown === 'counted' && (r.precedent?.length ?? 0) > 0 && (
              <div className="flex flex-col gap-0.5 text-[12px] text-tx-3">
                <span>Precedent, by the kind of each lead's earliest finding:</span>
                <ul className="m-0 flex list-disc flex-col gap-0.5 pl-4">
                  {r.precedent!.map((p, i) => (
                    <li key={i} className="min-w-0 break-words">
                      {p.kind.kind === 'rule'
                        ? <span className="text-tx-2">Rule {p.kind.name}</span>
                        : <span className="text-tx-2"><span className="font-mono break-all">{p.kind.source}</span> · {p.kind.title ?? 'untitled'}</span>}
                      {': '}{plural(p.analyst, "person's determination", "people's determinations")}, {p.false_person} not real · bound of real {p.bound.toFixed(2)}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {r.shown !== 'not_shown_to_you' && <NotStarts n={r.not_starts} />}
            {r.shown !== 'not_shown_to_you' && r.decoys && r.decoys.length > 0 && <DecoyYield rows={r.decoys} />}
          </li>
        ))}
      </ul>
    </div>
  )
}

const STEP_PLACES: [DecoyPlace, string][] = [['off_path', 'Off path'], ['path', 'On a path'], ['jewel', 'At a crown jewel']]
const STEP_READERS: [DecoyReader, string][] = [['agent', 'Agent'], ['account', 'Account'], ['host', 'Host']]
const STEP_WORDS: Record<DecoyStep, string> = { watch: 'Watch', slow: 'Slow (24 hours)', mark: 'Mark (24 hours)', stop: 'Stop' }
// The server refuses the same cells on save, with these reasons.
const SLOW_ONLY_AGENT = 'Slow is for an agent only: no act slows an account or a host.'
const MARK_ONLY_HOST = 'Mark is for a host only: mark_ip takes an address.'
const cellRefusal = (r: DecoyReader, st: DecoyStep) => (st === 'slow' && r !== 'agent' ? SLOW_ONLY_AGENT : st === 'mark' && r !== 'host' ? MARK_ONLY_HOST : null)
// Each refusal with the cells it names, e.g. [[SLOW_ONLY_AGENT, ['On a path, host']]].
const slowRefused = (m: DecoySteps): [string, string[]][] => {
  const by = new Map<string, string[]>()
  for (const [p, w] of STEP_PLACES) for (const [r, rw] of STEP_READERS) {
    const why = cellRefusal(r, m[p][r])
    if (why) by.set(why, [...(by.get(why) ?? []), `${w}, ${rw.toLowerCase()}`])
  }
  return [...by]
}

/** The decoy step map (#6421): the step proposed on a decoy read's reader, by where the read
 *  landed and what read it. A repeat read on the same case steps up; read-only without automation.write. */
function DecoyStepMap({ steps, onChange }: { steps: DecoySteps; onChange?: (m: DecoySteps) => void }) {
  const refused = slowRefused(steps)
  return (
    <div className="flex flex-col gap-1.5" role="group" aria-labelledby="decoy-steps-title">
      <span id="decoy-steps-title" className={LABEL_CLS}>First step on a decoy read</span>
      {/* One row per place; its three cells wrap under the place on a narrow screen. */}
      {STEP_PLACES.map(([p, w]) => (
        <div key={p} className="grid min-w-0 items-end gap-x-3 gap-y-1 text-[12.5px] [grid-template-columns:repeat(auto-fit,minmax(140px,1fr))]">
          <span className="min-w-0 self-center break-words text-tx-2">{w}</span>
          {STEP_READERS.map(([r, rw]) => (
            <label key={r} className="flex min-w-0 flex-col gap-0.5">
              <span className="text-[11px] text-tx-3">{rw}</span>
              {onChange
                ? (
                  <select aria-label={`${w}, ${rw.toLowerCase()}`} className={`${INPUT_CLS} min-w-0`} value={steps[p][r]}
                    onChange={(e) => onChange({ ...steps, [p]: { ...steps[p], [r]: e.target.value as DecoyStep } })}>
                    {(Object.keys(STEP_WORDS) as DecoyStep[]).map((st) => <option key={st} value={st}>{STEP_WORDS[st]}</option>)}
                  </select>
                )
                : <span className="min-w-0 break-words text-tx">{STEP_WORDS[steps[p][r]]}</span>}
            </label>
          ))}
        </div>
      ))}
      {refused.map(([why, cells]) => <p key={why} role="alert" className="m-0 text-[12px] text-[var(--poor)]">{why} Change {cells.join('; ')}.</p>)}
      <span className="text-[11px] leading-[1.5] text-tx-3">
        Mark puts the host's address on the site's quiet-handling tag for 24 hours. Stop blocks the agent, disables the account or isolates the host. A later read on the same case proposes the next step up. A noisy reader, or one a person reversed in the last 7 days, stays at watch, and the case says why.
      </span>
    </div>
  )
}

const PATH_WORDS: Record<DecoyPath['relation'], string> = { zone: 'Zone', depends_on: 'Depends on', administered_by: 'Administered by', agent: 'Tool list' }
const DECOY_STATE: Record<DeclaredDecoy['state'], [string, string]> = {
  confirmed: ['Confirmed', 'var(--good)'],
  not_confirmed: ['Not confirmed', 'var(--fair)'],
  reporter_not_on_lead_list: ['Reporter not on the decoy lead list', 'var(--poor)'],
}
const ROW_CLS = 'flex min-w-0 flex-col gap-0.5 rounded-[9px] border border-line-soft bg-bg px-3 py-2 text-[12.5px] leading-[1.45]'
const LABEL_CLS = 'text-[11px] uppercase tracking-[0.06em] text-tx-3'

/** One path's line: the confirmed decoys on it, none (with a suggestion), or not declared. */
function DecoyPathLine({ label, p }: { label: string; p: DecoyPath }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="min-w-0 break-words">
        <span className="text-tx-3">{label}: </span>
        {p.state === 'not_declared' && <span className="text-tx-3">Not declared</span>}
        {p.state === 'covered' && <span className="font-mono break-all text-tx">{p.decoys.join(', ')}</span>}
        {p.state === 'uncovered' && <span className="text-tx">None</span>}
        {p.state !== 'not_declared' && p.unconfirmed.length > 0 && (
          <span className="text-tx-3"> · not confirmed: <span className="font-mono break-all">{p.unconfirmed.join(', ')}</span></span>
        )}
      </span>
      {p.state !== 'not_declared' && p.suggestion && (
        <span className="min-w-0 break-words text-[12px] text-tx-2">
          Suggested: a <span className="font-mono">{p.suggestion.kind}</span> decoy {p.suggestion.place}. Worked example: {p.suggestion.example}
          {p.suggestion.doc ? <> (<span className="font-mono break-all">{p.suggestion.doc}</span>)</> : ' (not yet shipped)'}.
        </span>
      )}
    </div>
  )
}

const TEST_STATE: Record<DecoyTest['state'], [string, string]> = {
  open: ['open', 'var(--fair)'],
  passed: ['passed', 'var(--good)'],
  failed: ['failed', 'var(--poor)'],
}

/** A decoy's latest test read: who it named, its window and how it ended. */
function DecoyTestLine({ t }: { t: DecoyTest | null }) {
  if (!t) return <span className="text-[12px] text-tx-3">No test read yet</span>
  const [word, color] = TEST_STATE[t.state]
  return (
    <span className="min-w-0 break-words text-[12px] text-tx-3">
      Latest test by <span className="font-mono break-all">{t.reader}</span>:{' '}
      <span style={{ color, fontWeight: 650 }}>{word}</span>
      {t.state === 'open' && <> · window ends {new Date(t.ends_at).toLocaleString()}</>}
      {t.state === 'passed' && t.passed_at && <> · {ago(t.passed_at)}</>}
      {t.state === 'failed' && <> · no read before its window ended {ago(t.ends_at)}</>}
    </span>
  )
}

const WINDOWS = [60, 240, 720, 1440]

/** Schedule a test read (#6354): a read of the decoy by the named key inside the window starts no
 *  hunt and confirms it. The server refuses anyone but a person who reads decoy cases, with why. */
function DecoyTestForm({ decoys, minutes, onDone }: { decoys: string[]; minutes: number; onDone: () => void }) {
  const [decoy, setDecoy] = useState(decoys[0] ?? '')
  const [reader, setReader] = useState('')
  const [span, setSpan] = useState(minutes)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const submit = () => {
    setBusy(true)
    setErr(null)
    workflowApi.scheduleDecoyTest({ decoy, reader: reader.trim(), minutes: span }).then(
      () => { setReader(''); onDone() },
      (e) => setErr(errMsg(e)),
    ).finally(() => setBusy(false))
  }
  return (
    <div className="flex flex-col gap-1.5" role="group" aria-label="Schedule a test read">
      <span className={LABEL_CLS}>Schedule a test read</span>
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-[160px] flex-1 flex-col gap-1">
          <span className="text-[11px] text-tx-3">Decoy</span>
          <select className={INPUT_CLS} value={decoy} onChange={(e) => setDecoy(e.target.value)}>
            {decoys.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
        </label>
        <label className="flex min-w-[200px] flex-[2] flex-col gap-1">
          <span className="text-[11px] text-tx-3">Read by</span>
          <input className={`${INPUT_CLS} font-mono`} value={reader} placeholder="agent:…, user:… or ip:…" onChange={(e) => setReader(e.target.value)} />
        </label>
        <label className="flex min-w-[110px] flex-col gap-1">
          <span className="text-[11px] text-tx-3">Window</span>
          <select className={INPUT_CLS} value={span} onChange={(e) => setSpan(Number(e.target.value))}>
            {WINDOWS.map((m) => <option key={m} value={m}>{plural(m / 60, 'hour')}</option>)}
          </select>
        </label>
        <button className="btn ghost" disabled={busy || !decoy || !reader.trim()} onClick={submit}>{busy ? 'Scheduling…' : 'Schedule'}</button>
      </div>
      <span className="text-[11px] leading-[1.5] text-tx-3">A read of this decoy by that key inside the window starts no hunt and confirms the decoy. A read by any other key is an ordinary lead.</span>
      {err && <p role="alert" className="m-0 min-w-0 break-words text-[12px] text-[var(--poor)]">{err}</p>}
    </div>
  )
}

/** Declared decoys (decoys/ in the declared directory) against the site's crown jewel paths, zones
 *  and agents (#6353). Read-only. The server decides what the caller sees: a decoy reader gets
 *  names, places and suggestions; anyone else counts. With no declared site it draws nothing. */
function DecoyCoveragePanel() {
  const [cov, setCov] = useState<DecoyCoverage | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const load = () => {
    setErr(null)
    workflowApi.decoyCoverage().then((r) => setCov(r.data), (e) => setErr(errMsg(e)))
  }
  useEffect(load, [])
  if (err) return <p role="alert" className="m-0 text-[12px] text-[var(--poor)]">Couldn’t load decoy coverage: {err} <button className="btn ghost" onClick={load}>Retry</button></p>
  if (!cov || !cov.site_declared) return null
  const { counts } = cov
  const summary = `${plural(counts.decoys, 'decoy')} declared, ${counts.confirmed} confirmed in the last ${cov.confirm_days} days, ${plural(counts.uncovered_paths, 'crown jewel path')} with no confirmed decoy.`
  return (
    <div className="flex flex-col gap-2" role="group" aria-label="Decoy coverage">
      <span className={LABEL_CLS}>Decoy coverage</span>
      {!cov.reader ? (
        <p className="m-0 text-[12.5px] leading-[1.45] text-tx-2">{summary} Names and places are shown to readers of decoy cases.</p>
      ) : (
        <>
          <p className="m-0 text-[12.5px] leading-[1.45] text-tx-2">
            {counts.decoys === 0 ? 'No decoys are declared in decoys/.' : summary} A decoy is confirmed by a read tied to it, or a passed test read, in the last {cov.confirm_days} days; one not confirmed covers nothing.
          </p>
          {cov.rejected && <p role="alert" className="m-0 min-w-0 break-words text-[12px] text-[var(--poor)]">{cov.rejected.reason}</p>}
          {cov.crown_jewels.length === 0 && <p className="m-0 text-[12px] text-tx-3">No crown jewels are declared: zones and agents only.</p>}
          {cov.crown_jewels.length > 0 && (
            <ul className="m-0 flex list-none flex-col gap-2 p-0" aria-label="Crown jewels">
              {cov.crown_jewels.map((j) => (
                <li key={j.name} className={ROW_CLS}>
                  <span className="min-w-0 break-words text-tx" style={{ fontWeight: 650 }}>{j.name}</span>
                  {j.paths.map((p) => <DecoyPathLine key={p.relation} label={PATH_WORDS[p.relation]} p={p} />)}
                </li>
              ))}
            </ul>
          )}
          {([['Zones', cov.zones], ['Agents', cov.agents]] as const).map(([title, rows]) => rows.length > 0 && (
            <div key={title} className="flex flex-col gap-1.5">
              <span className={LABEL_CLS}>{title}</span>
              <ul className="m-0 flex list-none flex-col gap-2 p-0">
                {rows.map((r) => <li key={r.name} className={ROW_CLS}><DecoyPathLine label={r.name} p={r} /></li>)}
              </ul>
            </div>
          ))}
          {cov.decoys.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <span className={LABEL_CLS}>Declared decoys</span>
              <ul className="m-0 flex list-none flex-col gap-2 p-0">
                {cov.decoys.map((d) => {
                  const [word, color] = DECOY_STATE[d.state]
                  return (
                    <li key={d.name} className={ROW_CLS}>
                      <span className="min-w-0 break-words">
                        <span className="font-mono break-all text-tx">{d.name}</span>
                        <span className="text-tx-3"> · {d.kind} · at </span><span className="break-all text-tx-2">{d.place}</span>
                      </span>
                      <span className="min-w-0 break-words text-[12px] text-tx-3">
                        Reported by <span className={d.reported_by.startsWith('http-push-') ? 'font-mono break-all' : 'break-words'}>{d.reported_by}</span>
                        {d.identified_by?.length ? <> · identified by <span className="font-mono break-all">{d.identified_by.join(', ')}</span></> : null}
                        {' · '}<span className="font-mono">{d.file}:{d.line}</span>
                      </span>
                      <span className="text-[12px]" style={{ color, fontWeight: 650 }}>
                        {word}{d.state === 'confirmed' && d.last_read ? <span className="text-tx-3" style={{ fontWeight: 400 }}> · last read {ago(d.last_read)}</span> : null}
                      </span>
                      {d.bait && (
                        <span className="min-w-0 break-words text-[12px] text-tx-3">
                          Planted bait <span className="font-mono break-all text-tx-2">{d.bait}</span> · readers of it join one case. Vigil holds no value and does not check the claim.
                        </span>
                      )}
                      <DecoyTestLine t={d.latest_test} />
                    </li>
                  )
                })}
              </ul>
            </div>
          )}
          {cov.decoys.length > 0 && <DecoyTestForm decoys={cov.decoys.map((d) => d.name)} minutes={cov.test_minutes} onDone={load} />}
        </>
      )}
    </div>
  )
}

/** The threat-hunt workflow's lead list (#4778, #5872, #6588): which findings are insider, decoy or credential leads
 *  and who reads the cases each kind opens. Anyone who can read workflows sees it; a role that may save it
 *  edits it, both kinds in one save. */
function InsiderLeadsPanel() {
  const canWrite = useAuth().can('put /api/workflows/threat-hunt/insider-leads')
  const failText = useFailText()
  const { names } = useReaderNames()
  const [saved, setSaved] = useState<InsiderLeads | null>(null)
  const [yields, setYields] = useState<InsiderLeadsRead['lead_yield'] | null>(null)
  const [draft, setDraft] = useState<Record<LeadKind, LeadDraft>>({ insider: toDraft(EMPTY_LIST), decoy: toDraft(EMPTY_LIST), credential: toDraft(EMPTY_LIST) })
  const [steps, setSteps] = useState<DecoySteps | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  // the read was refused for a missing permission, in words
  const [readNo, setReadNo] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const take = (l: InsiderLeads) => {
    setSaved(l)
    setDraft({ insider: toDraft(l), decoy: toDraft(l.decoy ?? EMPTY_LIST), credential: toDraft(l.credential ?? EMPTY_LIST) })
    setSteps(l.decoy?.steps ?? null)
  }
  const load = () => {
    setLoadErr(null)
    setReadNo(null)
    workflowApi.insiderLeads().then((r) => { take(r.data); setYields(r.data.lead_yield) }, (e) => {
      const no = readRefused(e, 'the lead list')
      if (no) setReadNo(no); else setLoadErr(errMsg(e))
    })
  }
  useEffect(load, [])
  const save = () => {
    setBusy(true)
    setErr(null)
    workflowApi.setInsiderLeads({ ...fromDraft(draft.insider), decoy: { ...fromDraft(draft.decoy), ...(steps ? { steps } : {}) } as InsiderLeads['decoy'], credential: fromDraft(draft.credential) })
      .then(load, (e) => setErr(failText(e, 'change the lead list'))).finally(() => setBusy(false))
  }
  const text = (list: string[]) => (list.length ? list.join(', ') : 'None')
  const edit = (kind: LeadKind, patch: Partial<LeadDraft>) => setDraft((d) => ({ ...d, [kind]: { ...d[kind], ...patch } }))
  // One kind's matchers and readers: read-only without automation.write.
  const list = (kind: LeadKind) => {
    const view = (kind === 'insider' ? saved : saved?.[kind]) ?? EMPTY_LIST
    if (!canWrite) {
      return (
        <dl className="m-0 grid gap-x-4 gap-y-2 text-[12.5px] [grid-template-columns:max-content_minmax(0,1fr)]">
          <dt className="text-tx-3">Sources</dt><dd className="m-0 min-w-0 break-words text-tx">{text(view.sources)}</dd>
          <dt className="text-tx-3">Rule names</dt><dd className="m-0 min-w-0 break-words text-tx">{text(view.rule_names)}</dd>
          <dt className="text-tx-3">Readers and teams</dt><dd className="m-0 min-w-0 break-words text-tx">{text(names(view.readers, view.teams))}</dd>
        </dl>
      )
    }
    const d = draft[kind]
    const on = lines(d.sources).length + lines(d.rule_names).length > 0
    return (
      <>
        <Field label="Sources" textarea mono rows={3} value={d.sources} onChange={(v) => edit(kind, { sources: v })} placeholder="One per line" hint="A finding whose data source is exactly one of these is a lead." />
        <Field label="Rule names" textarea rows={3} value={d.rule_names} onChange={(v) => edit(kind, { rule_names: v })} placeholder="One per line" hint="A finding titled one of these, in any letter case, is a lead. A rule name beats a source." />
        <div className="flex flex-col gap-1.5">
          <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">Who reads the cases</span>
          <ReaderPicker readers={d.readers} readerTeams={d.teams} onReaders={(readers) => edit(kind, { readers })} onTeams={(teams) => edit(kind, { teams })} />
          <span className="text-[11px] text-tx-3">{on ? 'Needs at least one person or team.' : 'Kept for when a source or rule name is added.'}</span>
        </div>
      </>
    )
  }
  return (
    <section className="flex flex-col gap-3 rounded-[14px] border border-line bg-bg-1 px-[18px] py-4" aria-label="Insider leads">
      <div className="flex flex-col gap-1">
        <h3 className="m-0 text-[13px] leading-[1.35] text-tx" style={{ fontWeight: 650 }}>Insider leads</h3>
        <p className="m-0 text-[12px] leading-[1.45] text-tx-3">
          Which findings count as insider leads, and who reads the restricted cases they open. With no sources or rule names, automatic start is off.
          A restricted hunt started by hand opens its case to you and these readers. Hunt memory on a restricted case stays with the case’s readers.
        </p>
        <p className="m-0 text-[12px] leading-[1.45] text-tx-3">
          Beside each entry is what it yielded, if you read that kind’s cases. Counts start with this release: leads from before it are not counted.
        </p>
      </div>
      {readNo && <p className="m-0 text-[12px] text-tx-3">The lead list is not shown. {readNo}</p>}
      {loadErr && <p role="alert" className="m-0 text-[12px] text-[var(--poor)]">Couldn’t load the lead list: {loadErr} <button className="btn ghost" onClick={load}>Retry</button></p>}
      {!loadErr && !readNo && !saved && <p className="m-0 text-[12px] text-tx-3">Loading…</p>}
      {saved && (
        <>
          {list('insider')}
          {yields && <LeadYield rows={yields.insider} />}
          <div className="flex flex-col gap-1 border-t border-line pt-3" role="group" aria-labelledby="decoy-leads-title">
            <h3 id="decoy-leads-title" className="m-0 text-[13px] leading-[1.35] text-tx" style={{ fontWeight: 650 }}>Decoy leads</h3>
            <p className="m-0 text-[12px] leading-[1.45] text-tx-3">
              Findings that report a decoy read start a hunt on the agent or account that read it, else the source address it came from. A source or rule name is on one kind only.
            </p>
            <ul className="m-0 flex list-disc flex-col gap-0.5 pl-4 text-[12px] leading-[1.45] text-tx-2">
              <li>Decoy cases are read only by these readers.</li>
              <li>A decoy hunt’s brief leaves out the finding’s description.</li>
              <li>Vigil cannot redact a decoy value it does not know.</li>
            </ul>
          </div>
          {list('decoy')}
          {steps && <DecoyStepMap steps={steps} onChange={canWrite ? setSteps : undefined} />}
          {yields && <LeadYield rows={yields.decoy} />}
          <DecoyCoveragePanel />
          <div className="flex flex-col gap-1 border-t border-line pt-3" role="group" aria-labelledby="credential-leads-title">
            <h3 id="credential-leads-title" className="m-0 text-[13px] leading-[1.35] text-tx" style={{ fontWeight: 650 }}>Credential leads</h3>
            <p className="m-0 text-[12px] leading-[1.45] text-tx-3">
              Findings that say an application identity signed in or called from a new source start a quiet hunt on the hypothesis that someone else holds its credential. The hunt takes the finding’s account, else its ARN, else its email, and changes nothing for the identity.
            </p>
          </div>
          {list('credential')}
          {yields?.credential && <LeadYield rows={yields.credential} />}
          {!canWrite && <p className="m-0 text-[12.5px] text-tx-3">Changing this needs a role that can edit workflows and agents.</p>}
          {err && !canWrite && <p role="alert" className="m-0 text-[12px] text-[var(--poor)]">{err}</p>}
          {canWrite && (
            <>
              {err && <p role="alert" className="m-0 text-[12px] text-[var(--poor)]">{err}</p>}
              <div className="flex justify-end">
                <button className="btn primary" disabled={busy || (steps !== null && slowRefused(steps).length > 0)} onClick={save}>{busy ? 'Saving…' : 'Save lead list'}</button>
              </div>
            </>
          )}
        </>
      )}
    </section>
  )
}

const INPUT_CLS = 'w-full bg-bg border border-line rounded-[7px] px-2.5 py-2 text-[13px] text-tx outline-hidden focus:border-accent focus:outline-solid focus:outline-2 focus:outline-accent focus:-outline-offset-1'

function Field({ label, value, onChange, placeholder, textarea, mono, hint, rows = 3 }: {
  label: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
  textarea?: boolean
  mono?: boolean
  hint?: string
  rows?: number
}) {
  const cls = `${INPUT_CLS}${mono ? ' font-mono' : ''}`
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">{label}</span>
      {textarea ? (
        // resize-y + max-w-full: grow vertically only, never wider than the modal
        <textarea className={`${cls} resize-y max-w-full`} rows={rows} value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <input className={cls} value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      )}
      {hint && <span className="text-[11px] text-tx-3">{hint}</span>}
    </label>
  )
}

/** A declared zone to hunt on, or the whole estate. Shown only when the site declares one. */
function ZoneField({ zones, value, onChange }: {
  zones: { name: string; selectors: string[]; description?: string | null }[]
  value: string
  onChange: (v: string) => void
}) {
  const picked = zones.find((z) => z.name === value)
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">Zone</span>
      <select className={INPUT_CLS} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">No zone: the hunt scopes itself from its hypotheses</option>
        {zones.map((z) => <option key={z.name} value={z.name}>{z.name}</option>)}
      </select>
      <span className="text-[11px] text-tx-3 leading-[1.5] break-words">
        {picked
          ? <>Scoped to <span className="font-mono break-all">{picked.selectors.join(', ')}</span>{picked.description ? ` — ${picked.description}` : ''}. Declared blind spots there open as gaps.</>
          : 'A zone from the site files. The hunt queries what its selectors name.'}
      </span>
    </label>
  )
}

/** A model for this hunt only (#7610). The site's assignment is the default and sends nothing. */
function ModelField({ models, assigned, value, onChange, refused }: {
  models: AIModelInfo[]
  assigned: string | null
  value: RunModel | null
  onChange: (v: RunModel | null) => void
  refused: string | null
}) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">Model</span>
      <select className={INPUT_CLS} value={runModelKey(value)} title={value ? runModelWords(value) : undefined} onChange={(e) => onChange(runModelOf(e.target.value))}>
        <option value="">Site assignment{assigned ? ` (${assigned})` : ''}</option>
        {byProvider(models).map(([provider, list]) => (
          <optgroup key={provider} label={provider}>
            {list.map((m) => <option key={m.model_id} value={runModelKey({ provider, model: m.model_id })}>{m.display_name || m.model_id}</option>)}
          </optgroup>
        ))}
      </select>
      <span className="text-[11px] leading-[1.5] break-words" style={{ color: refused ? 'var(--crit)' : 'var(--tx-3)' }} role={refused ? 'alert' : undefined}>
        {refused ?? (value
          ? `Only this hunt runs on ${runModelWords(value)}, at the model’s own default effort, and its cost is checked against this model’s rate. The site’s assignment is unchanged.`
          : 'The model the site assigned to investigations. Pick another to run this one hunt on it.')}
      </span>
    </label>
  )
}

/** Independent looks (#7611): each a full hunt of the same question on one case, blind to the others until they end.
 *  The suggested shape (#7635) and, for one agent, count (#7613) show with their reasons; the person may pick another. */
function LooksField({ value, onChange, named, suggestion, onWide }: { value: number; onChange: (v: number) => void; named: boolean; suggestion: LooksSuggestion | null; onWide?: () => void }) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">Looks</span>
      <select className={INPUT_CLS} value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {LOOK_COUNTS.map((n) => <option key={n} value={n}>{n === 1 ? '1 — one hunt' : `${n} independent looks`}{suggestion?.count === n ? ' (suggested)' : ''}</option>)}
      </select>
      {suggestion && (
        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 min-w-0">
          <span className="text-[12px] leading-[1.5] break-words text-tx-2 min-w-0">{suggestionLine(suggestion)}</span>
          {suggestion.shape === 'wide_hunt' && onWide && (
            <button type="button" className="btn ghost" onClick={(e) => { e.preventDefault(); onWide() }}>Open the wide-hunt form</button>
          )}
        </span>
      )}
      <span className="text-[11px] leading-[1.5] break-words text-tx-3">
        {value === 1
          ? 'One hunt. More looks run the same question as separate hunts on one case, none seeing another’s work until they end.'
          : `${value} hunts of this question on one case, each with these limits, none seeing another’s work. ${named ? 'The model above is look 1’s; each' : 'Each'} other look takes a model the site assigns that no earlier look used, and shares one when none is left.`}
        {' '}{SEQUENCE_LINE}
      </span>
    </label>
  )
}

/** uses the console's .drop-menu, not the native datalist chrome */
function ComboField({ label, value, onChange, placeholder, options, hint }: {
  label: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
  options: { id: string; label?: string }[]
  hint?: string
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  const q = value.trim().toLowerCase()
  const filtered = options
    .filter((o) => !q || o.id.toLowerCase().includes(q) || (o.label || '').toLowerCase().includes(q))
    .slice(0, 50)

  useOverlayFocus({
    open: open && filtered.length > 0,
    onClose: () => setOpen(false),
    returnFocusRef: inputRef,
    restoreFocus: 'escape',
    containsTarget: (t) => Boolean(ref.current?.contains(t)),
    label: 'combo-field',
  })

  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-[11px] uppercase tracking-[0.06em] text-tx-3">{label}</span>
      <div className="drop field-drop" ref={ref}>
        <input
          ref={inputRef}
          className={`${INPUT_CLS} font-mono`}
          value={value}
          placeholder={placeholder}
          onChange={(e) => { onChange(e.target.value); setOpen(true) }}
          onFocus={() => setOpen(true)}
          onBlur={(e) => {
            const next = e.relatedTarget as Node | null
            if (open && next && !ref.current?.contains(next)) setOpen(false)
          }}
        />
        {open && filtered.length > 0 && (
          <div className="drop-menu field-menu" role="listbox">
            {filtered.map((o) => (
              <button key={o.id} type="button" role="option" aria-selected={o.id === value} className={o.id === value ? 'sel' : ''} onMouseDown={(e) => { e.preventDefault(); onChange(o.id); setOpen(false) }}>
                <span className="font-mono">{o.id}</span>{o.label ? <span className="text-tx-3"> · {o.label}</span> : null}
              </button>
            ))}
          </div>
        )}
      </div>
      {hint && <span className="text-[11px] text-tx-3">{hint}</span>}
    </label>
  )
}

/** Confirms the run reached the server, then hands off to History rather than
 *  becoming a second live view of it. */
function StartedRun({ runId, onView, onClose }: { runId: string; onView: () => void; onClose: () => void }) {
  const { detail, load } = useRunDetail(runId, true, 'running')
  const rootRef = useRef<HTMLDivElement>(null)
  useEffect(() => { void load() }, [load])
  // Move focus into the confirmation view when the form unmounts so focus does not drop to <body>.
  useEffect(() => { rootRef.current?.focus({ preventScroll: true }) }, [])

  return (
    <div ref={rootRef} tabIndex={-1} className="flex flex-col items-center gap-3.5 text-center outline-hidden">
      <div className="w-11 h-11 rounded-full grid place-items-center bg-ok-dim" style={{ color: 'var(--ok)' }}>
        <Icon name="check" size={22} />
      </div>
      <p className="text-[14.5px] font-semibold">Started</p>
      <p className="text-[12.5px] text-tx-3 leading-[1.5] max-w-[340px]">
        It runs on the server whether this stays open or not. Everything from here — beliefs, evidence, cost and
        any checkpoint it raises — lives in History.
      </p>
      <span className="mono text-[11.5px] text-tx-3 bg-bg-2 border border-line rounded-md px-2.5 py-1">{runId.slice(0, 8)}</span>
      <StartedPreview detail={detail} />
      <div className="flex gap-2.5 w-full pt-1">
        <button className="btn ghost flex-1 justify-center" onClick={onClose}>Close</button>
        <button className="btn primary flex-1 justify-center" onClick={onView}>View in History <Icon name="chevR" size={14} /></button>
      </div>
    </div>
  )
}

/** The first seconds of the run, so Started is a fact about the ledger and not
 *  just about the POST — a hunt raises its approval checkpoint immediately. */
function StartedPreview({ detail }: { detail: WfRunDetail | null }) {
  if (detail === null) {
    return <div className="muted text-[12px] w-full text-left px-3 py-2.5 rounded-[9px] border border-line-soft bg-bg">Waiting for the run to open its ledger…</div>
  }
  const hunt = detail.hunt ?? null
  const open = hunt?.open_checkpoint ?? null
  return (
    <div className="w-full text-left rounded-[9px] border border-line-soft bg-bg px-3 py-2.5">
      <div className="text-[11.5px] font-semibold flex items-center gap-1.5" style={{ color: runStatusColor(detail.status) }}>
        <span className="w-1.5 h-1.5 rounded-full bg-current" />{detail.status}
      </div>
      {open === null && (
        <div className="text-[12px] text-tx-3 leading-[1.5] mt-1.5">
          {hunt ? `Turn ${hunt.iteration} · ${hunt.evidence_count} piece(s) of evidence` : 'No checkpoint raised.'}
        </div>
      )}
      {hunt !== null && <OpenCheckpoint hunt={hunt} />}
    </div>
  )
}

/** Pre-run facts: what a hunt costs at most, and what this deployment cannot answer. */
interface WfLimits {
  /** absent: optional needs nothing answers. The run goes without them and records no gap. */
  capabilities?: { bound: string[]; unbound: string[]; absent?: string[] }
  budgets?: { max_iterations?: number; max_cost_usd?: number; max_wall_ms?: number }
  /** Set when a limit setting is out of range: WORKFLOW_DEFAULT_WALL_SECONDS, or a HUNT_DEFAULT_* on a hunt. */
  wall_note?: string | null
  /** set when a phase's agent is turned off: the server will refuse the run. */
  roles_note?: string | null
  /** exact, zero or unknown — how confidently the model's rate resolved; none (model null) when no model is configured. */
  pricing?: { model: string | null; source: string }
  /** the investigation assignment's display name, which a hunt runs on unless it names another */
  model?: string | null
  /** A wide hunt's: the most parts the site lets it run at once, and what holds it. */
  parts_at_once?: { limit: number; held_by: string }
}

/** The ceiling, not an estimate: per-call cost varies several-fold as the transcript
 *  grows, so a per-turn figure would be invented precision. */
function turnsHint(asked: string, cost: string, limits: WfLimits | null): string {
  const turns = asked.trim() === '' ? limits?.budgets?.max_iterations : Number(asked)
  const cap = cost.trim() === '' ? limits?.budgets?.max_cost_usd : Number(cost)
  const where = cap === undefined || !Number.isFinite(cap) ? '' : ` It stops at $${cap.toFixed(2)} whatever happens.`
  if (turns === undefined) return 'Turns the hunt may take before it stops and reports.'
  return `${turns} turn(s): each is a lead decision, the workers it dispatches and the pass that argues against them.${where}`
}

/** Working time. The cost ceiling is the one this run will actually use. */
function wallHint(bad: boolean, ceiling: number | undefined, hunt: boolean, investigate: boolean, startingMinutes = 90): string {
  if (bad) return 'A whole number of minutes from 1 to 1440.'
  const amount = ceiling !== undefined && Number.isFinite(ceiling) ? ` ($${ceiling.toFixed(2)})` : ''
  const lines = [
    'The limit counts working time, and waits on a person are excused.',
    `The run's cost ceiling${amount} ends the run first if it's reached first.`,
  ]
  if (investigate) lines.push('The agent also stops at 24 turns.')
  if (hunt) {
    lines.push('Keep going may extend it up to twice that limit or 3 hours, whichever is more.')
    // The deployment's hunt wall (HUNT_DEFAULT_WALL_SECONDS), not always 90.
    lines.push(`A limit under ${startingMinutes} minutes shortens the hunt's starting wall.`)
  }
  return lines.join(' ')
}

/** What the run will not be able to look at, said before it costs anything.
 *  The same fact reaches the journal only once the run is over. */
function Blindness({ unbound, investigation = false }: { unbound: string[]; investigation?: boolean }) {
  if (unbound.length === 0) return null
  const blind = unbound.includes('telemetry_search')
  const noun = investigation ? 'investigation' : 'hunt'
  return (
    <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>
      No tool here answers {unbound.join(', ')}.{' '}
      {blind
        ? investigation
          ? 'Without telemetry_search the investigation can read findings and indicators but not the SIEM, and will record the gap.'
          : 'Without telemetry_search the hunt cannot query a SIEM, so it can corroborate nothing and will report that nothing was proven — a fact about this deployment, not about your estate.'
        : `The roles that need it will run without it, and the ${noun} will record the gap.`}
    </div>
  )
}

/** An opt-in source that is not connected: told, but not as a blind spot. */
function Absent({ absent }: { absent: string[] }) {
  if (!absent.some((name) => name.startsWith('intel_'))) return null
  return (
    <div className="text-[12.5px] leading-[1.5] text-tx-3">
      No threat-intel platform such as OpenCTI is connected, so the hunt will not read its actors, indicators or relationships. That is not counted against any verdict.
    </div>
  )
}

/** One belief per line — the same split the server does, so a pasted paragraph
 *  with hard wraps is shown as the beliefs it would really become. */
function parsedHypotheses(text: string): string[] {
  return text.split('\n').map((line) => line.trim()).filter((line) => line !== '')
}

/** The two fragment shapes that turn up: a lead-in ending in a colon, and a
 *  wrapped line that does not start a sentence. */
function looksUnfinished(line: string): boolean {
  return line.endsWith(':') || /^[a-z]/.test(line)
}

/** `type:value`, comma separated — the form the hunt already writes an entity in.
 *  The rule is `subjectRefusal`; `bad` is each refused piece with its reason. */
function parsedSubjects(raw: string): { keys: string[]; bad: string[] } {
  const keys: string[] = []
  const bad: string[] = []
  for (const piece of raw.split(',').map((one) => one.trim()).filter((one) => one !== '')) {
    const why = subjectRefusal(piece)
    if (why === undefined) keys.push(piece)
    else bad.push(`${piece} — ${why}`)
  }
  return { keys, bad }
}

/** What each belief is about, keyed by the belief itself. Editing a statement drops
 *  its subjects, which is the honest outcome: they were about the older claim. */
function subjectsAsked(text: string, held: Record<string, string>): Record<string, string[]> {
  const asked: Record<string, string[]> = {}
  for (const belief of parsedHypotheses(text)) {
    const { keys } = parsedSubjects(held[belief] ?? '')
    if (keys.length > 0) asked[belief] = keys
  }
  return asked
}

function malformedSubjects(text: string, held: Record<string, string>): string[] {
  return parsedHypotheses(text).flatMap((belief) => parsedSubjects(held[belief] ?? '').bad)
}

function HypothesisPreview({
  text,
  subjects,
  onSubject,
}: {
  text: string
  subjects: Record<string, string>
  onSubject: (belief: string, raw: string) => void
}) {
  const beliefs = parsedHypotheses(text)
  if (beliefs.length === 0) return null
  const suspect = beliefs.filter(looksUnfinished).length

  return (
    <div className="hyp-preview">
      <div className="hyp-preview-head">
        This puts <b>{beliefs.length}</b> belief{beliefs.length === 1 ? '' : 's'} on the board, plus the benign
        account as the claim to beat.
      </div>
      <ol className="hyp-preview-list">
        {beliefs.map((belief, at) => {
          const raw = subjects[belief] ?? ''
          const { bad } = parsedSubjects(raw)
          return (
            <li key={at} className={looksUnfinished(belief) ? 'suspect' : undefined}>
              <span className="hyp-preview-n">H{at + 1}</span>
              <span className="hyp-preview-belief">
                <span>{belief}</span>
                <input
                  className={bad.length > 0 ? 'hyp-preview-subject bad' : 'hyp-preview-subject'}
                  value={raw}
                  onChange={(e) => onSubject(belief, e.target.value)}
                  placeholder="About — host:dev-830, ip:45.77.53.176"
                  aria-label={`What H${at + 1} is about`}
                />
                {bad.length > 0 && (
                  <span className="hyp-preview-bad">
                    {bad.join('; ')}
                  </span>
                )}
              </span>
            </li>
          )
        })}
      </ol>
      {suspect > 0 && (
        <div className="hyp-preview-warn">
          {suspect === 1 ? 'One line reads' : `${suspect} lines read`} as a fragment rather than a claim — a
          wrapped sentence, or a lead-in. One belief per line: join the wrapped ones up, and drop anything that
          is not a claim the hunt can argue against.
        </div>
      )}
    </div>
  )
}

/** An unpriced model cannot be held to a cost ceiling, so the hunt stops a few
 *  calls in. Said here, before the spend, rather than after it. */
// The server's no_llm_provider_configured message, word for word.
const NO_PROVIDER = 'No LLM provider is configured. Add one in Settings › AI models, then try again.'

function Unpriced({ pricing, error }: { pricing?: { model: string | null; source: string }; error?: string | null }) {
  // said once: a refused start already shows the same words above
  if (pricing?.source === 'none') {
    return error === NO_PROVIDER ? null : (
      <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{NO_PROVIDER}</div>
    )
  }
  if (pricing === undefined || pricing.source !== 'unknown') return null
  return (
    <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>
      Nothing here can price {pricing.model}, so the hunt cannot hold itself to a cost
      ceiling and will stop after its first few calls rather than run uncosted. Set a rate
      for it, or pick a model that has one, before starting.
    </div>
  )
}

/** What `/workflows/threat-hunt/coverage` answers. Every status carries
 *  `coverage`, one row per asked key and T-ID with its entries, newest first, and
 *  `due_at` (null when due now). `in_flight` arrives on `running`, a `proposal` on
 *  the other two. The proposal is an execute body as-is. */
interface HuntProposal {
  hypothesis: string
  hypothesis_subjects: Record<string, string[]>
  approve_hypotheses?: boolean
}
interface InFlightRow {
  run_id: string
  status: string
  matched_keys: string[]
  matched_techniques: string[]
}
interface CoverageEntry {
  outcome: string | null
  method: 'hunt' | 'case' | 'reopen'
  trust: 'agent' | 'analyst'
  concluded_by: string | null
  concluded_at: string
  investigation_kind: string | null
  investigation_id: string | null
  run_id: string | null
  reason: string | null
}
interface KeyCoverage {
  key: string
  due_at: string | null
  entries: CoverageEntry[]
  entries_total: number
}
interface HuntCoverage {
  status: 'running' | 'concluded' | 'uncovered'
  keys: string[]
  techniques: string[]
  matched_keys: string[]
  unmatched_keys: string[]
  matched_techniques: string[]
  unmatched_techniques: string[]
  in_flight?: InFlightRow[]
  coverage: KeyCoverage[]
  proposal?: HuntProposal
}

/** Each asked key and T-ID: when it falls due, then the entries that decided it,
 *  newest first. A key with no entry is due now and says so. */
function KeyCoverageList({ coverage }: { coverage: KeyCoverage[] }) {
  return (
    <ul className="flex flex-col gap-2 text-[12px] leading-[1.5]" style={{ margin: 0, paddingLeft: 0 }} aria-label="Coverage by key">
      {coverage.map((row) => (
        <li key={row.key} className="flex flex-col gap-0.5 min-w-0" data-testid="coverage-key">
          <div className="flex items-baseline gap-2 flex-wrap min-w-0">
            <span className="font-mono break-all">{row.key}</span>
            <span className={row.due_at ? 'text-tx-3' : undefined}>
              {row.due_at ? `covered until ${utcDay(row.due_at)}` : 'due now'}
            </span>
          </div>
          {row.entries.length === 0 ? (
            <div className="text-tx-3 pl-3">Never checked</div>
          ) : (
            <ul className="flex flex-col text-tx-2" style={{ margin: 0, paddingLeft: 12 }}>
              {row.entries.map((e, at) => (
                <li key={at} className="flex items-center gap-x-2 flex-wrap min-w-0">
                  <span>{e.method === 'reopen' ? 'reopened' : (e.outcome ?? '—').replace('_', ' ')}</span>
                  <span className="text-tx-3">
                    {e.method}
                    {' · '}
                    {e.concluded_by ? `${e.concluded_by} (${e.trust})` : e.trust}
                    {' · '}
                    <span title={fmtStarted(e.concluded_at)}>{ago(e.concluded_at)}</span>
                    {e.reason ? ` · ${e.reason}` : ''}
                  </span>
                  {e.run_id ? <RunLink runId={e.run_id} /> : e.method === 'case' && e.investigation_id ? <span className="font-mono text-tx-3">{e.investigation_id}</span> : null}
                </li>
              ))}
              {row.entries_total > row.entries.length && (
                <li className="text-tx-3">{(row.entries_total - row.entries.length).toLocaleString()} older not shown</li>
              )}
            </ul>
          )}
        </li>
      ))}
    </ul>
  )
}

/** The `?run=` deep link WorkflowsScreen already honours; following it swaps the
 *  catalog, and this modal with it, for the run. */
function RunLink({ runId }: { runId: string }) {
  return (
    <Link to={{ search: `?run=${encodeURIComponent(runId)}` }} className="font-mono underline">
      {runId.slice(0, 8)}
    </Link>
  )
}

/** Report in, one of three answers out. Owns only the report text and the answer:
 *  the hypothesis, subjects and approve state stay in RunModal, which is why the
 *  two prefill actions hand a proposal back up rather than posting anything. Errors
 *  land in the modal's one error slot, and only the existing Run button executes. */
function CoveragePanel({ entityKeys, onError, onProposal }: {
  entityKeys: string[]
  onError: (msg: string | null) => void
  onProposal: (p: HuntProposal) => void
}) {
  const [report, setReport] = useState('')
  const [answer, setAnswer] = useState<HuntCoverage | null>(null)
  const [checking, setChecking] = useState(false)
  const [extended, setExtended] = useState<Record<string, 'sending' | 'sent'>>({})

  const canCheck = !checking && (report.trim() !== '' || entityKeys.length > 0)
  // A check can run on typed subjects alone, but an extend with nothing to say is no directive.
  const canExtend = report.trim() !== ''

  const check = async () => {
    setChecking(true)
    onError(null)
    try {
      const res = await workflowApi.checkCoverage({
        ...(report.trim() && { report: report.trim() }),
        ...(entityKeys.length > 0 && { entity_keys: entityKeys }),
      })
      setAnswer(res.data as HuntCoverage)
      setExtended({})
    } catch (e) {
      onError(errMsg(e))
      setAnswer(null) // the old answer was about a different report
    }
    setChecking(false)
  }

  // One directive of kind extend, carrying the report text, against the run that already covers it.
  const extend = (runId: string) => {
    setExtended((held) => ({ ...held, [runId]: 'sending' }))
    workflowApi.steer(runId, 'extend', report.trim())
      .then(() => setExtended((held) => ({ ...held, [runId]: 'sent' })))
      .catch((e) => {
        onError(errMsg(e))
        setExtended((held) => { const next = { ...held }; delete next[runId]; return next })
      })
  }

  const verdict = (a: HuntCoverage) => {
    switch (a.status) {
      case 'running':
        return (
          <>
            <div className="text-[12.5px] leading-[1.5]">Already being hunted. Extend a run with this report rather than starting another.</div>
            <ul className="flex flex-col gap-1.5 text-[12px] leading-[1.5]" style={{ margin: 0, paddingLeft: 0 }} aria-label="In-flight hunts">
              {(a.in_flight ?? []).map((row) => {
                const state = extended[row.run_id]
                return (
                  <li key={row.run_id} className="flex items-center gap-2 flex-wrap">
                    <RunLink runId={row.run_id} />
                    <span className="text-tx-3">{row.status}</span>
                    <span className="font-mono text-tx-3">{[...row.matched_keys, ...row.matched_techniques].join(', ')}</span>
                    <button
                      className="btn ghost"
                      disabled={!canExtend || state !== undefined}
                      title={canExtend ? undefined : 'Paste the report to extend with'}
                      aria-label={`Extend ${row.run_id.slice(0, 8)}`}
                      onClick={() => extend(row.run_id)}
                    >
                      {state === 'sent' ? 'Extended' : state === 'sending' ? 'Extending…' : 'Extend'}
                    </button>
                  </li>
                )
              })}
            </ul>
          </>
        )
      case 'concluded':
        return (
          <>
            <div className="text-[12.5px] leading-[1.5]">Every key is covered by a recent check. Reopen puts the proposal in the form below; Run starts it.</div>
            {a.proposal && (
              <div><button className="btn ghost" onClick={() => onProposal(a.proposal as HuntProposal)}>Reopen</button></div>
            )}
          </>
        )
      case 'uncovered':
        return (
          <>
            <div className="text-[12.5px] leading-[1.5]">At least one key is due for a hunt. Use proposal fills the form below; Run starts it.</div>
            {a.proposal && (
              <div><button className="btn ghost" onClick={() => onProposal(a.proposal as HuntProposal)}>Use proposal</button></div>
            )}
          </>
        )
      default: {
        const never: never = a.status
        return never
      }
    }
  }

  return (
    <div className="flex flex-col gap-2.5 p-3 rounded border border-line">
      <Field
        label="Report"
        value={report}
        onChange={setReport}
        placeholder="Paste a threat report — STIX JSON or text with indicators and T-IDs…"
        textarea
        hint="Checks whether its indicators are being hunted now, were checked recently enough to stand, or are due. Read-only: nothing starts until you press Run."
      />
      <div className="flex justify-end">
        <button className="btn ghost" disabled={!canCheck} style={{ opacity: canCheck ? 1 : 0.5 }} onClick={check}>
          {checking ? 'Checking…' : 'Check coverage'}
        </button>
      </div>
      {answer && (
        <div className="flex flex-col gap-2" data-testid="coverage-answer" data-status={answer.status}>
          <div className="text-[11px] uppercase tracking-[0.06em] text-tx-3">Coverage · {answer.status}</div>
          {verdict(answer)}
          <KeyCoverageList coverage={answer.coverage ?? []} />
        </div>
      )}
    </div>
  )
}

/** A stopped run's inputs, carried into the form so running it again needs no retyping (#5672). */
export interface RunSeed {
  caseId?: string
  hypothesis?: string
  /** Per-claim subject keys, exactly as the run stored them. */
  subjects?: Record<string, string[]>
  /** A declared zone to prefill the zone picker with (#6536). */
  zone?: string
  iterations?: number
  maxCost?: number
  maxWall?: number
  /** What the last run reported, shown read-only above the prefilled fields. */
  reported?: string
  /** Text the run reads as material, kept on its case as `documentName` once it starts. */
  document?: string
  documentName?: string
  /** What the seed left out and why, shown above the fields. */
  note?: string
  /** A wide hunt's objective, declared zones and parts at once (#7609). */
  objective?: string
  zones?: string[]
  maxParts?: number
}

/** The wide-hunt workflow as a hand-off opens it (#7639). */
export const WIDE_HUNT_WF = { id: 'wide-hunt', name: 'Wide hunt', huntLike: false, runKind: 'wide_hunt' }

/** A hunt start's scope as the wide-hunt form's seed (#7639): its Case, hypothesis lines and their
 *  subjects, zone, objective and limits, the same from the Run form and from /hunt. */
export function wideHuntSeed(from: {
  caseId?: string
  hypothesis?: string
  subjects?: Record<string, string[]>
  zone?: string
  objective?: string
  maxCost?: number
  maxWall?: number
}): RunSeed {
  return {
    caseId: from.caseId?.trim() || undefined,
    hypothesis: from.hypothesis?.trim() || undefined,
    subjects: from.subjects && Object.keys(from.subjects).length > 0 ? from.subjects : undefined,
    zones: from.zone ? [from.zone] : undefined,
    objective: from.objective?.trim() || undefined,
    maxCost: from.maxCost,
    maxWall: from.maxWall,
  }
}

const seeded = (n: unknown) => (typeof n === 'number' && Number.isFinite(n) ? String(n) : '')

interface RunModalProps {
  wf: Pick<Workflow, 'id' | 'name' | 'huntLike' | 'runKind'>
  /** One agent on its own: there is no claim to test, and the run opens straight in Watch it run. */
  agent?: boolean
  /** The form's starting values; empty without one. */
  seed?: RunSeed
  onStarted: () => void
  onWatch?: (runId: string) => void
  onClose: () => void
}

/** Run a workflow — collects a target, starts it on the agent layer, then hands
    off to History, which reports phases, beliefs and anything the run waits on.
    A wide hunt has its own form: a scope and shared limits rather than a target. */
export function RunModal(props: RunModalProps) {
  return props.wf.runKind === 'wide_hunt' ? <WideHuntStart {...props} /> : <RunTarget {...props} />
}

/** A wide hunt's start (#7609): objective, Case, scope (declared zones and Entity Keys per
 *  hypothesis) and the limits every part shares. Opens filled from `seed`. */
function WideHuntStart({ wf, seed, onStarted, onWatch, onClose }: RunModalProps) {
  const [objective, setObjective] = useState(seed?.objective ?? '')
  const [caseId, setCaseId] = useState(seed?.caseId ?? '')
  const [hypothesis, setHypothesis] = useState(seed?.hypothesis ?? '')
  const [subjects, setSubjects] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(seed?.subjects ?? {}).map(([line, keys]) => [line, keys.join(', ')])))
  const [picked, setPicked] = useState<string[]>(seed?.zones ?? (seed?.zone ? [seed.zone] : []))
  const [maxCost, setMaxCost] = useState(seeded(seed?.maxCost))
  const [maxWall, setMaxWall] = useState(seeded(seed?.maxWall))
  const [maxParts, setMaxParts] = useState(seeded(seed?.maxParts))
  const [zones, setZones] = useState<{ name: string; selectors: string[]; description?: string | null }[] | null>(null)
  const [caseOpts, setCaseOpts] = useState<{ id: string; label: string }[]>([])
  const [limits, setLimits] = useState<WfLimits | null>(null)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [startedId, setStartedId] = useState<string | null>(null)
  const failText = useFailText()
  const mayRun = useAuth().can('post /api/workflows/{workflow_id}/execute')

  useEffect(() => {
    let cancelled = false
    // The same zone source the hunt's Zone field reads: the applied site's.
    configApi.getSite().then((r) => { if (!cancelled) setZones(r.data.declared ? r.data.zones ?? [] : []) }).catch(() => { if (!cancelled) setZones([]) })
    casesApi.getAll().then((r) => {
      if (!cancelled) setCaseOpts(r.data.cases.filter((c): c is typeof c & { case_id: string } => Boolean(c.case_id)).map((c) => ({ id: c.case_id, label: c.title || '' })))
    }).catch(() => {})
    workflowApi.preflight(wf.id).then((r) => { if (!cancelled) setLimits(r.data as WfLimits) }).catch(() => {})
    return () => { cancelled = true }
  }, [wf.id])

  const cost = Number(maxCost)
  const costBad = maxCost.trim() !== '' && (!Number.isFinite(cost) || cost <= 0 || cost > 100)
  const wall = Number(maxWall)
  const wallBad = maxWall.trim() !== '' && (!Number.isInteger(wall) || wall < 1 || wall > 1440)
  const parts = Number(maxParts)
  const partsBad = maxParts.trim() !== '' && (!Number.isInteger(parts) || parts < 1)
  const site = limits?.parts_at_once?.limit
  const asked = subjectsAsked(hypothesis, subjects)
  const malformed = malformedSubjects(hypothesis, subjects)
  const canRun = mayRun && !costBad && !wallBad && !partsBad && !starting
  const toggle = (name: string) => setPicked((held) => (held.includes(name) ? held.filter((z) => z !== name) : [...held, name]))

  const partsHint = partsBad
    ? 'A whole number of at least 1.'
    : site === undefined
      ? 'Held to the site’s limit on agents running together, minus one kept for alerts.'
      : maxParts.trim() && parts > site
        ? `${parts} asked, but the site holds it to ${site}: its limit on agents running together, minus one kept for alerts.`
        : `At most ${site} here: the site’s limit on agents running together, minus one kept for alerts. Blank takes ${site}.`

  const run = async () => {
    if (parsedHypotheses(hypothesis).length === 0) {
      setError('A wide hunt tests what you state. Put at least one hypothesis in, one per line; each part tests one of them.')
      return
    }
    if (malformed.length > 0) {
      setError(`Fix or remove these subjects before running: ${malformed.join('; ')}.`)
      return
    }
    const cid = pickId(caseId, caseOpts)
    if (cid === null) {
      setError(`“${caseId.trim()}” is not one case. Pick it from the list, or paste its ID.`)
      return
    }
    setStarting(true)
    setError(null)
    try {
      const res = await workflowApi.execute(wf.id, {
        hypothesis: hypothesis.trim(),
        ...(objective.trim() && { context: objective.trim() }),
        ...(cid && { case_id: cid }),
        ...(picked.length > 0 && { zones: picked }),
        ...(Object.keys(asked).length > 0 && { hypothesis_subjects: asked }),
        ...(maxCost.trim() && { max_cost_usd: cost }),
        ...(maxWall.trim() && { max_wall_minutes: wall }),
        ...(maxParts.trim() && { max_parts: parts }),
      })
      const started = (res.data as { run_id?: string })?.run_id ?? null
      setStarting(false)
      if (started !== null && onWatch) onWatch(started)
      else if (started === null) onStarted()
      else setStartedId(started)
    } catch (e) {
      setError(failText(e, 'start agent runs'))
      setStarting(false)
    }
  }

  if (startedId !== null) {
    return (
      <Popup open onClose={onClose} title={`Run · ${wf.name}`}>
        <StartedRun runId={startedId} onView={onStarted} onClose={onClose} />
      </Popup>
    )
  }

  return (
    <Popup open onClose={onClose} title={`Run · ${wf.name}`}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] text-tx-3 leading-[1.5]">
          A lead splits the scope into parts, starts a threat hunt on each a few at a time, passes facts between them and gives one answer, all inside the limits below. Each part tests one hypothesis on one zone or on Entity Keys from the scope.
        </p>
        {error && <div className="text-[12.5px] leading-[1.5]" role="alert" style={{ color: 'var(--crit)' }}>{error}</div>}
        {seed?.note && <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{seed.note}</div>}
        {limits?.roles_note && <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{limits.roles_note}</div>}
        <Field label="Objective" value={objective} onChange={setObjective} placeholder="Find each host this intruder’s account reached…" textarea />
        <ComboField label="Case ID" value={caseId} onChange={setCaseId} placeholder="case-2026-0142" options={caseOpts} hint="The parts run on this Case, and the answer comes back onto it." />
        <fieldset className="flex flex-col gap-1.5 m-0 p-0 border-0 min-w-0">
          <legend className="text-[11px] uppercase tracking-[0.06em] text-tx-3 mb-1.5">Zones</legend>
          {zones === null
            ? <span className="text-[11px] text-tx-3">Reading the site’s zones…</span>
            : zones.length === 0
              ? <span className="text-[11px] text-tx-3 leading-[1.5]">The applied site declares no zones. Name Entity Keys on each hypothesis below.</span>
              : (
                <div className="flex flex-col gap-1">
                  {zones.map((z) => (
                    <label key={z.name} className="flex items-start gap-2 text-[12.5px] leading-[1.5] text-tx-2 cursor-pointer min-w-0">
                      <input type="checkbox" className="mt-1" checked={picked.includes(z.name)} onChange={() => toggle(z.name)} />
                      <span className="min-w-0 break-words">
                        <b className="text-tx font-semibold">{z.name}</b>{' '}
                        <span className="font-mono break-all text-[11.5px]">{z.selectors.join(', ')}</span>
                        {z.description ? ` — ${z.description}` : ''}
                      </span>
                    </label>
                  ))}
                </div>
              )}
          {zones !== null && zones.length > 0 && <span className="text-[11px] text-tx-3">Each zone picked is part of the scope; a part may take one.</span>}
        </fieldset>
        <Field
          label="Hypotheses"
          value={hypothesis}
          onChange={setHypothesis}
          placeholder="The intruder’s account logged on to another host…"
          textarea
          hint="One per line. Say what each is about below: those Entity Keys are part of the scope too."
        />
        <HypothesisPreview text={hypothesis} subjects={subjects} onSubject={(belief, raw) => setSubjects((held) => ({ ...held, [belief]: raw }))} />
        <Field
          label="Cost limit"
          value={maxCost}
          onChange={setMaxCost}
          placeholder="30.00"
          hint={costBad ? 'A dollar amount above 0 and no more than 100.' : 'For the lead and every part together. Each part’s ceiling comes out of what remains, and a running hunt can go over its ceiling by about one model call.'}
        />
        <Field
          label="Time limit"
          value={maxWall}
          onChange={setMaxWall}
          placeholder="180"
          hint={wallBad ? 'Whole minutes from 1 to 1440.' : 'Minutes for the whole wide hunt; no part may ask for more than is left.'}
        />
        <Field label="Parts at once" value={maxParts} onChange={setMaxParts} placeholder={site !== undefined ? String(site) : ''} hint={partsHint} />
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={!canRun} onClick={run}>
            <Icon name="play" /> {starting ? 'Starting…' : 'Run workflow'}
          </button>
        </div>
      </div>
    </Popup>
  )
}

function RunTarget({ wf, agent = false, seed, onStarted, onWatch, onClose }: RunModalProps) {
  const [findingId, setFindingId] = useState('')
  const [caseId, setCaseId] = useState(seed?.caseId ?? '')
  const [context, setContext] = useState('')
  const [hypothesis, setHypothesis] = useState(seed?.hypothesis ?? '')
  const [subjects, setSubjects] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(seed?.subjects ?? {}).map(([line, keys]) => [line, keys.join(', ')])))
  const [approve, setApprove] = useState(false)
  const [restricted, setRestricted] = useState(false)
  const [leadNote, setLeadNote] = useState<string | null>(null) // why the finding gave no proposal
  const [leading, setLeading] = useState(false)
  const [iterations, setIterations] = useState(seeded(seed?.iterations))
  const [maxCost, setMaxCost] = useState(seeded(seed?.maxCost))
  const [maxWall, setMaxWall] = useState(seeded(seed?.maxWall))
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failText = useFailText()
  // false once a refusal has re-read the person: what was typed stays, the start is not offered again
  const { can } = useAuth()
  const mayRun = can('post /api/workflows/{workflow_id}/execute')
  const { notify } = useToast()
  const [startedId, setStartedId] = useState<string | null>(null) // watched in place, rather than closing
  const [limits, setLimits] = useState<WfLimits | null>(null)
  const [findingOpts, setFindingOpts] = useState<{ id: string; label: string }[]>([])
  const [caseOpts, setCaseOpts] = useState<{ id: string; label: string }[]>([])
  // The applied site's zones (#5212): a hunt may take one's selectors as its scope.
  const [zones, setZones] = useState<{ name: string; selectors: string[]; description?: string | null }[]>([])
  const [zone, setZone] = useState(seed?.zone ?? '')
  // A model for this hunt only; null is the site's assignment.
  const models = useRunModels(wf.huntLike)
  const [runModel, setRunModel] = useState<RunModel | null>(null)
  const [modelRefused, setModelRefused] = useState<string | null>(null)
  const [looks, setLooks] = useState(1)
  // The wide-hunt form this start handed off to (#7639); it replaces this form, and closing it closes both.
  const [wide, setWide] = useState<RunSeed | null>(null)

  useEffect(() => {
    let cancelled = false
    if (wf.runKind === 'hunt') {
      configApi.getSite().then((r) => {
        if (!cancelled && r.data.declared) setZones(r.data.zones ?? [])
      }).catch(() => {})
    }
    findingsApi.getAll({ limit: 50 }).then((r) => {
      if (cancelled) return
      const list = (r.data?.findings || []) as { finding_id: string; title?: string; severity?: string }[]
      setFindingOpts(list.map((f) => ({ id: f.finding_id, label: [f.severity, f.title].filter(Boolean).join(' · ') })))
    }).catch(() => {})
    casesApi.getAll().then((r) => {
      if (cancelled) return
      setCaseOpts(
        r.data.cases
          .filter((c): c is typeof c & { case_id: string } => Boolean(c.case_id))
          .map((c) => ({ id: c.case_id, label: c.title || '' })),
      )
    }).catch(() => {})
    return () => { cancelled = true }
  }, [wf.id])

  // Read again when a model is picked, so pricing is the picked model's; a refusal says why.
  useEffect(() => {
    let cancelled = false
    setModelRefused(null)
    workflowApi.preflight(wf.id, runModel).then((r) => {
      if (!cancelled) setLimits(r.data as WfLimits)
    }).catch((e: unknown) => {
      // only a refusal holds Run; a failed read leaves the start to say why
      if (!cancelled && runModel && (e as { response?: { status?: number } })?.response?.status === 422) setModelRefused(errMsg(e))
    })
    return () => { cancelled = true }
  }, [wf.id, runModel])

  // The backend's own answer, not a list of kinds held here. A hunt-like kind gets
  // the ceilings and the unbound-tool warning. Everything else, root-cause included,
  // gets the finding, case, and context dialog.
  const isHuntLike = wf.huntLike
  const isInvestigate = wf.runKind === 'investigate'
  const turns = Number(iterations)
  const turnsBad = iterations.trim() !== '' && (!Number.isInteger(turns) || turns < 1 || turns > 40)
  const cost = Number(maxCost)
  const costBad = maxCost.trim() !== '' && (!Number.isFinite(cost) || cost <= 0 || cost > 100)
  const wall = Number(maxWall)
  const wallBad = maxWall.trim() !== '' && (!Number.isInteger(wall) || wall < 1 || wall > 1440)

  const params = {
    ...(findingId.trim() && { finding_id: findingId.trim() }),
    ...(caseId.trim() && { case_id: caseId.trim() }),
    ...(context.trim() && { context: context.trim() }),
    ...(hypothesis.trim() && { hypothesis: hypothesis.trim() }),
  }
  const asked = subjectsAsked(hypothesis, subjects)
  const malformed = malformedSubjects(hypothesis, subjects)
  // A turn count says how long to run, never what to run on, so it is not a target.
  const withTurns = {
    ...params,
    ...(isHuntLike && Object.keys(asked).length > 0 && { hypothesis_subjects: asked }),
    ...(isHuntLike && !turnsBad && iterations.trim() && { iterations: turns }),
    ...(isHuntLike && !costBad && maxCost.trim() && { max_cost_usd: cost }),
    ...(!wallBad && maxWall.trim() && { max_wall_minutes: wall }),
    ...(isHuntLike && approve && { approve_hypotheses: true }),
    ...(isHuntLike && restricted && { restricted: true }),
    ...(zones.length > 0 && zone && { zone }),
    ...(isHuntLike && runModel && { model: runModel }),
    ...(isHuntLike && looks > 1 && { looks }),
  }
  // What this start's stakes suggest (#7613): read again as its Case, zone or subjects change.
  const { suggestion: looksSuggestion, pick: pickLooks } = useLooksSuggestion({
    ...(caseId.trim() && { case_id: caseId.trim() }),
    ...(zones.length > 0 && zone && { zone }),
    ...(Object.keys(asked).length > 0 && { hypothesis_subjects: asked }),
    ...(!costBad && maxCost.trim() && { max_cost_usd: cost }),
  }, isHuntLike && !agent, setLooks)
  // Checked on Run, not per keystroke: a button dead through a sentence reads as an argument.
  const needsHypothesis = isHuntLike && hypothesis.trim() === ''
  const canRun = mayRun && Object.keys(params).length > 0 && !turnsBad && !costBad && !wallBad && !modelRefused && !starting

  // The proposal is an execute body already; it lands in the same three fields the
  // operator would have typed, so Run sends it through the same withTurns build.
  const takeProposal = (p: HuntProposal) => {
    setHypothesis(p.hypothesis)
    setSubjects(Object.fromEntries(Object.entries(p.hypothesis_subjects).map(([line, keys]) => [line, keys.join(', ')])))
    setApprove(p.approve_hypotheses === true)
  }

  // The chosen finding's accounts as hypotheses, on a restricted case. A finding that
  // names no account gets the server's reason beside the button.
  const takeLead = async () => {
    const fid = pickId(findingId, findingOpts)
    setLeadNote(null)
    if (!fid) {
      setLeadNote(fid === null ? `“${findingId.trim()}” is not one alert. Pick it from the list, or paste its ID.` : 'Pick a finding first.')
      return
    }
    setLeading(true)
    try {
      const { proposal } = (await workflowApi.leadProposal(fid)).data
      setFindingId(fid)
      takeProposal(proposal)
      setRestricted(proposal.restricted === true)
    } catch (e) {
      setLeadNote(errMsg(e))
    } finally {
      setLeading(false)
    }
  }

  const run = async () => {
    if (needsHypothesis) {
      setError('This run tests a claim you state. Put at least one in Hypothesis — the benign account is added for you.')
      return
    }
    // Refused rather than dropped: a subject that does not reach the run is a
    // verdict nobody can recall later, and silence about it is the worst outcome.
    if (malformed.length > 0) {
      setError(`Fix or remove these subjects before running: ${malformed.join('; ')}.`)
      return
    }
    // The fields invite a title, host or user; the run needs an id. The server takes any
    // id without checking, so a typed title would send the run after an alert that is not there.
    const fid = pickId(findingId, findingOpts)
    const cid = pickId(caseId, caseOpts)
    const notOne = (what: string, typed: string) => `“${typed.trim()}” is not one ${what}. Pick it from the list, or paste its ID.`
    if (fid === null || cid === null) {
      setError(fid === null ? notOne('alert', findingId) : notOne('case', caseId))
      return
    }
    const ids = { ...(fid && { finding_id: fid }), ...(cid && { case_id: cid }) }
    setStarting(true)
    setError(null)
    try {
      // Text the list did not load is asked for by id: an older alert is there, a title or host is not.
      const missing = (e: unknown) => (e as { response?: { status?: number } })?.response?.status === 404
      const absent = async (id: string, opts: { id: string }[], get: (id: string) => Promise<unknown>) =>
        Boolean(id) && !opts.some((o) => o.id === id) && get(encodeURIComponent(id)).then(() => false, (e) => {
          if (missing(e)) return true
          throw e
        })
      const [noFinding, noCase] = await Promise.all([
        absent(fid, findingOpts, findingsApi.getById),
        absent(cid, caseOpts, casesApi.getById),
      ])
      if (noFinding || noCase) {
        setError(noFinding ? notOne('alert', findingId) : notOne('case', caseId))
        setStarting(false)
        return
      }
      const document = seed?.document
      const res = await workflowApi.execute(wf.id, { ...withTurns, ...ids, ...(document && { document }) })
      const started = (res.data as { run_id?: string })?.run_id ?? null
      if (res.data?.looks_error) notify('err', res.data.looks_error)
      // Kept on the case as /hunt does. The run has started, so a failed attach only warns.
      const keptOn = res.data?.case_id
      if (document && keptOn) {
        const name = seed?.documentName ?? 'document.md'
        if (!can('post /api/cases/{case_id}/attachments')) {
          notify('info', `The run started with ${name} as its material, but it was not kept on the case: that needs permission to change cases.`)
        } else {
          await casesApi
            .attachDocument(keptOn, new File([document], name, { type: 'text/markdown' }), { pages: 1 })
            .catch((e: unknown) => notify('err', `The run started, but ${name} could not be kept on the case: ${errMsg(e)}`))
        }
      }
      setStarting(false)
      if (started !== null && onWatch) onWatch(started)
      else if (started === null) onStarted() // nothing to confirm or link to
      else setStartedId(started)
    } catch (e) {
      setError(failText(e, 'start agent runs'))
      setStarting(false)
    }
  }

  if (startedId !== null) {
    return (
      <Popup open onClose={onClose} title={`Run · ${wf.name}`}>
        <StartedRun runId={startedId} onView={onStarted} onClose={onClose} />
      </Popup>
    )
  }

  if (wide) return <RunModal wf={WIDE_HUNT_WF} seed={wide} onStarted={onStarted} onWatch={onWatch} onClose={onClose} />

  return (
    <Popup open onClose={onClose} title={`Run · ${wf.name}`}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] text-tx-3 leading-[1.5]">{agent
          ? `Pick an alert or a case for ${wf.name} to work on, with its own tools. Closing a case where it may, or reopening one, also updates that case's alerts in Elastic without asking. Anything else that would change something outside Vigil still asks a person first.`
          : 'Provide at least one target, then start the run — the agents work it on the server and History reports where it got to. A finding or case gives the run something to work from, and the report comes back onto the case you pick. A run that tests beliefs takes what you state: each line of Hypothesis goes on the board as its own, and the benign explanation goes up beside them as the claim to beat.'}</p>
        {error && <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--crit)' }}>{error}</div>}
        {seed?.note && <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{seed.note}</div>}
        {seed?.reported && (
          <div className="run-reported text-[12.5px] leading-[1.5]">
            <b>What the last run reported</b>
            <span>{seed.reported}</span>
          </div>
        )}
        {isHuntLike && limits?.roles_note && (
          <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{limits.roles_note}</div>
        )}
        {isHuntLike && <Unpriced pricing={limits?.pricing} error={error} />}
        {(isHuntLike || isInvestigate) && (
          <Blindness unbound={limits?.capabilities?.unbound ?? []} investigation={isInvestigate} />
        )}
        {isHuntLike && <Absent absent={limits?.capabilities?.absent ?? []} />}
        <ComboField label="Finding ID" value={findingId} onChange={(v) => { setFindingId(v); setLeadNote(null) }} placeholder="f-20260614-3b5c585e" options={findingOpts} hint={findingOpts.length ? `${findingOpts.length} recent findings — start typing to filter.` : undefined} />
        {isHuntLike && (
          <div className="flex flex-wrap items-center gap-2.5">
            <button className="btn ghost" disabled={leading || !findingId.trim()} onClick={takeLead}>
              {leading ? 'Reading…' : "From finding's account"}
            </button>
            <span className="text-[12px] leading-[1.5]" style={{ color: leadNote ? 'var(--high)' : 'var(--tx-3)' }} data-testid="lead-note">
              {leadNote ?? 'Fills Hypothesis from the lead list and restricts the case: each account’s data movement; for a decoy finding, the agent, account or source address that read it; for a credential finding, whether someone else holds each named identity’s credential.'}
            </span>
          </div>
        )}
        <ComboField label="Case ID" value={caseId} onChange={setCaseId} placeholder="case-2026-0142" options={caseOpts} />
        <Field label="Context" value={context} onChange={setContext} placeholder="Active ransomware on HOST-42…" textarea />
        {isHuntLike && (
          <CoveragePanel entityKeys={Object.values(asked).flat()} onError={setError} onProposal={takeProposal} />
        )}
        {zones.length > 0 && <ZoneField zones={zones} value={zone} onChange={setZone} />}
        {!agent && <Field
          label="Hypothesis"
          value={hypothesis}
          onChange={setHypothesis}
          placeholder="Credentials taken from HOST-42 were reused on another host…"
          textarea
          hint={isHuntLike
            ? 'One belief per line, each a claim the run can argue against. The benign account is added for you as the claim to beat. Say what each one is about below, so its verdict can be found again by that host or address.'
            : undefined}
        />}
        {isHuntLike && (
          <HypothesisPreview
            text={hypothesis}
            subjects={subjects}
            onSubject={(belief, raw) => setSubjects((held) => ({ ...held, [belief]: raw }))}
          />
        )}
        {isHuntLike && (
          <ModelField models={models} assigned={limits?.model ?? null} value={runModel} onChange={setRunModel} refused={modelRefused} />
        )}
        {isHuntLike && (
          <LooksField
            value={looks}
            onChange={pickLooks}
            named={runModel !== null}
            suggestion={looksSuggestion}
            onWide={() => setWide(wideHuntSeed({
              caseId, hypothesis, subjects: asked, zone: zones.length > 0 ? zone : undefined, objective: context,
              maxCost: !costBad && maxCost.trim() ? cost : undefined,
              maxWall: !wallBad && maxWall.trim() ? wall : undefined,
            }))}
          />
        )}
        {isHuntLike && (
          <Field
            label="Turns"
            value={iterations}
            onChange={setIterations}
            placeholder={String(limits?.budgets?.max_iterations ?? 8)}
            hint={turnsBad ? 'A whole number of turns between 1 and 40.' : turnsHint(iterations, maxCost, limits)}
          />
        )}
        {isHuntLike && (
          <Field
            label="Cost ceiling"
            value={maxCost}
            onChange={setMaxCost}
            placeholder={(limits?.budgets?.max_cost_usd ?? 15).toFixed(2)}
            hint={costBad
              ? 'A dollar amount above 0 and no more than 100.'
              : "Checked before each model call, so a run can end above it by the cost of the call it was making (which can include retries). Calls that couldn't be priced (up to 3), calls whose usage had to be estimated, and requests a provider billed but Vigil recorded as nothing aren't fully counted. The allowance starts again when a run resumes. The turn count above is the other ceiling; whichever it reaches first ends the run."}
          />
        )}
        {limits?.wall_note && (
          <div className="text-[12.5px] leading-[1.5]" style={{ color: 'var(--high)' }}>{limits.wall_note}</div>
        )}
        <Field
          label="Time limit"
          value={maxWall}
          onChange={setMaxWall}
          placeholder={String(limits?.budgets?.max_wall_ms != null ? Math.round(limits.budgets.max_wall_ms / 60000) : (isHuntLike || wf.runKind === 'root_cause' ? 90 : 30))}
          hint={wallHint(
            wallBad,
            isHuntLike && !costBad && maxCost.trim() ? cost : limits?.budgets?.max_cost_usd,
            isHuntLike,
            isInvestigate,
            limits?.budgets?.max_wall_ms != null ? Math.round(limits.budgets.max_wall_ms / 60000) : undefined,
          )}
        />
        {isHuntLike && (
          <label className="flex items-start gap-2 text-[12.5px] leading-[1.5] text-tx-2 cursor-pointer">
            <input type="checkbox" className="mt-0.5" checked={restricted} onChange={(e) => setRestricted(e.target.checked)} />
            <span>
              Restricted case. Runs on a new case only you can read, or on the restricted
              case you name — never on the open case that already holds the alert. What the
              hunt remembers stays with the case's readers.
            </span>
          </label>
        )}
        {isHuntLike && (
          <label className="flex items-start gap-2 text-[12.5px] leading-[1.5] text-tx-2 cursor-pointer">
            <input type="checkbox" className="mt-0.5" checked={approve} onChange={(e) => setApprove(e.target.checked)} />
            <span>
              Ask me before it starts. The run puts its board up and waits for approval in
              History rather than approving itself — which is what a run with nobody watching
              has to do, and why nothing asked you last time.
            </span>
          </label>
        )}
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={!canRun} onClick={run}>
            <Icon name="play" /> {starting ? 'Starting…' : agent ? 'Run agent' : 'Run workflow'}
          </button>
        </div>
      </div>
    </Popup>
  )
}

/** A secondary badge for how the run ended, read as the case page reads it (shared/runEnding). The record's outcome wins; a list row
 *  carries none, so it shows the row's own words, labelled as the row's. completed and failed already say what they are. */
function OutcomeBadge({ run, record }: { run: WfRun; record?: ReturnType<typeof recordOf> }) {
  const e = runEnding(run.status, record, run)
  if (!e) return null
  const text = endingText(e)
  const label = !e.disagrees && e.kind !== 'unrecognised' && e.cause ? e.cause.badge : text !== run.status ? text : null
  if (!label) return null
  const alarm = e.disagrees !== null || e.kind === 'unrecognised'
  const title = [e.from === 'row' ? 'From the run’s row' : null, run.reason].filter(Boolean).join(': ')
  return (
    <span className="status ml-2" style={{ background: 'transparent', color: alarm ? 'var(--high)' : 'var(--tx-2)', border: `1px solid ${alarm ? 'var(--high)' : 'var(--line)'}` }} title={title || undefined}>{label}</span>
  )
}

function fmtStarted(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString()
}

function hiddenRunsNote(n: number): string {
  return `${n.toLocaleString()} hidden: ${n === 1 ? 'a run' : 'runs'} on a restricted case you can't read`
}

export function HistoryModal({ wf, onClose }: { wf: Workflow; onClose: () => void }) {
  const [runs, setRuns] = useState<WfRun[]>([])
  // runs on a restricted case you can't read: left out, and counted
  const [hidden, setHidden] = useState(0)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error' | 'refused'>('loading')
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    workflowApi
      .listRuns(wf.id, { limit: 50 })
      .then((res) => {
        if (cancelled) return
        setRuns((res.data?.runs || []) as WfRun[])
        setHidden(Number(res.data?.hidden) || 0)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        const refused = readRefused(e, 'this workflow’s runs')
        setError(refused ?? errMsg(e))
        setPhase(refused ? 'refused' : 'error')
      })
    return () => { cancelled = true }
  }, [wf.id])

  useEffect(() => load(), [load])

  return (
    <Popup open onClose={onClose} title={`History · ${wf.name}`} width="min(1400px, 94vw)">
      {phase === 'loading' && <EmptyState loading compact icon="clock" title="Loading run history…" />}
      {phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t load history" body={error} primary={{ label: 'Retry', onClick: load, icon: 'refresh' }} />}
      {phase === 'refused' && <EmptyState compact icon="lock" title="Run history is not shown" body={error} />}
      {phase === 'ready' && runs.length === 0 && hidden === 0 && <EmptyState compact icon="clock" title="No runs yet" body="Run this workflow to capture execution history, duration, trigger, and cost." />}
      {wf.huntLike && <LooksRecordPanel />}
      {phase === 'ready' && hidden > 0 && (
        <div className="muted text-[12.5px] mb-2">{hiddenRunsNote(hidden)}</div>
      )}
      {phase === 'ready' && runs.length > 0 && (
        <div className="table-wrap">
          <table className="tbl">
            <thead><tr><th /><th>Status</th><th>Started</th><th>Duration</th><th>Trigger</th><th>Cost</th><th /></tr></thead>
            <tbody>
              {runs.map((r) => <RunRow key={r.run_id} run={r} onRemoved={load} onWatch={onClose} />)}
            </tbody>
          </table>
        </div>
      )}
    </Popup>
  )
}

/** One step of a root-cause trace as last written. A name on a step that is not
 *  proven arrives already as [unlinked]. */
interface RootCauseStep {
  step_id: string
  event: string
  who: string
  at: string
  link: string
  artifact: string
  cause_id: string | null
  origin: boolean
  link_status: string
  origin_status: string
  proven: boolean
}
interface RootCauseSearch {
  tool: string
  args: string
  rows?: number
  failed: boolean
}
/** A root-cause run's projection. `recent_searches` is capped; `searches` is the total. */
interface RootCauseView {
  run_kind: 'root_cause'
  status: string
  cost_usd: number | null
  max_cost_usd: number | null
  steps: RootCauseStep[]
  proven: number
  notices: string[]
  searches: number
  recent_searches: RootCauseSearch[]
  /** Why it ended, in the run's words: the verdict line's headline. */
  reason: string | null
  /** Present only for a v3 run that produced a section worth a tab. */
  v3: RootCauseV3 | null
}

interface V3Account {
  alert: { id: string; title: string; observedAt: string } | null
  disposition: string
  exit: string | null
  rootCause: { id: string; label: string; justification: string } | null
  conclusion: string | null
  accounts: { name: string; role: string; usedBy: string[]; seenAs: string[] }[]
}
interface V3Evidence { polarity: string; strength: string; source: string; summary: string; turn: number | null; refs: string[] }
interface V3ChainEvent {
  id: string
  label: string
  status: string
  confidence: number | null
  domain: string
  observedAt: string
  isRoot: boolean
  rootJustification: string
  legitimate: boolean
  boundary: { origin: string; targetDomain: string; reason: string } | null
  tie: { confidence: number | null; inferred: boolean; disputed: boolean } | null
  together: { id: string; label: string; status: string; confidence: number | null }[]
  evidence: V3Evidence[]
}
interface V3Chain { score: number | null; events: V3ChainEvent[]; alternatives: { nodeIds: string[]; score: number | null }[] }
interface V3Timeline {
  events: { id: string; label: string; observedAt: string; onChain: boolean; ranAs: string[]; operatedBy: string[] }[]
  impersonation: { nodeId: string; summary: string }[]
  exonerated: { actor: string; nodeId: string; label: string }[]
}
interface V3Finding { id: string; label: string; status: string; confidence: number | null; domain: string; observedAt: string; lastEvidence: string }
interface V3Targeted { id: string; sourcetype: string; found: boolean; result: string; refs: string[] }
interface RootCauseV3 {
  account: V3Account | null
  chain: V3Chain | null
  timeline: V3Timeline | null
  otherFindings: V3Finding[] | null
  targeted: V3Targeted[] | null
  openQuestions: V3Question[] | null
  moves: V3Move[] | null
  report: string | null
}

const asRec = (v: unknown): Record<string, unknown> | null =>
  (typeof v === 'object' && v !== null && !Array.isArray(v) ? v as Record<string, unknown> : null)
const asStr = (v: unknown): string => (typeof v === 'string' ? v : '')
const asNum = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const asStrs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : [])

function accountOf(v: unknown): V3Account | null {
  const o = asRec(v)
  if (!o) return null
  const alert = asRec(o.alert)
  const root = asRec(o.root_cause)
  const conclusion = asRec(o.conclusion)
  const accounts = Array.isArray(o.accounts) ? o.accounts.flatMap((raw) => {
    const a = asRec(raw)
    if (!a || typeof a.name !== 'string' || a.name === '') return []
    return [{ name: a.name, role: asStr(a.role), usedBy: asStrs(a.usedBy), seenAs: asStrs(a.seenAs) }]
  }) : []
  return {
    alert: alert && typeof alert.title === 'string'
      ? { id: asStr(alert.id), title: alert.title, observedAt: asStr(alert.observedAt) }
      : null,
    disposition: asStr(o.disposition),
    exit: typeof o.exit === 'string' && o.exit ? o.exit : null,
    rootCause: root && (typeof root.id === 'string' || typeof root.label === 'string')
      ? { id: asStr(root.id), label: asStr(root.label), justification: asStr(root.justification) }
      : null,
    conclusion: conclusion && typeof conclusion.text === 'string' ? conclusion.text : null,
    accounts,
  }
}

function evidenceOf(v: unknown): V3Evidence[] {
  if (!Array.isArray(v)) return []
  return v.flatMap((raw) => {
    const e = asRec(raw)
    if (!e) return []
    return [{
      polarity: asStr(e.polarity), strength: asStr(e.strength), source: asStr(e.source),
      summary: asStr(e.summary), turn: asNum(e.turn), refs: asStrs(e.refs),
    }]
  })
}

function chainOf(v: unknown): V3Chain | null {
  const o = asRec(v)
  if (!o || !Array.isArray(o.events)) return null
  const events = o.events.flatMap((raw): V3ChainEvent[] => {
    const e = asRec(raw)
    if (!e || typeof e.id !== 'string' || e.id === '') return []
    const boundary = asRec(e.boundary)
    const tie = asRec(e.tie)
    const together = Array.isArray(e.together) ? e.together.flatMap((item) => {
      const t = asRec(item)
      if (!t || typeof t.id !== 'string') return []
      return [{ id: t.id, label: asStr(t.label), status: asStr(t.status), confidence: asNum(t.confidence) }]
    }) : []
    return [{
      id: e.id, label: asStr(e.label), status: asStr(e.status), confidence: asNum(e.confidence),
      domain: asStr(e.domain), observedAt: asStr(e.observedAt), isRoot: e.isRoot === true,
      rootJustification: asStr(e.rootJustification), legitimate: e.legitimate === true,
      boundary: boundary ? { origin: asStr(boundary.originNodeId), targetDomain: asStr(boundary.targetDomain), reason: asStr(boundary.reason) } : null,
      tie: tie ? { confidence: asNum(tie.confidence), inferred: tie.inferred === true, disputed: tie.disputed === true } : null,
      together, evidence: evidenceOf(e.evidence),
    }]
  })
  const alternatives = Array.isArray(o.alternatives) ? o.alternatives.flatMap((raw) => {
    const a = asRec(raw)
    if (!a) return []
    return [{ nodeIds: asStrs(a.nodeIds), score: asNum(a.score) }]
  }) : []
  return { score: asNum(o.score), events, alternatives }
}

function timelineOf(v: unknown): V3Timeline | null {
  const o = asRec(v)
  if (!o) return null
  const events = Array.isArray(o.events) ? o.events.flatMap((raw) => {
    const e = asRec(raw)
    if (!e || typeof e.id !== 'string' || e.id === '') return []
    return [{ id: e.id, label: asStr(e.label), observedAt: asStr(e.observedAt), onChain: e.onChain === true, ranAs: asStrs(e.ranAs), operatedBy: asStrs(e.operatedBy) }]
  }) : []
  const impersonation = Array.isArray(o.impersonation) ? o.impersonation.flatMap((raw) => {
    const e = asRec(raw)
    if (!e) return []
    return [{ nodeId: asStr(e.nodeId), summary: asStr(e.summary) }]
  }) : []
  const exonerated = Array.isArray(o.exonerated) ? o.exonerated.flatMap((raw) => {
    const e = asRec(raw)
    if (!e) return []
    return [{ actor: asStr(e.actor), nodeId: asStr(e.nodeId), label: asStr(e.label) }]
  }) : []
  return { events, impersonation, exonerated }
}

function findingsOf(v: unknown): V3Finding[] | null {
  if (!Array.isArray(v)) return null
  return v.flatMap((raw) => {
    const e = asRec(raw)
    if (!e || typeof e.id !== 'string' || e.id === '') return []
    return [{ id: e.id, label: asStr(e.label), status: asStr(e.status), confidence: asNum(e.confidence), domain: asStr(e.domain), observedAt: asStr(e.observedAt), lastEvidence: asStr(e.lastEvidence) }]
  })
}

function targetedOf(v: unknown): V3Targeted[] | null {
  if (!Array.isArray(v)) return null
  return v.flatMap((raw) => {
    const e = asRec(raw)
    if (!e) return []
    return [{ id: asStr(e.id), sourcetype: asStr(e.sourcetype), found: e.found === true, result: asStr(e.result), refs: asStrs(e.refs) }]
  })
}

function openRefOf(v: unknown): V3OpenRef | null {
  const r = asRec(v)
  return r && typeof r.id === 'string' && r.id ? { id: r.id, label: asStr(r.label), alert: r.alert === true } : null
}

/** An item that predates the fields it is worded from keeps its text and reads as before. */
function questionsOf(v: unknown): V3Question[] | null {
  if (!Array.isArray(v)) return null
  return v.flatMap((raw) => {
    const e = asRec(raw)
    if (!e || typeof e.text !== 'string' || e.text === '') return []
    const link = asRec(e.link)
    const source = openRefOf(link?.source)
    const target = openRefOf(link?.target)
    const boundary = asRec(e.boundary)
    const refutations = Array.isArray(e.refutations) ? e.refutations.flatMap((item) => {
      const r = asRec(item)
      return r && asStr(r.summary) ? [{ summary: asStr(r.summary), turn: asNum(r.turn) }] : []
    }) : []
    return [{
      kind: asStr(e.kind), id: asStr(e.id), text: e.text,
      refs: Array.isArray(e.refs) ? e.refs.flatMap((r) => openRefOf(r) ?? []) : [],
      onChain: e.onChain === true,
      link: link && source && target ? { kind: asStr(link.kind), source, target, confidence: asNum(link.confidence) } : null,
      event: openRefOf(e.event),
      refutations,
      boundary: boundary ? { origin: openRefOf(boundary.origin), domain: asStr(boundary.domain), reason: asStr(boundary.reason) } : null,
      turn: asNum(e.turn),
      flagged: asStrs(e.flagged),
      question: asStr(e.question),
    }]
  })
}

function movesOf(v: unknown): V3Move[] | null {
  if (!Array.isArray(v)) return null
  return v.flatMap((raw) => {
    const e = asRec(raw)
    if (!e || typeof e.move !== 'string' || e.move === '') return []
    const queries = Array.isArray(e.queries) ? e.queries.flatMap((item) => {
      const q = asRec(item)
      if (!q) return []
      return [{ ref: asStr(q.ref), purpose: asStr(q.purpose), query: asStr(q.query), rows: asNum(q.rows), error: typeof q.error === 'string' && q.error ? q.error : null }]
    }) : []
    const created = Array.isArray(e.created) ? e.created.flatMap((item) => {
      const c = asRec(item)
      return c && asStr(c.id) ? [{ id: asStr(c.id), kind: asStr(c.kind), label: asStr(c.label) }] : []
    }) : []
    const changed = Array.isArray(e.changed) ? e.changed.flatMap((item) => {
      const c = asRec(item)
      const confidence = c ? asNum(c.confidence) : null
      return c && asStr(c.id) && confidence !== null
        ? [{ id: asStr(c.id), status: asStr(c.status), confidence, from: asNum(c.from) ?? confidence, fromStatus: asStr(c.from_status) }]
        : []
    }) : []
    const prediction = asRec(e.prediction)
    return [{
      n: asNum(e.n) ?? 0, move: e.move, targetId: asStr(e.targetId), target: asStr(e.target), reason: asStr(e.reason), queries, created, changed,
      prediction: prediction && asStr(prediction.id) ? { id: asStr(prediction.id), status: asStr(prediction.status) } : null,
      theories: asNum(e.theories), concluded: e.concluded === true,
    }]
  })
}

/** A v3 run's sections, or null when this is a kernel run or none of them can be read.
 *  One section that is the wrong shape is dropped; the others still tab. */
function v3Of(raw: Record<string, unknown>): RootCauseV3 | null {
  if (raw.engine !== 'rootcause-v3') return null
  const timeline = timelineOf(raw.timeline)
  const v3: RootCauseV3 = {
    account: accountOf(raw.account),
    chain: chainOf(raw.chain),
    timeline,
    otherFindings: findingsOf(raw.other_findings),
    targeted: targetedOf(raw.targeted_searches),
    openQuestions: questionsOf(raw.open_questions),
    moves: movesOf(raw.moves),
    report: typeof raw.report === 'string' && raw.report.trim() ? raw.report : null,
  }
  const timelineHas = timeline !== null && (timeline.events.length > 0 || timeline.impersonation.length > 0 || timeline.exonerated.length > 0)
  const any = v3.account !== null || v3.chain !== null || timelineHas
    || (v3.otherFindings?.length ?? 0) > 0 || (v3.targeted?.length ?? 0) > 0
    || (v3.openQuestions?.length ?? 0) > 0 || (v3.moves?.length ?? 0) > 0 || v3.report !== null
  return any ? v3 : null
}

function rootCauseOf(projection: unknown): RootCauseView | null {
  if (typeof projection !== 'object' || projection === null) return null
  const view = projection as Partial<RootCauseView>
  if (view.run_kind !== 'root_cause' || !Array.isArray(view.steps)) return null
  return {
    run_kind: 'root_cause',
    status: typeof view.status === 'string' ? view.status : '',
    cost_usd: typeof view.cost_usd === 'number' ? view.cost_usd : null,
    max_cost_usd: typeof view.max_cost_usd === 'number' ? view.max_cost_usd : null,
    steps: view.steps,
    proven: typeof view.proven === 'number' ? view.proven : 0,
    notices: Array.isArray(view.notices) ? view.notices : [],
    searches: typeof view.searches === 'number' ? view.searches : 0,
    recent_searches: Array.isArray(view.recent_searches) ? view.recent_searches : [],
    reason: typeof view.reason === 'string' && view.reason ? view.reason : null,
    v3: v3Of(projection as Record<string, unknown>),
  }
}

/** Takes a finished run out of History. Two clicks rather than a browser confirm,
 *  since the row is one of fifty. A run in flight is ended with cancel, not this. */
function RemoveRun({ run, onRemoved }: { run: WfRun; onRemoved: () => void }) {
  const [asked, setAsked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const failText = useFailText()
  const may = useAuth().can('delete /api/workflows/runs/{run_id}')

  // a refusal stays said after the re-read takes the control away
  if (IN_FLIGHT.includes(run.status) || (!may && failed === null)) return null

  const remove = () => {
    setBusy(true)
    setFailed(null)
    workflowApi
      .deleteRun(run.run_id)
      .then(() => onRemoved())
      .catch((e) => { setFailed(failText(e, 'remove runs')); setBusy(false); setAsked(false) })
  }

  if (failed !== null) return <span className="text-[11px]" style={{ color: 'var(--crit)' }} title={failed}>{may ? 'failed' : failed}</span>
  if (!asked) {
    return (
      <button className="btn ghost icon" title="Remove this run from History" onClick={() => setAsked(true)}>
        <Icon name="trash" size={13} />
      </button>
    )
  }
  return (
    <span className="flex gap-1.5 items-center">
      <button className="btn ghost text-[11px]" disabled={busy} onClick={remove}>{busy ? 'removing…' : 'remove'}</button>
      <button className="btn ghost text-[11px]" disabled={busy} onClick={() => setAsked(false)}>keep</button>
    </span>
  )
}

/** A run row that lazily fetches its full detail (getRun) when expanded. */
function RunRow({ run, onRemoved, onWatch }: { run: WfRun; onRemoved: () => void; onWatch: () => void }) {
  const [open, setOpen] = useState(false)
  const { detail, dphase, setDphase, load } = useRunDetail(run.run_id, open, run.status)

  const toggle = () => {
    const next = !open
    setOpen(next)
    if (next && dphase === 'idle') {
      setDphase('loading')
      void load()
    }
  }

  // the open detail is fresher than the list: an approval answered below moves the row too
  const status = shownStatus(detail ?? run)
  return (
    <>
      <tr className="clickable" onClick={toggle}>
        <td style={{ width: 24 }}><span className="caret" style={{ transform: open ? 'rotate(90deg)' : 'none' }}><Icon name="chevR" size={13} /></span></td>
        <td>
          <span className="status" style={{ background: 'transparent', color: runStatusColor(status), border: `1px solid ${runStatusColor(status)}55` }}>{status}</span>
          <OutcomeBadge run={run} />
          {run.error && status !== 'rejected' && <span className="ml-2" style={{ color: 'var(--crit)' }} title={run.error}>⚠</span>}
        </td>
        <td className="muted">{fmtStarted(run.started_at)}</td>
        <td className="muted">{fmtDuration(run.duration_ms)}</td>
        <td className="muted">{run.triggered_by || '—'}</td>
        <td className="muted"><Cost usd={run.total_cost_usd} digits={3} /></td>
        <td className="tight" onClick={(e) => e.stopPropagation()}>
          <span className="flex items-center gap-1.5 justify-end">
            {/* closes History as it navigates; the cell above keeps the row from expanding */}
            <Link to={{ search: `?run=${encodeURIComponent(run.run_id)}` }} className="btn ghost no-underline" onClick={onWatch}>
              <Icon name="play" size={13} /> Watch it run
            </Link>
            <RemoveRun run={run} onRemoved={onRemoved} />
          </span>
        </td>
      </tr>
      {open && (
        <tr className="run-detail-row">
          <td colSpan={7}>
            {dphase === 'loading' && <div className="muted" style={{ padding: '10px 4px' }}>Loading run detail…</div>}
            {dphase === 'error' && <div className="muted" style={{ padding: '10px 4px' }}>Couldn’t load run detail.</div>}
            {dphase === 'ready' && detail && <RunDetail d={detail} onSteered={load} />}
          </td>
        </tr>
      )}
    </>
  )
}

/** A hunt that hit its own ceiling and waits to be told what to do next. It is not
 *  a checkpoint and not an ending, so nothing else on the panel reports it. */
function Parked({ hunt }: { hunt: HuntView }) {
  if (hunt.status !== 'parked' || hunt.open_checkpoint) return null
  return (
    <div className="text-[12.5px] leading-[1.5] mt-2" style={{ color: 'var(--high)' }}>
      Stopped and waiting: {hunt.reason || 'the hunt reached one of its own ceilings'}. It keeps
      everything it has found: use <b>Keep going</b> below to let it carry on from here, or
      conclude to have it write up what it has.
    </div>
  )
}

/** H1, H2 … in board order, so a table of records reads as beliefs rather than
 *  hashes. The id stays on the element's title, since the ledger and report use it. */
const HypLabels = createContext<ReadonlyMap<string, string>>(new Map())

function labelsOf(hypotheses: readonly HuntStanding[]): ReadonlyMap<string, string> {
  return new Map(hypotheses.map((h, at) => [h.hypothesis_id, `H${at + 1}`]))
}

/** Falls back to the id rather than hiding a reference the board does not hold: a
 *  link to a hypothesis this projection never carried is worth seeing, not eliding. */
function Hyp({ id }: { id?: string | null }) {
  const labels = useContext(HypLabels)
  if (!id) return <span className="muted">unattributed</span>
  return <span className="hyp-ref" title={id}>{labels.get(id) ?? id}</span>
}

/** What the hunt is asking someone to do — the one thing here somebody acts on. */
function HuntActions({ hunt }: { hunt: HuntView }) {
  const steps = hunt.narrative?.next_steps ?? []
  if (steps.length === 0) return null
  return (
    <div className="hunt-actions">
      <div className="hunt-actions-head">What to do now</div>
      <ol className="hunt-actions-list">
        {steps.map((step, at) => (
          <li key={at}>
            <span className="hunt-actions-n">{at + 1}</span>
            <span>{step}</span>
          </li>
        ))}
      </ol>
    </div>
  )
}

/** Exported for test: the run detail panel is the whole of what a hunt shows an
 *  operator, and driving the screen down to it would test the History modal instead. */
export function RunDetail({ d, onSteered }: { d: WfRunDetail; onSteered: () => void }) {
  const hunt = d.hunt ?? null
  const trace = hunt === null ? rootCauseOf(d.projection) : null
  // A hunt already answers its wait through OpenCheckpoint. A phase gate is an
  // approval row, and only a phase-walking run has one.
  const phaseGated = hunt === null && (d.phases ?? []).some((p) => p.status === 'pending_approval')
  return (
    <div className="run-detail">
      <RunBar d={d} hunt={hunt} trace={trace} onSteered={onSteered} />
      {hunt && <OpenCheckpoint hunt={hunt} />}
      {phaseGated && <PhaseGate runId={d.run_id} onAnswered={onSteered} />}
      {hunt && <Parked hunt={hunt} />}
      {hunt?.reason && !IN_FLIGHT.includes(d.status) && (
        <div className="muted text-[12px] leading-[1.5] mt-2">Why it ended: {hunt.reason}</div>
      )}
      {d.error && d.error !== hunt?.reason && (
        <div className="modal-section">
          {shownStatus(d) === 'rejected'
            ? <h4>Why it was rejected</h4>
            : <h4 style={{ color: 'var(--crit)' }}>Error</h4>}
          <pre className="font-mono text-[11.5px] leading-[1.5] whitespace-pre-wrap m-0" style={shownStatus(d) === 'rejected' ? undefined : { color: 'var(--crit)' }}>{d.error}</pre>
        </div>
      )}
      {trace && <RootCauseTrace trace={trace} />}
      {hunt ? <HuntTabs d={d} hunt={hunt} onReload={onSteered} /> : (
        <RunWithoutHunt d={d} inFlight={IN_FLIGHT.includes(d.status)} />
      )}
      {IN_FLIGHT.includes(d.status) && <Steer runId={d.run_id} hunt={hunt !== null} unbilled={hunt?.unbilled === true} onSteered={onSteered} />}
    </div>
  )
}

/** What the run is doing, and Stop. It sits with the status rather than among the
 *  steering directives, which are only notes the lead reads at its next turn. Under
 *  it, one line saying what the run concluded. */
function RunBar({ d, hunt, trace, onSteered }: { d: WfRunDetail; hunt: HuntView | null; trace: RootCauseView | null; onSteered: () => void }) {
  // The row's total is written only when the run ends; a projection prices it as it goes.
  const cost = hunt?.cost_usd ?? trace?.cost_usd ?? d.total_cost_usd
  const budgets = hunt?.budgets
  const ceiling = budgets?.max_cost_usd ?? trace?.max_cost_usd ?? undefined
  const spent = typeof cost === 'number' && ceiling !== undefined && ceiling > 0
    ? Math.min(100, (cost / ceiling) * 100)
    : null
  const over = typeof cost === 'number' ? fmtOver(cost, ceiling) : ''
  const verdict = verdictOf(d, trace?.reason ?? null)
  const cause = runEnding(d.status, recordOf(d), d)?.cause ?? null
  return (
    <>
      <div className="run-bar">
        <span className="pill" style={{ color: runStatusColor(shownStatus(d)) }}><span className="dot" />{shownStatus(d)}</span>
        <OutcomeBadge run={d} record={recordOf(d)} />
        <span className="mono text-[11.5px] text-tx-3">{d.run_id.slice(0, 13)}</span>
        <span className="flex-1" />
        <div className="meta">
          {hunt && <span>Turn <b>{hunt.iteration}</b>{budgets && ` of ${budgets.max_iterations}`}</span>}
          {hunt?.unbilled === true ? <span className="text-tx-3">not billed</span> : (
            <span><b><Cost usd={cost} /></b>{typeof cost === 'number' && ceiling !== undefined && ` of $${ceiling.toFixed(2)}${fmtOver(cost, ceiling)}`}</span>
          )}
          {spent !== null && hunt?.unbilled !== true && (
            <div className="budget-track" title={over ? `Over the cost ceiling${over}` : `${spent.toFixed(0)}% of the cost ceiling`}>
              <div className="budget-fill" style={{ width: `${spent}%`, ...(over && { background: 'var(--poor)' }) }} />
            </div>
          )}
        </div>
        {IN_FLIGHT.includes(d.status) && (
          <>
            <span className="sep" />
            <StopRun runId={d.run_id} canStop={d.can_stop} onStopped={onSteered} what={d.trigger_context?.run_kind === 'wide_hunt' ? 'wide hunt and its running parts' : 'run'} />
          </>
        )}
      </div>
      {cause && <StopLine cause={cause} raw={d.error || d.reason} />}
      {(verdict.disposition || verdict.headline) && (
        <div className="flex items-center gap-2 min-w-0 pt-2 text-[12.5px]" aria-label="Verdict">
          {verdict.disposition && <span className="chip shrink-0">{verdict.disposition}</span>}
          {verdict.headline && <span className="line-clamp-1 min-w-0 text-tx-2" title={verdict.headline}>{verdict.headline}</span>}
        </div>
      )}
    </>
  )
}

/** What a root-cause trace has recorded and asked so far, off the same poll as the
 *  run. The checked summary below it is still the report; this is how it got there.
 *  A v3 run that produced sections reads them in the hunt's tabs; anything else
 *  stays the kernel table. */
function RootCauseTrace({ trace }: { trace: RootCauseView }) {
  if (trace.v3) return <V3Trace v3={trace.v3} />
  return <KernelRootCause trace={trace} />
}

function KernelRootCause({ trace }: { trace: RootCauseView }) {
  const steps = trace.steps.length
  return (
    <div className="modal-section">
      <h4>Trace</h4>
      <div className="muted text-[11.5px] mb-2">
        {steps} {steps === 1 ? 'step' : 'steps'} · {trace.proven} proven · {trace.searches} {trace.searches === 1 ? 'search' : 'searches'}
      </div>
      {trace.notices.map((text) => (
        <div key={text} className="muted text-[12px] leading-[1.5] mb-2">{text}</div>
      ))}
      {steps === 0 ? (
        <div className="muted text-[12.5px]">No step recorded yet.</div>
      ) : (
        <div className="table-wrap">
          <table className="tbl">
            <thead><tr><th>Step</th><th>Event</th><th>Tied by</th><th>Proof</th></tr></thead>
            <tbody>
              {trace.steps.map((s) => (
                <tr key={s.step_id}>
                  <td className="mono tight" style={{ fontSize: 11 }}>{s.step_id}</td>
                  <td>
                    {s.event}
                    <div className="muted text-[11px]">{s.at}{s.who && ` · ${s.who}`}</div>
                  </td>
                  <td className="muted">{tiedBy(s)}</td>
                  <td className="tight"><span style={{ color: s.proven ? 'var(--ok)' : 'var(--med)' }}>{s.proven ? 'proven' : 'unproven'}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {trace.recent_searches.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4>Latest searches</h4>
          <ul className="text-[12px] mt-1 mb-0" style={{ paddingLeft: 18 }}>
            {trace.recent_searches.map((q, at) => (
              <li key={at}>
                <span className="font-mono">{q.args || q.tool}</span>{' '}
                <span className="muted">{q.failed ? 'failed' : q.rows === undefined ? '—' : `${q.rows} ${q.rows === 1 ? 'row' : 'rows'}`}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/** What a step claims ties it into the trace, and where that claim stands. */
function tiedBy(s: RootCauseStep): string {
  const claims: string[] = []
  if (s.cause_id) claims.push(`link ${s.link || '—'} to ${s.cause_id}: ${s.link_status}`)
  if (s.origin) claims.push(`origin: ${s.origin_status}`)
  return claims.join(' · ') || 'nothing yet'
}

type V3Tab = 'account' | 'chain' | 'timeline' | 'others' | 'targeted' | 'decisions' | 'open' | 'report'

function v3Tabs(v3: RootCauseV3): [V3Tab, string, number | null][] {
  // The count is the event list. Impersonation and exonerated are the lines under it,
  // and they count only when they are the reason the tab is open.
  const timelineCount = v3.timeline === null ? 0
    : v3.timeline.events.length || v3.timeline.impersonation.length + v3.timeline.exonerated.length
  return [
    ...(v3.account ? ([['account', 'Account', null]] as [V3Tab, string, number | null][]) : []),
    ...(v3.chain ? ([['chain', 'Chain', v3.chain.events.length]] as [V3Tab, string, number | null][]) : []),
    ...(timelineCount > 0 ? ([['timeline', 'Timeline', timelineCount]] as [V3Tab, string, number | null][]) : []),
    ...(v3.otherFindings && v3.otherFindings.length > 0 ? ([['others', 'Other findings', v3.otherFindings.length]] as [V3Tab, string, number | null][]) : []),
    ...(v3.targeted && v3.targeted.length > 0 ? ([['targeted', 'Targeted searches', v3.targeted.length]] as [V3Tab, string, number | null][]) : []),
    ...(v3.moves && v3.moves.length > 0 ? ([['decisions', 'Decisions', v3.moves.length]] as [V3Tab, string, number | null][]) : []),
    ...(v3.openQuestions && v3.openQuestions.length > 0 ? ([['open', 'Open questions', v3.openQuestions.length]] as [V3Tab, string, number | null][]) : []),
    ...(v3.report ? ([['report', 'Report', null]] as [V3Tab, string, number | null][]) : []),
  ]
}

/** Where an event chip opens: the chain when the event is on it, else the timeline. Null when neither lists it. */
type EventHome = 'chain' | 'timeline'
function eventHome(v3: RootCauseV3, id: string): EventHome | null {
  if (v3.chain?.events.some((ev) => ev.id === id)) return 'chain'
  if (v3.timeline?.events.some((ev) => ev.id === id)) return 'timeline'
  return null
}

/** Account when that section exists, otherwise the first tab that does. A poll
 *  that drops the open tab falls back the same way rather than showing nothing.
 *  An event chip switches to the tab that lists the event, with that event open. */
function V3Trace({ v3 }: { v3: RootCauseV3 }) {
  const tabs = v3Tabs(v3)
  const [tab, setTab] = useState<V3Tab | null>(null)
  const [focus, setFocus] = useState<string | null>(null)
  const first = tabs[0]
  if (!first) return null
  const shown = tab !== null && tabs.some(([k]) => k === tab) ? tab : first[0]
  const openEvent = (id: string) => {
    const home = eventHome(v3, id)
    if (!home) return
    setFocus(id)
    setTab(home)
  }
  return (
    <div>
      <div className="detail-tabs" role="tablist" aria-label="Root cause views">
        {tabs.map(([k, label, count]) => (
          <button key={k} role="tab" aria-selected={shown === k} className={`tab${shown === k ? ' active' : ''}`} onClick={() => { setFocus(null); setTab(k) }}>
            {label}{count !== null && <span className="mono text-[10.5px] text-tx-3 ml-1.5">{count}</span>}
          </button>
        ))}
      </div>
      <V3Panel tab={shown} v3={v3} focus={focus} onOpenEvent={openEvent} />
    </div>
  )
}

function V3Panel({ tab, v3, focus, onOpenEvent }: { tab: V3Tab; v3: RootCauseV3; focus: string | null; onOpenEvent: (id: string) => void }) {
  switch (tab) {
    case 'account':
      return v3.account ? <AccountTab account={v3.account} /> : null
    case 'chain':
      return v3.chain ? <ChainTab chain={v3.chain} moves={v3.moves ?? []} focus={focus} /> : null
    case 'timeline':
      return v3.timeline ? <TimelineTab timeline={v3.timeline} focus={focus} /> : null
    case 'others':
      return v3.otherFindings ? <FindingsTab findings={v3.otherFindings} /> : null
    case 'targeted':
      return v3.targeted ? <TargetedTab rows={v3.targeted} moves={v3.moves ?? []} /> : null
    case 'decisions':
      return v3.moves ? <DecisionsTab moves={v3.moves} /> : null
    case 'open':
      return v3.openQuestions ? <QuestionsTab questions={v3.openQuestions} homeOf={(id) => eventHome(v3, id)} onOpenEvent={onOpenEvent} /> : null
    case 'report':
      return v3.report ? <div className="py-3"><ReportBody md={v3.report} /></div> : null
    default: {
      const never: never = tab
      return never
    }
  }
}

function TwoLines({ text, className = '' }: { text: string; className?: string }) {
  if (!text) return null
  return <span className={`line-clamp-2 break-words ${className}`} title={text}>{text}</span>
}

/** Header labels are nowrap by default, which lets one word widen the table past
 *  the modal. These wrap inside the fixed column instead. */
function Th({ children }: { children: string }) {
  return <th style={{ whiteSpace: 'normal', padding: '8px 8px' }}>{children}</th>
}

function pct(n: number | null): string {
  return n === null ? '—' : n.toFixed(2)
}

/** UTC, 24-hour, short enough for a column. An unreadable stamp is left as written. */
function fmtAt(iso: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`
}

function standingColor(status: string): string {
  if (status === 'confirmed') return 'var(--ok)'
  if (status === 'ruled-out') return 'var(--crit)'
  return 'var(--med)'
}

function queryOutcome(q: V3Query): string {
  if (q.error) return q.error
  if (q.rows === null) return '—'
  return `${q.rows} ${q.rows === 1 ? 'row' : 'rows'}`
}

function queriesByRef(moves: readonly V3Move[]): Map<string, V3Query> {
  const byRef = new Map<string, V3Query>()
  for (const move of moves) for (const q of move.queries) if (q.ref && !byRef.has(q.ref)) byRef.set(q.ref, q)
  return byRef
}

function AccountTab({ account }: { account: V3Account }) {
  return (
    <div style={{ marginTop: 12 }}>
      {account.alert && (
        <div className="mb-2">
          <div className="text-[13px]">{account.alert.title}</div>
          <div className="muted mono text-[11.5px]">{[account.alert.id, account.alert.observedAt].filter(Boolean).join(' · ')}</div>
        </div>
      )}
      {account.disposition && <div className="text-[12.5px] text-tx-2 leading-[1.5]">{account.disposition}</div>}
      {account.exit && <div className="muted text-[12px] mt-1">Exit {account.exit}</div>}
      {account.rootCause && (
        <div className="text-[12.5px] mt-2">
          <span className="muted text-[11px] uppercase tracking-[0.06em] mr-1.5">Root cause</span>
          {account.rootCause.id && <span className="mono text-[12px] mr-1.5">{account.rootCause.id}</span>}
          {account.rootCause.label}
          {account.rootCause.justification && <div className="muted text-[12px] mt-0.5 whitespace-pre-wrap break-words">{account.rootCause.justification}</div>}
        </div>
      )}
      {account.conclusion && <div className="text-[12.5px] text-tx-2 leading-[1.5] mt-2 whitespace-pre-wrap break-words">{account.conclusion}</div>}
      {account.accounts.length > 0 && (
        <div className="table-wrap">
          <table className="tbl" style={{ tableLayout: 'fixed' }}>
            <thead><tr><Th>Account</Th><Th>Role</Th></tr></thead>
            <tbody>
              {account.accounts.map((a) => {
                const aside = [
                  a.usedBy.length > 0 ? `used by ${a.usedBy.join(', ')}` : '',
                  a.seenAs.length > 0 ? `seen as ${a.seenAs.join(', ')}` : '',
                ].filter(Boolean).join(' · ')
                const role = [a.role, aside].filter(Boolean).join(' · ')
                return (
                  <tr key={a.name}>
                    <td><TwoLines text={a.name} /></td>
                    <td><TwoLines text={role} /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** The boundary sentence the report prints in place of the node's label. */
function eventLabel(ev: V3ChainEvent): string {
  if (!ev.boundary) return ev.label
  const where = ev.boundary.targetDomain || '—'
  const origin = ev.boundary.origin || '—'
  const why = ev.boundary.reason ? `: ${ev.boundary.reason}` : ''
  return `cause of ${origin} believed to be in ${where}${why}`
}

function tieText(tie: V3ChainEvent['tie']): string {
  if (!tie) return '—'
  const bits = [pct(tie.confidence)]
  if (tie.inferred) bits.push('inferred')
  if (tie.disputed) bits.push('disputed')
  return bits.join(' · ')
}

/** Brings the row an event chip opened into view. */
function useScrolledTo(focus: string | null) {
  const row = useRef<HTMLTableRowElement | null>(null)
  useEffect(() => { if (focus) row.current?.scrollIntoView({ block: 'center' }) }, [focus])
  return row
}

function ChainTab({ chain, moves, focus = null }: { chain: V3Chain; moves: V3Move[]; focus?: string | null }) {
  const [open, setOpen] = useState<string | null>(focus)
  const byRef = queriesByRef(moves)
  const focused = useScrolledTo(focus)
  return (
    <div style={{ marginTop: 12 }}>
      <div className="table-wrap">
        <table className="tbl" style={{ tableLayout: 'fixed' }}>
          <colgroup>
            <col style={{ width: '30%' }} />
            <col style={{ width: '12%' }} />
            <col style={{ width: '11%' }} />
            <col style={{ width: '14%' }} />
            <col style={{ width: '18%' }} />
            <col style={{ width: '15%' }} />
          </colgroup>
          <thead><tr><Th>Event</Th><Th>Status</Th><Th>Confidence</Th><Th>Domain</Th><Th>Time</Th><Th>Tie</Th></tr></thead>
          <tbody>
            {chain.events.map((ev) => {
              const label = eventLabel(ev)
              const opened = open === ev.id
              return (
                <Fragment key={ev.id}>
                  <tr ref={ev.id === focus ? focused : undefined} className={`clickable${opened ? ' sel' : ''}`} onClick={() => setOpen(opened ? null : ev.id)}>
                    <td>
                      <button
                        className="btn ghost mono text-[11px]"
                        aria-expanded={opened}
                        title="Show the evidence and the searches it cites."
                        onClick={(e) => { e.stopPropagation(); setOpen(opened ? null : ev.id) }}
                      >
                        {ev.id}
                      </button>
                      <TwoLines text={label} />
                      {ev.legitimate && <div className="muted text-[11px]">legitimate activity, not the attacker</div>}
                      {ev.isRoot && ev.rootJustification && <TwoLines className="muted text-[11px]" text={`why root: ${ev.rootJustification}`} />}
                      {ev.together.map((t) => (
                        <TwoLines key={t.id} className="muted text-[11px]" text={`together with ${t.id} ${t.label} (${t.status} ${pct(t.confidence)})`} />
                      ))}
                    </td>
                    <td><span style={{ color: standingColor(ev.status) }}>{ev.status || '—'}</span></td>
                    <td className="mono">{pct(ev.confidence)}</td>
                    <td><TwoLines text={ev.domain} /></td>
                    <td className="mono" title={ev.observedAt || undefined}><span style={{ whiteSpace: 'nowrap' }}>{fmtAt(ev.observedAt)}</span></td>
                    <td><TwoLines text={tieText(ev.tie)} /></td>
                  </tr>
                  {opened && (
                    <tr>
                      <td colSpan={6} style={{ background: 'var(--bg-2)' }}><ChainOpened ev={ev} byRef={byRef} /></td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
      {chain.alternatives.length > 0 && (
        <div className="mt-3">
          <h4>Alternative chains</h4>
          <ul className="text-[12px] mt-1 mb-0" style={{ paddingLeft: 18 }}>
            {chain.alternatives.map((alt, at) => (
              <li key={at} className="break-words">
                <span className="mono">{alt.nodeIds.join(' ')}</span>
                <span className="muted"> score {pct(alt.score)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

function stance(polarity: string): string {
  if (polarity === 'supports') return 'for'
  if (polarity === 'refutes') return 'against'
  return polarity || '—'
}

function ChainOpened({ ev, byRef }: { ev: V3ChainEvent; byRef: Map<string, V3Query> }) {
  return (
    <div className="py-1" style={{ whiteSpace: 'normal' }}>
      <div className="text-[12.5px] whitespace-pre-wrap break-words">{eventLabel(ev)}</div>
      {ev.evidence.length === 0 && <div className="muted text-[12px] mt-2">No evidence recorded.</div>}
      {ev.evidence.map((item, at) => (
        <div key={at} className="mt-2">
          <div className="text-[12px]">
            <span style={{ color: item.polarity === 'refutes' ? 'var(--crit)' : 'var(--ok)' }}>{stance(item.polarity)}</span>
            {item.strength && <span className="muted"> · {item.strength}</span>}
            {item.source && <span className="muted"> · {item.source}</span>}
            {item.turn !== null && <span className="muted"> · turn {item.turn}</span>}
          </div>
          {item.summary && <div className="text-[12.5px] whitespace-pre-wrap break-words">{item.summary}</div>}
          {item.refs.map((ref) => {
            const q = byRef.get(ref)
            if (!q) return null
            return (
              <div key={ref} className="mt-1">
                {q.purpose && <div className="text-[12px]">{q.purpose}</div>}
                <div className="font-mono text-[11.5px] whitespace-pre-wrap break-words">{q.query}</div>
                <div className="text-[11px]" style={{ color: q.error ? 'var(--high)' : 'var(--tx-3)' }}>{queryOutcome(q)}</div>
              </div>
            )
          })}
        </div>
      ))}
    </div>
  )
}

function TimelineTab({ timeline, focus = null }: { timeline: V3Timeline; focus?: string | null }) {
  const focused = useScrolledTo(focus)
  return (
    <div style={{ marginTop: 12 }}>
      {timeline.events.length > 0 && (
        <div className="table-wrap">
          <table className="tbl" style={{ tableLayout: 'fixed' }}>
            <colgroup>
              <col style={{ width: '18%' }} />
              <col style={{ width: '34%' }} />
              <col style={{ width: '12%' }} />
              <col style={{ width: '18%' }} />
              <col style={{ width: '18%' }} />
            </colgroup>
            <thead><tr><Th>Time</Th><Th>Event</Th><Th>Chain</Th><Th>Ran as</Th><Th>Operated by</Th></tr></thead>
            <tbody>
              {timeline.events.map((ev) => (
                <tr key={ev.id} ref={ev.id === focus ? focused : undefined} className={ev.id === focus ? 'sel' : undefined}>
                  <td className="mono" title={ev.observedAt || undefined}><span style={{ whiteSpace: 'nowrap' }}>{fmtAt(ev.observedAt)}</span></td>
                  <td>
                    <span className="mono text-[11px]">{ev.id}</span>
                    <TwoLines text={ev.label} />
                  </td>
                  <td>{ev.onChain ? <span style={{ color: 'var(--ok)' }}>on chain</span> : <span className="muted">—</span>}</td>
                  <td><TwoLines text={ev.ranAs.join(', ')} /></td>
                  <td><TwoLines text={ev.operatedBy.join(', ')} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {timeline.impersonation.length > 0 && (
        <div className="text-[12.5px] leading-[1.5] mt-3">
          <span className="muted text-[11px] uppercase tracking-[0.06em] mr-1.5">Impersonation</span>
          {timeline.impersonation.map((row, at) => (
            <TwoLines key={at} text={`${row.nodeId}: ${row.summary}`} />
          ))}
        </div>
      )}
      {timeline.exonerated.length > 0 && (
        <div className="text-[12.5px] leading-[1.5] mt-2">
          <span className="muted text-[11px] uppercase tracking-[0.06em] mr-1.5">Exonerated</span>
          {timeline.exonerated.map((row, at) => (
            <TwoLines key={at} text={`${row.actor} for ${row.nodeId} ${row.label}`} />
          ))}
        </div>
      )}
    </div>
  )
}

function FindingsTab({ findings }: { findings: V3Finding[] }) {
  return (
    <ul className="text-[12.5px] leading-[1.5] mt-3 mb-0" style={{ paddingLeft: 18 }}>
      {findings.map((f) => (
        <li key={f.id} className="mb-2">
          <span className="mono text-[11px] mr-1.5">{f.id}</span>
          <TwoLines text={f.label} />
          <div className="muted text-[11.5px]">
            <span style={{ color: standingColor(f.status) }}>{f.status || '—'}</span>
            {' · '}{pct(f.confidence)}
            {f.domain && ` · ${f.domain}`}
            {f.observedAt && ` · ${fmtAt(f.observedAt)}`}
          </div>
          {f.lastEvidence && <TwoLines className="muted text-[11.5px]" text={f.lastEvidence} />}
        </li>
      ))}
    </ul>
  )
}

function TargetedTab({ rows, moves }: { rows: V3Targeted[]; moves: V3Move[] }) {
  const byRef = queriesByRef(moves)
  return (
    <div className="table-wrap" style={{ marginTop: 12 }}>
      <table className="tbl" style={{ tableLayout: 'fixed' }}>
        <colgroup>
          <col style={{ width: '22%' }} />
          <col />
          <col style={{ width: '14%' }} />
        </colgroup>
        <thead><tr><Th>Sourcetype</Th><Th>Result</Th><Th>Found</Th></tr></thead>
        <tbody>
          {rows.map((row, at) => (
            <tr key={row.id || at}>
              <td><TwoLines text={row.sourcetype} /></td>
              <td>
                <TwoLines text={row.result} />
                {row.refs.map((ref) => {
                  const q = byRef.get(ref)
                  if (!q) return null
                  return (
                    <div key={ref} className="mt-1">
                      {q.purpose && <TwoLines className="muted text-[11px]" text={q.purpose} />}
                      <TwoLines className="font-mono text-[11.5px]" text={q.query} />
                    </div>
                  )
                })}
              </td>
              <td>{row.found ? 'found' : 'not found'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** A search the turn ran: its purpose, its SPL to copy, and what came back. A search that
 *  found nothing is dimmed; one the backend refused or that failed is marked in the alert colour. */
function SearchBlock({ q }: { q: V3Query }) {
  const [said, setSaid] = useState(false)
  const copy = () => {
    void navigator.clipboard?.writeText(q.query).then(() => {
      setSaid(true)
      setTimeout(() => setSaid(false), 1600)
    })
  }
  return (
    <div className="mt-2" style={{ opacity: q.rows === 0 && !q.error ? 0.6 : 1 }}>
      {q.purpose && <div className="text-[12px] break-words">{q.purpose}</div>}
      <div className="flex items-start gap-1.5 mt-1">
        <pre className="font-mono text-[11.5px] m-0 px-2 py-1.5 flex-1 min-w-0" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: 160, overflowY: 'auto', background: 'var(--bg-1)', border: '1px solid var(--line-soft)', borderRadius: 6 }}>{q.query}</pre>
        <button className="btn ghost text-[11px]" aria-label="Copy search" onClick={copy}>{said ? 'copied' : 'copy'}</button>
      </div>
      <div className="text-[11px] mt-0.5 break-words" style={{ color: q.error ? 'var(--high)' : 'var(--tx-3)' }}>
        {q.error ? `failed — ${q.error}` : queryOutcome(q)}
      </div>
    </div>
  )
}

function turnSpan(row: DecisionRow): string {
  const first = row.turns[0]!.n
  const last = row.turns[row.turns.length - 1]!.n
  return first === last ? String(first) : `${first}–${last}`
}

function DecisionsTab({ moves }: { moves: V3Move[] }) {
  const rounds = decisionRows(moves)
  const [open, setOpen] = useState<string | null>(null)
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2">One row per turn, in turn order. Identical turns in a row collapse into one. Open a row to see its searches.</div>
      {rounds.map((round) => (
        <div key={round.label} className="mb-3">
          <h4>{round.label}</h4>
          <div className="table-wrap">
            <table className="tbl" style={{ tableLayout: 'fixed' }}>
              <colgroup>
                <col style={{ width: 84 }} />
                <col style={{ width: 112 }} />
                <col style={{ width: '30%' }} />
                <col />
                <col style={{ width: 84 }} />
              </colgroup>
              <thead><tr><Th>Turn</Th><Th>Move</Th><Th>Target</Th><Th>Outcome</Th><Th>Searches</Th></tr></thead>
              <tbody>
                {round.rows.map((row) => {
                  const key = `${round.label}-${row.turns[0]!.n}`
                  const expandable = row.searches > 0 || row.turns.length > 1
                  const opened = open === key
                  const toggle = () => setOpen(opened ? null : key)
                  return (
                    <Fragment key={key}>
                      <tr className={`${expandable ? 'clickable' : ''}${opened ? ' sel' : ''}`} onClick={expandable ? toggle : undefined}>
                        <td className="muted mono text-[12px]" style={{ whiteSpace: 'nowrap' }}>{turnSpan(row)}</td>
                        <td>
                          {expandable
                            ? <button className="chip mono" style={{ fontSize: 10.5, cursor: 'pointer' }} aria-expanded={opened} title="Show this turn's searches." onClick={(e) => { e.stopPropagation(); toggle() }}>{row.move}</button>
                            : <span className="chip mono" style={{ fontSize: 10.5 }}>{row.move}</span>}
                        </td>
                        <td>
                          {row.targetId && <span className="mono text-[12px]">{row.targetId}</span>}
                          <TwoLines className="muted text-[11.5px]" text={row.target} />
                        </td>
                        <td style={{ whiteSpace: 'normal' }}>
                          <TwoLines className={`text-[12.5px]${row.refused ? ' text-[color:var(--high)]' : ''}`} text={row.outcome} />
                          {row.turns.length > 1 && <span className="chip mono mt-1" style={{ fontSize: 10.5 }}>×{row.turns.length}</span>}
                        </td>
                        <td className="mono text-[12px]">{row.searches || <span className="muted">—</span>}</td>
                      </tr>
                      {opened && (
                        <tr>
                          <td colSpan={5} style={{ background: 'var(--bg-2)', whiteSpace: 'normal' }}>
                            {row.turns.length > 1 && <div className="muted mono text-[11px] mt-2 break-words">Turns {row.turns.map((m) => m.n).join(' ')}</div>}
                            {row.turns.filter((m) => m.queries.length > 0).map((m) => (
                              <div key={m.n}>
                                {row.turns.length > 1 && <div className="muted mono text-[11px] mt-2">Turn {m.n}</div>}
                                {m.queries.map((q, qi) => <SearchBlock key={q.ref || qi} q={q} />)}
                              </div>
                            ))}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  )
}

const CHIPS_SHOWN = 3
const TAB_NAME: Record<EventHome, string> = { chain: 'Chain', timeline: 'Timeline' }

/** The events an item is about, one chip each (id and short label) that opens the event where it
 *  is listed. An event neither the chain nor the timeline lists has a chip that does not open.
 *  Past three, the rest fold into "+N" so a row stays even with its neighbours. */
function EventChips({ refs, homeOf, onOpen }: { refs: V3OpenRef[]; homeOf: (id: string) => EventHome | null; onOpen: (id: string) => void }) {
  const [all, setAll] = useState(false)
  if (refs.length === 0) return <span className="muted">—</span>
  const shown = all ? refs : refs.slice(0, CHIPS_SHOWN)
  return (
    <div className="flex flex-col items-start gap-1 min-w-0">
      {shown.map((ref) => {
        const home = homeOf(ref.id)
        const label = ref.alert ? `the alert · ${shortLabel(ref.label)}` : shortLabel(ref.label)
        const body = (
          <>
            <span className="mono" style={{ fontSize: 10.5 }}>{ref.id}</span>
            {ref.label && <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', minWidth: 0 }}>{label}</span>}
          </>
        )
        const style = { fontSize: 11.5, maxWidth: '100%', overflow: 'hidden' } as const
        return home
          ? <button key={ref.id} className="chip" style={{ ...style, cursor: 'pointer' }} title={`${ref.label}\nOpen ${ref.id} in ${TAB_NAME[home]}.`} onClick={() => onOpen(ref.id)}>{body}</button>
          : <span key={ref.id} className="chip" style={{ ...style, opacity: 0.7 }} title={`${ref.label}\nNot listed in Chain or Timeline.`}>{body}</span>
      })}
      {!all && refs.length > CHIPS_SHOWN && <button className="btn ghost text-[11px]" onClick={() => setAll(true)}>+{refs.length - CHIPS_SHOWN}</button>}
    </div>
  )
}

/** What the run could not settle, in three sections that show only when they hold something:
 *  the investigator's open questions, what the graph left disputed or ruled out, and content
 *  flagged as possible prompt injection. Each section puts what is on the chain to the alert first. */
function QuestionsTab({ questions, homeOf, onOpenEvent }: { questions: V3Question[]; homeOf: (id: string) => EventHome | null; onOpenEvent: (id: string) => void }) {
  const sections = openSections(questions)
  const [open, setOpen] = useState<string | null>(null)
  const chips = (item: OpenItem) => <EventChips refs={item.refs} homeOf={homeOf} onOpen={onOpenEvent} />
  const onChain = (item: OpenItem) => item.onChain && <div className="muted text-[11px] mt-0.5">on the chain to the alert</div>
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2">What the run could not settle. Within each section, what is on the chain to the alert comes first. An event opens in Chain or Timeline.</div>
      {sections.map((section) => (
        <section key={section.key} className="mb-3" aria-label={section.title}>
          <h4>{section.title}</h4>
          {section.key === 'questions' && (
            <div className="table-wrap">
              <table className="tbl" style={{ tableLayout: 'fixed' }}>
                <colgroup><col style={{ width: 64 }} /><col /><col style={{ width: '32%' }} /></colgroup>
                <thead><tr><Th>Id</Th><Th>Question</Th><Th>Events</Th></tr></thead>
                <tbody>
                  {section.items.map((item) => (
                    <tr key={item.id}>
                      <td className="muted mono text-[12px]">{item.id}</td>
                      <td style={{ whiteSpace: 'normal' }}><TwoLines className="text-[12.5px]" text={item.sentence} />{onChain(item)}</td>
                      <td style={{ whiteSpace: 'normal' }}>{chips(item)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {section.key === 'graph' && (
            <div className="table-wrap">
              <table className="tbl" style={{ tableLayout: 'fixed' }}>
                <colgroup><col style={{ width: 64 }} /><col /><col style={{ width: '32%' }} /></colgroup>
                <thead><tr><Th>Id</Th><Th>What is unsettled</Th><Th>Events</Th></tr></thead>
                <tbody>
                  {section.items.map((item) => {
                    const opened = open === item.id
                    const toggle = () => setOpen(opened ? null : item.id)
                    return (
                      <Fragment key={item.id}>
                        <tr className={opened ? 'sel' : undefined}>
                          <td className="muted mono text-[12px]">{item.id}</td>
                          <td style={{ whiteSpace: 'normal' }}>
                            <TwoLines className="text-[12.5px]" text={item.sentence} />
                            {item.standing && <div className="text-[12px] mt-0.5" style={{ color: 'var(--med)' }}>{item.standing}</div>}
                            {item.reason && <TwoLines className="muted text-[11.5px] mt-0.5" text={item.reason} />}
                            {onChain(item)}
                            {item.refutations.length > 0 && (
                              <button className="btn ghost text-[11px] mt-1" aria-expanded={opened} onClick={toggle}>
                                {opened ? 'Hide the refutation' : 'Full refutation'}
                              </button>
                            )}
                          </td>
                          <td style={{ whiteSpace: 'normal' }}>{chips(item)}</td>
                        </tr>
                        {opened && (
                          <tr>
                            <td colSpan={3} style={{ background: 'var(--bg-2)', whiteSpace: 'normal' }}>
                              {item.refutations.map((r, at) => (
                                <div key={at} className="mt-1.5 mb-1.5">
                                  {r.turn !== null && <div className="muted mono text-[11px]">Turn {r.turn}</div>}
                                  <div className="text-[12.5px] whitespace-pre-wrap break-words">{r.summary}</div>
                                </div>
                              ))}
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
          {section.key === 'injection' && (
            <div className="mt-1" style={{ border: '1px solid var(--line)', borderLeft: '2px solid var(--high)', borderRadius: 8, background: 'var(--high-dim)', padding: '10px 12px' }}>
              <div className="text-[11.5px] mb-1.5" style={{ color: 'var(--high)' }}>Text in tool output that the investigator flagged as trying to instruct it. It is evidence, not an instruction.</div>
              {section.items.map((item) => (
                <div key={item.id} className="mt-2 flex gap-3 items-start">
                  <div className="flex-1 min-w-0">
                    <div className="muted mono text-[11px]">{[item.turn !== null ? `Turn ${item.turn}` : '', item.id].filter(Boolean).join(' · ')}</div>
                    {item.flagged.map((line, at) => <TwoLines key={at} className="text-[12.5px] block" text={`“${line}”`} />)}
                  </div>
                  <div style={{ width: '32%', flexShrink: 0 }}>{chips(item)}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      ))}
    </div>
  )
}

/** Ending a run cannot be undone, so it asks first. Goes through cancel, not steer:
 *  a queued abort needs a live worker, and cancel escalates behind one that cannot. */
// `what` names what Stop ends, where that is more than this run: a wide hunt's running parts too.
export function StopRun({ runId, canStop, onStopped, what = 'run' }: { runId: string; canStop?: boolean; onStopped: () => void; what?: string }) {
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<string | null>(null)

  const stop = () => {
    setBusy(true)
    workflowApi
      .cancelRun(runId, 'stopped from the console')
      .then(() => { setSaid('stopping — it settles itself if it can'); onStopped() })
      .catch((e) => setSaid(errMsg(e)))
      .finally(() => setBusy(false))
  }

  if (canStop === false) return <span className="muted text-[11.5px]">{STOP_NEEDS_APPROVER}</span>
  if (canStop !== true) return null
  if (said !== null) return <span className="muted text-[11.5px]">{said}</span>
  if (!asking) {
    return (
      <button className="btn danger" onClick={() => setAsking(true)}>
        <Icon name="stop" size={13} /> Stop
      </button>
    )
  }
  return (
    <div className="flex items-center gap-2 flex-wrap">
      <span className="text-[11.5px] text-tx-2">Stop this {what}? It cannot be resumed.</span>
      <button className="btn danger solid" disabled={busy} onClick={stop}>
        {busy ? 'Stopping…' : 'Confirm'}
      </button>
      <button className="btn ghost" disabled={busy} onClick={() => setAsking(false)}>Cancel</button>
    </div>
  )
}

type HuntTab = 'memory' | 'hyp' | 'evidence' | 'moves' | 'frontier' | 'gaps' | 'esc' | 'detections' | 'report' | 'next'

/** Views of one run as tabs rather than stacked tables. A view with nothing in it
 *  is not offered rather than offered empty. */
function HuntTabs({ d, hunt, onReload }: { d: WfRunDetail; hunt: HuntView; onReload: () => void }) {
  const found = hunt.evidence ?? []
  // Live, not only from the finalized report, so gaps are visible mid-run.
  const gaps = hunt.report?.gaps ?? found.filter((one) => one.is_gap).map(liveGap)
  const checkpoints = hunt.report?.checkpoints ?? []
  const handoffs = hunt.handoffs ?? []
  const report = hunt.report_markdown ?? d.result_summary ?? ''
  const supervision = handoffs.length + checkpoints.length
  const moves = hunt.moves ?? []
  const frontier = hunt.open_questions ?? []
  const steps = hunt.narrative?.next_steps ?? []
  const memory = hunt.recall ?? null
  const remembered = memory === null ? null : recalledCount(memory)
  const detections = useHuntDetections(d.run_id, !IN_FLIGHT.includes(d.status))
  const led = detections === null ? 0 : detections.proposals.length + detections.without.length
  const tabs: [HuntTab, string, number | null][] = [
    ['hyp', 'Hypotheses', hunt.hypotheses.length],
    ...(hunt.evidence_count > 0 ? ([['evidence', 'Evidence', hunt.evidence_count]] as [HuntTab, string, number][]) : []),
    // After what this run gathered, because it is not one of that: memory is what
    // earlier investigations left behind, and reading it first invites it to be
    // taken for a finding of this hunt's own. Absent entirely when the run never
    // asked, so an older run does not grow an empty tab.
    ...(memory !== null ? ([['memory', 'Memory', remembered]] as [HuntTab, string, number | null][]) : []),
    ...(moves.length > 0 ? ([['moves', 'Moves', moves.length]] as [HuntTab, string, number][]) : []),
    ...(frontier.length > 0 ? ([['frontier', 'Frontier', frontier.length]] as [HuntTab, string, number][]) : []),
    ...(gaps.length > 0 ? ([['gaps', 'Gaps', gaps.length]] as [HuntTab, string, number][]) : []),
    ...(supervision > 0 ? ([['esc', 'Escalations & checkpoints', supervision]] as [HuntTab, string, number][]) : []),
    // A concluded hunt's proposals and rules, or why a proven hypothesis got none.
    ...(led > 0 ? ([['detections', 'Detections', led]] as [HuntTab, string, number][]) : []),
    ['report', 'Report', null],
    ...(steps.length > 0 ? ([['next', 'Next steps', steps.length]] as [HuntTab, string, number][]) : []),
  ]
  const [tab, setTab] = useState<HuntTab>(report === '' ? 'hyp' : 'report') // at mount, so a poll cannot move it
  const shown = tabs.some(([k]) => k === tab) ? tab : 'hyp'

  return (
    <HypLabels.Provider value={labelsOf(hunt.hypotheses)}>
      <div className="detail-tabs" role="tablist" aria-label="Hunt views">
        {tabs.map(([k, label, count]) => (
          <button key={k} role="tab" aria-selected={shown === k} className={`tab${shown === k ? ' active' : ''}`} onClick={() => setTab(k)}>
            {label}{count !== null && <span className="mono text-[10.5px] text-tx-3 ml-1.5">{count}</span>}
          </button>
        ))}
      </div>
      {shown === 'memory' && memory !== null && <HuntMemory recall={memory} />}
      {shown === 'hyp' && <HuntStandings hunt={hunt} />}
      {shown === 'evidence' && <HuntEvidenceTable found={found} total={hunt.evidence_count} />}
      {shown === 'moves' && <HuntMoves runId={d.run_id} moves={moves} evidence={hunt.evidence ?? []} evidenceCount={hunt.evidence_count} />}
      {shown === 'frontier' && <HuntFrontier runId={d.run_id} frontier={frontier} inFlight={IN_FLIGHT.includes(d.status)} />}
      {shown === 'gaps' && <HuntGaps gaps={gaps} />}
      {shown === 'esc' && (
        <>
          <HuntEscalations handoffs={handoffs} />
          <HuntCheckpoints checkpoints={checkpoints} />
        </>
      )}
      {shown === 'detections' && detections !== null && <HuntDetections read={detections} hyp={(id) => <Hyp id={id} />} />}
      {shown === 'report' && (report === ''
        ? <div className="muted text-[12.5px] py-3">The report is written when the hunt reaches a terminal state — completed, cancelled, or stopped at its budget.</div>
        : (
          <HuntAccount
            hunt={hunt}
            report={report}
            gaps={gaps.length}
            onGo={setTab}
            // A run still going writes its own account when it ends, so rewriting one
            // now buys a page about to be replaced.
            rewrite={IN_FLIGHT.includes(d.status) ? null : { runId: d.run_id, onRewritten: onReload }}
          />
        ))}
      {shown === 'next' && <HuntActions hunt={hunt} />}
    </HypLabels.Provider>
  )
}

/** What a concluded run led to for detection, once; null while in flight, unread, or not
 *  readable (no detections.read, or the read failed): the tab is then not offered. */
export function useHuntDetections(runId: string, concluded: boolean): HuntDetectionsRead | null {
  const [read, setRead] = useState<HuntDetectionsRead | null>(null)
  useEffect(() => {
    if (!concluded) return
    let live = true
    detectionEngineeringApi.hunt(runId)
      .then((res) => { if (live) setRead(res.data) })
      .catch(() => { if (live) setRead(null) })
    return () => { live = false }
  }, [runId, concluded])
  return concluded ? read : null
}

/** The account, laid out — what happened, with the tabs carrying the evidence and
 *  metadata the report also lists. The markdown itself is untouched. */
function HuntAccount({ hunt, report, gaps, onGo, rewrite }: { hunt: HuntView; report: string; gaps: number; onGo: (tab: HuntTab) => void; rewrite: RewriteTarget | null }) {
  const account = hunt.narrative ?? null
  if (account === null) { // no narrative written: show the whole report rather than nothing
    return (
      <>
        <div className="hunt-account-foot" style={{ marginTop: 0, borderTop: 'none', paddingTop: 0 }}>
          <span className="muted text-[11.5px]">No account was written for this run.</span>
          <span className="flex-1" />
          {rewrite && <Rewrite target={rewrite} label="write the account" />}
          <CopyReport md={report} />
        </div>
        <ReportBody md={withoutHeader(report)} />
      </>
    )
  }

  return (
    <div className="hunt-account">
      <p className="hunt-lede">{account.summary}</p>
      <VerdictStrip hunt={hunt} onGo={onGo} />
      <OpenedOn hunt={hunt} onGo={onGo} />
      <Incidents md={account.what_happened} />
      <div className="hunt-account-foot">
        <span className="muted text-[11.5px]">
          {hunt.evidence_count} record(s) gathered · {gaps} blind spot(s)
        </span>
        <button className="btn ghost text-[11px]" onClick={() => onGo('evidence')}>Evidence ▸</button>
        {gaps > 0 && <button className="btn ghost text-[11px]" onClick={() => onGo('gaps')}>Gaps ▸</button>}
        <span className="flex-1" />
        {rewrite && <Rewrite target={rewrite} label="rewrite" />}
        <CopyReport md={report} />
      </div>
      <div className="muted text-[11px] mt-2">
        Written from the ledger by {account.model_id}. The tabs above are the hunt's own record; this is an account of it.
      </div>
    </div>
  )
}

/** The account writes what happened as a section per incident; split on the headings
 *  it already put there rather than rendering one continuous wall. */
function Incidents({ md }: { md: string }) {
  const parts = md.split(/^### /m).map((part) => part.trim()).filter((part) => part !== '')
  if (!md.trimStart().startsWith('### ') || parts.length < 2) return <ReportBody md={md} /> // one story, told whole

  return (
    <div className="incidents">
      {parts.map((part, at) => {
        const brk = part.indexOf('\n')
        const title = (brk === -1 ? part : part.slice(0, brk)).trim()
        const body = brk === -1 ? '' : part.slice(brk + 1).trim()
        return (
          <section className="incident" key={at}>
            <h4 className="incident-h">
              <span className="incident-n">{String(at + 1).padStart(2, '0')}</span>
              <span>{title}</span>
            </h4>
            {body !== '' && <ReportBody md={body} />}
          </section>
        )
      })}
    </div>
  )
}

/** One line on the account: what the run started from. The account says what
 *  happened; the markdown carries the same fact, but this branch renders the
 *  narrative rather than the report, so without this the read is invisible here. */
function OpenedOn({ hunt, onGo }: { hunt: HuntView; onGo: (tab: HuntTab) => void }) {
  const recall = hunt.recall ?? null
  if (recall === null) return null
  const asked = recall.keys.length === 0 ? 'no entities' : recall.keys.join(', ')
  const found = recalledCount(recall)
  const notes = recall.notes?.length ?? 0
  const left = (found ?? 0) - notes

  return (
    <div className="muted text-[11.5px]" style={{ marginTop: 8 }}>
      {found === null
        ? <>Episodic memory could not be read, so this hunt opened on nothing.</>
        : found === 0
          ? <>No earlier investigation had looked at <span className="mono">{asked}</span>.</>
          : notes === 0
            ? <>Opened on {found} record{found === 1 ? '' : 's'} earlier investigations left about <span className="mono">{asked}</span>.</>
            // A note is a person's statement, not a record an investigation left.
            : <>Opened on {left > 0 ? `${left} record${left === 1 ? '' : 's'} earlier investigations left and ` : ''}{notes} note{notes === 1 ? '' : 's'} from your team about <span className="mono">{asked}</span>.</>}
      {' '}
      <button className="btn ghost text-[11px]" onClick={() => onGo('memory')}>Memory ▸</button>
    </div>
  )
}

/** Where the beliefs landed, grouped by standing — a chip per belief would restate
 *  the board rather than report a verdict. */
function VerdictStrip({ hunt, onGo }: { hunt: HuntView; onGo: (tab: HuntTab) => void }) {
  if (hunt.hypotheses.length === 0) return null
  const asked = hunt.hypotheses.filter((h) => h.provenance !== 'base_rate') // the loop's own claim, not the operator's
  if (asked.length === 0) return null
  const tallies = bearings(hunt.evidence ?? [])
  const byWord = new Map<string, number>()
  for (const h of asked) {
    const word = explanationWord(h.status, h.supports ?? tallies.get(h.hypothesis_id)?.supports ?? 0, h.weakens ?? tallies.get(h.hypothesis_id)?.weakens ?? 0, h.unhunted === true)
    byWord.set(word, (byWord.get(word) ?? 0) + 1)
  }

  return (
    <div className="verdict-strip">
      {[...byWord].map(([word, n]) => (
        <span key={word} className="verdict-chip">
          <span className="dot" style={{ background: explanationColor(word) }} />
          <b>{n}</b>
          <span style={{ color: explanationColor(word) }}>{word}</span>
        </span>
      ))}
      <button className="btn ghost text-[11px]" onClick={() => onGo('hyp')}>
        {asked.length} belief{asked.length === 1 ? '' : 's'} tested ▸
      </button>
    </div>
  )
}

/** The markdown is the deliverable; not rendering it inline is not taking it away. */
interface RewriteTarget { runId: string; onRewritten: () => void }

/** Another pass over the same ledger. One press is a whole model call over the run's
 *  record, so the button is the only thing stopping two: nothing on the server refuses
 *  a second while the first is still writing. The answer comes back on the response,
 *  but the reload is what renders it — the ledger, not this call, is the account. */
function Rewrite({ target, label }: { target: RewriteTarget; label: string }) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const may = useAuth().can('post /api/workflows/runs/{run_id}/narrate')
  const failText = useFailText()

  const ask = () => {
    setBusy(true)
    setFailed(null)
    workflowApi
      .narrateRun(target.runId)
      .then(() => { setBusy(false); target.onRewritten() })
      .catch((e) => { setFailed(failText(e, 'have reports written')); setBusy(false) })
  }
  if (!may && failed === null) return null

  return (
    <span className="flex gap-1.5 items-center">
      {/* The reason, not "failed": a timeout here means it is still being written. */}
      {failed !== null && (
        <span className="text-[11px] max-w-[320px] truncate" style={{ color: 'var(--crit)' }} title={failed}>{failed}</span>
      )}
      {may && (
        <button className="btn ghost text-[11px]" disabled={busy} onClick={ask}>
          {busy ? 'writing…' : label}
        </button>
      )}
    </span>
  )
}

function CopyReport({ md }: { md: string }) {
  const [said, setSaid] = useState(false)
  const copy = () => {
    void navigator.clipboard?.writeText(md).then(() => {
      setSaid(true)
      setTimeout(() => setSaid(false), 1600)
    })
  }
  return (
    <button className="btn ghost text-[11px]" onClick={copy}>{said ? 'copied' : 'copy full report'}</button>
  )
}

/** The leads waiting to be taken. Pinning is queued like every other directive, so
 *  the row says the ask was sent rather than that the hunt obeyed. */
function HuntFrontier({ runId, frontier, inFlight }: { runId: string; frontier: HuntQuestion[]; inFlight: boolean }) {
  const [pinned, setPinned] = useState<Record<string, string>>({})
  const may = useAuth().can(STEER_ROUTE)
  const failText = useFailText()
  const pin = (questionId: string) => {
    setPinned((held) => ({ ...held, [questionId]: 'sending' }))
    workflowApi
      .steer(runId, 'boost', '', { question_id: questionId })
      .then(() => setPinned((held) => ({ ...held, [questionId]: 'pinned for the next turn' })))
      .catch((e) => setPinned((held) => ({ ...held, [questionId]: failText(e, 'steer runs') })))
  }
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2">Open leads, in the order a worker would take them.</div>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th className="tight">Opened</th><th>Lead</th><th className="tight">Bears on</th><th className="tight" /></tr></thead>
          <tbody>
            {frontier.map((q) => (
              <tr key={q.question_id}>
                <td className="muted tight">{q.spawned_iteration ?? '—'}</td>
                <td>
                  {q.question}
                  {q.entity_key && <div className="muted mono text-[11px]">{q.entity_key}</div>}
                </td>
                <td className="muted tight"><Hyp id={q.hypothesis_id} /></td>
                <td className="tight">
                  {pinned[q.question_id]
                    ? <span className="muted text-[11px]">{pinned[q.question_id]}</span>
                    : inFlight && may && <button className="btn ghost" onClick={() => pin(q.question_id)} title="Ask the lead to take this one next.">take next</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Why an emission was refused, without the emission. The rejection carries the
 *  validator's complaint and then the whole payload it complained about — hundreds of
 *  characters of the model's own prose, cut off mid-word, in a table cell. The
 *  complaint names the field; the payload is the digest the lead already reads. */
function refusalReason(rejection: string): string {
  const payloadAt = rejection.indexOf('{')
  const complaint = (payloadAt === -1 ? rejection : rejection.slice(0, payloadAt)).replace(/[:\s]+$/, '')
  if (complaint === '') return 'the emission did not match the schema'
  return complaint.length > 160 ? `${complaint.slice(0, 160)}…` : complaint
}

/** One move opened for its digest. Replay folds the whole ledger, so it is asked for
 *  on the click and held here; the poll that refreshes `moves` never touches it. */
interface OpenedMove { id: string; report: ReplayReport | null; failed: string | null }

/** Every move the lead made and why — the only account of what a turn decided, and
 *  of a turn that stalled. Choosing one shows what the lead was looking at when it
 *  decided. */
function HuntMoves({ runId, moves, evidence, evidenceCount }: { runId: string; moves: HuntMove[]; evidence: HuntEvidence[]; evidenceCount: number }) {
  const [opened, setOpened] = useState<OpenedMove | null>(null)
  const pick = (decisionId: string) => {
    if (opened?.id === decisionId) { setOpened(null); return }
    setOpened({ id: decisionId, report: null, failed: null })
    workflowApi
      .getReplay(runId, decisionId)
      .then((r) => setOpened((held) => (held?.id === decisionId ? { ...held, report: r.data } : held)))
      .catch((e) => setOpened((held) => (held?.id === decisionId ? { ...held, failed: errMsg(e) } : held)))
  }
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2">Newest first. One decision per turn; a turn may re-ask after a refused emission. Choose a move to see what the lead was shown.</div>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th className="tight">Turn</th><th className="tight">Move</th><th>Why</th><th className="tight">On</th></tr></thead>
          <tbody>
            {moves.map((m) => (
              <Fragment key={m.decision_id}>
                {/* The row takes the click; the action is the control a keyboard reaches,
                    so the table keeps its own semantics rather than posing as a button. */}
                <tr className={`clickable${opened?.id === m.decision_id ? ' sel' : ''}`} onClick={() => pick(m.decision_id)}>
                  <td className="muted tight">{m.iteration}</td>
                  <td className="tight">
                    <button
                      className="btn ghost mono text-[11px]"
                      aria-expanded={opened?.id === m.decision_id}
                      title="Show what the lead was looking at when it decided this."
                      onClick={(e) => { e.stopPropagation(); pick(m.decision_id) }}
                    >
                      {m.action}
                    </button>
                  </td>
                  <td>
                    {m.rationale}
                    {m.query_intent && <div className="muted text-[11px] mt-0.5">asked: {m.query_intent}</div>}
                    {/* The entity and the worker live here rather than in On: an ip or a
                        role name in a tight column wrapped a character to a line. */}
                    {(m.target_entity || m.worker_agent_id) && (
                      <div className="flex gap-1.5 flex-wrap mt-1">
                        {m.target_entity && <span className="chip mono" style={{ fontSize: 10 }}>{m.target_entity}</span>}
                        {m.worker_agent_id && <span className="chip" style={{ fontSize: 10 }}>{m.worker_agent_id}</span>}
                      </div>
                    )}
                    {!!m.rejected_attempts?.length && (
                      <div className="text-[11px] mt-1" style={{ color: 'var(--high)' }}>
                        {m.rejected_attempts.length} emission(s) refused first — {refusalReason(m.rejected_attempts[0]!)}
                      </div>
                    )}
                  </td>
                  <td className="tight"><Hyp id={m.target_hypothesis_id} /></td>
                </tr>
                {opened?.id === m.decision_id && (
                  <tr>
                    <td colSpan={4} style={{ background: 'var(--bg-2)' }}><MoveDigest opened={opened} evidence={evidence} evidenceCount={evidenceCount} /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** The digest one decision was shown, as the record has it, and whether folding the
 *  ledger again reproduces it. The recorded half is rendered — that is what the lead
 *  read — and the rebuilt half is what the mismatch line speaks for. */
function MoveDigest({ opened, evidence, evidenceCount }: { opened: OpenedMove; evidence: HuntEvidence[]; evidenceCount: number }) {
  if (opened.failed !== null) {
    return <div className="text-[12px] py-1" style={{ color: 'var(--high)' }}>Could not read what this move was shown — {opened.failed}</div>
  }
  const decision = opened.report?.decisions[0]
  if (opened.report === null) return <div className="muted text-[12px] py-1">Reading what this move was shown from the ledger…</div>
  if (decision === undefined) return <div className="muted text-[12px] py-1">Replay returned nothing for this decision.</div>

  const seen = decision.recorded
  const recalled = opened.report.recalled
  // the bearings as the lead saw them: what earlier turns gathered; the capped list drops the oldest
  const tallies = bearings(evidence.filter((e) => e.iteration < seen.iteration))
  const partial = evidence.length < evidenceCount
  return (
    <div className="py-1" style={{ whiteSpace: 'normal' }}>
      <div className="flex gap-1.5 items-center flex-wrap mb-2">
        <h4 style={{ margin: 0 }}>What the lead was shown at turn {decision.iteration}</h4>
        {decision.rebuilt === null
          ? <span className="chip" style={{ fontSize: 10 }}>as recorded — not rebuilt</span>
          : decision.mismatch === null
            ? <span className="chip sel" style={{ fontSize: 10 }}>rebuild matches the record</span>
            : <span className="chip" style={{ fontSize: 10, color: 'var(--high)' }}>{decision.mismatch}</span>}
        {decision.rebuilt !== null && !decision.exact && (
          <span className="muted text-[11px]">prefix inferred — the ledger predates digest_seq, so a difference may be the boundary rather than drift</span>
        )}
      </div>

      <div className="text-[12.5px]">{seen.narrative || <span className="muted">No narrative was in the digest.</span>}</div>
      <div className="muted text-[11px] mt-1">
        focus {seen.focus.entity ? <span className="mono">{seen.focus.entity}</span> : 'no entity'} · <Hyp id={seen.focus.hypothesis} />
        {' '}· {seen.budget_remaining.iterations} turn(s) and ${seen.budget_remaining.cost_usd.toFixed(2)} left
      </div>

      {seen.hypotheses.length > 0 && (
        <div style={{ marginTop: 10 }}>
          <h4>Beliefs as they stood ({seen.hypotheses.length})</h4>
          <div className="table-wrap">
            <table className="tbl">
              <tbody>
                {seen.hypotheses.map((h) => (
                  <tr key={h.hypothesis_id}>
                    <td className="tight"><Hyp id={h.hypothesis_id} /></td>
                    <td>{h.statement}</td>
                    <td className="tight"><HypothesisWord status={h.status} supports={tallies.get(h.hypothesis_id)?.supports} weakens={tallies.get(h.hypothesis_id)?.weakens} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {partial && <div className="muted text-[11px] mt-1">Standing counted over the {evidence.length} most recent records.</div>}
        </div>
      )}

      {(seen.recent_evidence.length > 0 || seen.omitted.count > 0) && (
        <div style={{ marginTop: 10 }}>
          <h4>Recent evidence ({seen.recent_evidence.length}{seen.omitted.count > 0 && `, ${seen.omitted.count} routine omitted`})</h4>
          {seen.recent_evidence.length === 0
            ? <div className="muted text-[12px]">Every record in the window was routine; the lead saw only the count.</div>
            : (
              <div className="table-wrap">
                <table className="tbl">
                  <tbody>
                    {seen.recent_evidence.map((one) => (
                      <tr key={one.evidence_id}>
                        <td className="muted tight">{one.source_system || '—'}</td>
                        <td>
                          {one.summary}
                          {one.why_notable && <div className="muted text-[11px]">{one.why_notable}</div>}
                          <div className="text-[11px] mt-0.5 flex gap-2 flex-wrap">
                            <span className="muted">{one.salience}</span>
                            {one.instruction_like && <span style={{ color: 'var(--crit)' }}>reads as instruction</span>}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
        </div>
      )}

      {seen.open_questions.length > 0 && <DigestList title="Open questions" rows={seen.open_questions} />}
      {seen.directives.length > 0 && <DigestList title="Operator directives" rows={seen.directives} />}
      {seen.notes.length > 0 && <DigestList title="Notes" rows={seen.notes} />}

      <div style={{ marginTop: 10 }}>
        <h4>Recalled from earlier investigations ({recalled.length})</h4>
        <div className="muted text-[11.5px] mb-1">
          Read off the run's own recall event — the record it opened on, not a live re-read of memory.
        </div>
        {recalled.length === 0
          ? <div className="muted text-[12px]">Nothing recalled: the run never read memory, or the read could not be served.</div>
          : <ul className="text-[12px]" style={{ paddingLeft: 18, margin: 0 }}>{recalled.map((row, at) => <li key={at}>{row}</li>)}</ul>}
      </div>
    </div>
  )
}

function DigestList({ title, rows }: { title: string; rows: string[] }) {
  return (
    <div style={{ marginTop: 10 }}>
      <h4>{title} ({rows.length})</h4>
      <ul className="text-[12px]" style={{ paddingLeft: 18, margin: 0 }}>{rows.map((row, at) => <li key={at}>{row}</li>)}</ul>
    </div>
  )
}

/** The lead rules every observation against every active belief, so most rulings are
 *  `neither`. Those stay on the ledger rather than filling a cell. */
type Bears = NonNullable<HuntEvidence['bears_on']>

function bearing(links: HuntEvidence['bears_on']): { shown: Bears; ruledOut: number } {
  const all: Bears = links ?? []
  const shown = all.filter((link) => link.relation !== 'neither')
  return { shown, ruledOut: all.length - shown.length }
}

/** Grouped by relation, not one line per link: a record weakening three beliefs
 *  printed "weakens" three times down a narrow column and made the row taller than
 *  the summary it belongs to. The relation is the fact; the beliefs are a list. */
function BearsOn({ links }: { links: HuntEvidence['bears_on'] }) {
  const { shown, ruledOut } = bearing(links)
  if (shown.length > 0) {
    const byRelation = new Map<string, string[]>()
    for (const link of shown) byRelation.set(link.relation, [...(byRelation.get(link.relation) ?? []), link.hypothesis_id])
    return (
      <>
        {[...byRelation].map(([relation, ids]) => (
          <div key={relation} className="whitespace-nowrap">
            {relation}{' '}
            {ids.map((id) => <Fragment key={id}><Hyp id={id} /> </Fragment>)}
          </div>
        ))}
      </>
    )
  }
  // A record weighed and set aside is not one nobody has ruled on yet.
  if (ruledOut > 0) return <span className="muted" title={`ruled against ${ruledOut} belief(s), bears on none`}>bears on none</span>
  return <span className="muted">nothing yet</span>
}

/** Whether a verdict may rest on this record, and which values an adversary chose.
 *  "attacker-influenceable" was on every record of a real run: in a hunt the adversary's
 *  behaviour is the signal, so attacker-caused is universal and said nothing. What a
 *  reader needs is whether anything here was attested by the telemetry. */
function Attested({ record }: { record: HuntEvidence }) {
  const authored = (record.rests_on ?? []).filter((basis) => basis.authored !== 'sensor')
  const attested = record.sensor_attested ?? !record.attacker_influenceable
  return (
    <>
      {!attested && (
        <span style={{ color: 'var(--high)' }} title="No value this finding rests on was attested by the telemetry, so it cannot carry a verdict on its own.">
          nothing sensor-attested
        </span>
      )}
      {authored.length > 0 && (
        <span className="muted" title={authored.map((basis) => `${basis.field}: ${basis.authored}`).join(', ')}>
          {authored.length} attacker-authored field{authored.length === 1 ? '' : 's'}
        </span>
      )}
    </>
  )
}

function HuntEvidenceTable({ found, total }: { found: HuntEvidence[]; total: number }) {
  const [showRoutine, setShowRoutine] = useState(false)
  if (found.length === 0) {
    return <div className="muted text-[12.5px] py-3">{total} record(s) gathered, none reported by this run yet.</div>
  }
  // A negative result is evidence, so routine records are folded rather than dropped.
  const routine = found.filter((one) => one.salience === 'routine' && !one.is_gap)
  const rows = showRoutine ? found : found.filter((one) => !routine.includes(one))
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2 flex gap-2 items-center flex-wrap">
        <span>Newest first{found.length < total && `, showing ${found.length} of ${total}`}.</span>
        {routine.length > 0 && (
          <button className="btn ghost text-[11px]" onClick={() => setShowRoutine((v) => !v)}>
            {showRoutine ? `hide ${routine.length} routine` : `${routine.length} routine hidden`}
          </button>
        )}
      </div>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th className="tight">Turn</th><th className="tight">Source</th><th>What it says</th><th className="tight">Bears on</th></tr></thead>
          <tbody>
            {rows.map((one) => (
              <tr key={one.evidence_id}>
                <td className="muted tight">{one.iteration}</td>
                <td className="muted tight">{one.source_system || '—'}</td>
                <td>
                  {one.summary}
                  {one.why_notable && <div className="muted text-[11px]">{one.why_notable}</div>}
                  <div className="text-[11px] mt-0.5 flex gap-2 flex-wrap">
                    {one.is_gap && <span style={{ color: 'var(--high)' }}>could not look — a blind spot, not a finding</span>}
                    {one.is_gap && one.gap_detail && <span className="muted mono break-all">{one.gap_detail}</span>}
                    {one.salience && !one.is_gap && <span className="muted">{one.salience}</span>}
                    {one.attack_technique && <span className="muted mono">{one.attack_technique}</span>}
                    {one.technique_refusal && (
                      <span className="muted break-all">
                        <span className="mono">{one.technique_refusal.claimed_attack_technique}</span> not counted: {one.technique_refusal.technique_refusal}
                        {one.technique_refusal.technique_suggestions.length > 0 && <>; try <span className="mono">{one.technique_refusal.technique_suggestions.join(', ')}</span></>}
                      </span>
                    )}
                    <Attested record={one} />
                    {one.instruction_like && <span style={{ color: 'var(--crit)' }}>reads as instruction</span>}
                  </div>
                </td>
                <td className="muted"><BearsOn links={one.bears_on} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Title, description, and reason live on the approval, not on the phase row. */
interface GateApproval {
  action_id: string
  title?: string
  description?: string
  reason?: string
  restricted?: boolean
  waiting?: string | null
  review?: ApprovalReview | null
}

/** Approve / Reject for a phase the playbook marked approval_required. Same calls
 *  as the approvals inbox: they resume the run. Reject needs a reason. */
function PhaseGate({ runId, onAnswered }: { runId: string; onAnswered: () => void }) {
  const { can } = useAuth()
  const failText = useFailText()
  const mayApprove = can('post /api/approvals/{action_id}/approve')
  const mayReject = can('post /api/approvals/{action_id}/reject')
  const [actions, setActions] = useState<GateApproval[] | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [answered, setAnswered] = useState(false)
  const [rejectFor, setRejectFor] = useState<GateApproval | null>(null)

  useEffect(() => {
    let cancelled = false
    approvalsApi
      .list({ status: 'pending', workflow_run_id: runId })
      .then((res) => {
        if (cancelled) return
        const body = res.data as { actions?: GateApproval[] }
        setActions(body.actions ?? [])
      })
      .catch((e) => { if (!cancelled) setFailed(readRefused(e, 'approvals') ?? errMsg(e)) })
    return () => { cancelled = true }
  }, [runId])

  const settle = (actionId: string, call: Promise<unknown>) => {
    setBusy(true)
    setFailed(null)
    call
      .then(() => {
        setAnswered(true)
        setActions((rows) => (rows ?? []).filter((a) => a.action_id !== actionId))
        setRejectFor(null)
        onAnswered()
      })
      .catch((e) => setFailed(failText(e, 'answer approvals')))
      .finally(() => setBusy(false))
  }

  return (
    <div className="modal-section run-ask">
      <div className="flex items-center gap-2" style={{ color: 'var(--high)' }}>
        <Icon name="alert" size={15} />
        <h4 style={{ color: 'var(--tx)', margin: 0 }}>Waiting on approval</h4>
      </div>
      {actions === null && failed === null && <div className="muted text-[12.5px] mt-2">Loading the approval…</div>}
      {actions !== null && actions.length === 0 && (
        <div className="muted text-[12.5px] mt-2">
          {answered
            ? 'Answer sent. The run picks it up from here.'
            : 'This phase is waiting, but no pending approval is on file for this run.'}
        </div>
      )}
      {actions?.map((action) => (
        <div key={action.action_id} className="mt-2">
          <div className="text-[12.5px] leading-[1.55]">{action.title || action.action_id}</div>
          {action.description && action.description !== action.title && (
            <div className="muted text-[12px] mt-1">{action.description}</div>
          )}
          {action.reason && <div className="text-[12.5px] mt-1">{action.reason}</div>}
          {!action.restricted && reviewWords(action.review) && (
            <div className="text-[12.5px] mt-1">{reviewWords(action.review)}</div>
          )}
          {action.waiting && <div className="muted text-[12px] mt-1">{action.waiting}</div>}
          {!action.restricted && (mayApprove || mayReject) && <div className="flex gap-2 items-center flex-wrap mt-2">
            {mayApprove && (
              <button className="btn primary" disabled={busy} onClick={() => settle(action.action_id, approvalsApi.approve(action.action_id))}>
                <Icon name="check2" /> Approve
              </button>
            )}
            {mayReject && (
              <button className="btn danger" disabled={busy} onClick={() => setRejectFor(action)}>
                <Icon name="x2" /> Reject
              </button>
            )}
          </div>}
          {!action.restricted && !mayApprove && <div className="muted text-[12px] mt-1">{NEEDS_APPROVER}.</div>}
        </div>
      ))}
      {failed && <div className="text-[11.5px] mt-2" style={{ color: 'var(--crit)' }}>{failed}</div>}
      <RejectPhaseGate
        open={rejectFor !== null}
        title={rejectFor?.title || rejectFor?.action_id || ''}
        busy={busy}
        // refused mid-session: the reason stays typed, with the refusal under it and no second try
        blocked={mayReject ? null : failed}
        onClose={() => { if (!busy) setRejectFor(null) }}
        onConfirm={(reason) => {
          if (!rejectFor) return
          settle(rejectFor.action_id, approvalsApi.reject(rejectFor.action_id, reason))
        }}
      />
    </div>
  )
}

function RejectPhaseGate({
  open, title, busy, blocked, onClose, onConfirm,
}: {
  open: boolean
  title: string
  busy: boolean
  blocked: string | null
  onClose: () => void
  onConfirm: (reason: string) => void
}) {
  const [reason, setReason] = useState('')
  useEffect(() => { if (open) setReason('') }, [open])

  const submit = () => {
    const text = reason.trim()
    if (!text || busy) return
    onConfirm(text)
  }

  return (
    <Popup open={open} onClose={onClose} title="Reject action" width={520}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[13px] text-tx-2 m-0">{title}</p>
        <Field
          label="Rejection reason"
          hint="Required. Recorded on the workflow run’s audit trail."
          textarea
          value={reason}
          onChange={setReason}
          placeholder="Why is this action being rejected?"
        />
        {blocked && <div className="text-[11.5px]" style={{ color: 'var(--crit)' }}>{blocked}</div>}
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn danger" disabled={!reason.trim() || busy || blocked !== null} onClick={submit}>
            {busy ? 'Rejecting…' : 'Reject'}
          </button>
        </div>
      </div>
    </Popup>
  )
}

function RunWithoutHunt({ d, inFlight }: { d: WfRunDetail; inFlight: boolean }) {
  const replay = useInvestigateReplay(d.run_id, inFlight)
  const record = investigationOf(d.projection)
  return (
    <>
      {record && <InvestigationTabs record={record} />}
      {replay.kind === 'investigate' && <InvestigateDecisions decisions={replay.decisions} />}
      {replay.kind === 'failed' && (
        <div className="text-[12.5px] py-2" style={{ color: 'var(--crit)' }}>
          Couldn’t read decisions — {replay.message}
        </div>
      )}
      <ComposeDetail d={d} suppressEmpty={replay.kind === 'pending' || replay.kind === 'investigate'} />
    </>
  )
}

type InvestigationTab = 'hyp' | 'evidence' | 'open'

/** An investigation's record in the hunt's own tabs. A view with nothing in it is not
 *  offered, but Explanations always is: an empty board is itself the answer. */
function InvestigationTabs({ record }: { record: HuntView }) {
  const open = record.open_questions ?? []
  const tabs: [InvestigationTab, string, number][] = [
    ['hyp', 'Explanations', record.hypotheses.length],
    ...(record.evidence_count > 0 ? ([['evidence', 'Evidence', record.evidence_count]] as [InvestigationTab, string, number][]) : []),
    ...(open.length > 0 ? ([['open', 'Open questions', open.length]] as [InvestigationTab, string, number][]) : []),
  ]
  const [tab, setTab] = useState<InvestigationTab>('hyp')
  const shown = tabs.some(([k]) => k === tab) ? tab : 'hyp'
  return (
    <HypLabels.Provider value={labelsOf(record.hypotheses)}>
      <div className="detail-tabs" role="tablist" aria-label="Investigation views">
        {tabs.map(([k, label, count]) => (
          <button key={k} role="tab" aria-selected={shown === k} className={`tab${shown === k ? ' active' : ''}`} onClick={() => setTab(k)}>
            {label}<span className="mono text-[10.5px] text-tx-3 ml-1.5">{count}</span>
          </button>
        ))}
      </div>
      {shown === 'hyp' && <HuntStandings hunt={record} />}
      {shown === 'evidence' && <HuntEvidenceTable found={record.evidence ?? []} total={record.evidence_count} />}
      {shown === 'open' && (
        <ul className="text-[12.5px] leading-[1.5] mt-3 mb-0" style={{ paddingLeft: 18 }}>
          {open.map((q) => (
            <li key={q.question_id} className="mb-1">
              {q.question}
              {q.hypothesis_id && <span className="muted text-[11.5px]"> · on <Hyp id={q.hypothesis_id} /></span>}
            </li>
          ))}
        </ul>
      )}
    </HypLabels.Provider>
  )
}

function InvestigateDecisions({ decisions }: { decisions: InvestigateDecisionView[] }) {
  return (
    <div className="modal-section">
      <h4>Decisions</h4>
      {decisions.length === 0 ? (
        <div className="muted text-[12.5px]">No decisions recorded.</div>
      ) : (
        decisions.map((decision) => (
          <div key={decision.iteration} className="mb-3">
            <div className="flex gap-2 items-baseline flex-wrap">
              <span className="muted text-[11.5px]">Iteration {decision.iteration}</span>
              <span className="font-mono text-[12px]">{decision.action}</span>
              <span className="muted text-[11.5px]"><Cost usd={decision.cost_usd} digits={3} /></span>
            </div>
            <div className="text-[12.5px] text-tx-2 leading-[1.5] mt-1">
              <span className="muted text-[11px] uppercase tracking-[0.06em] mr-1.5">model text</span>
              {decision.rationale || '—'}
            </div>
            <DecisionCalls calls={decision.calls} />
          </div>
        ))
      )}
    </div>
  )
}

function DecisionCalls({ calls }: { calls: unknown[] }) {
  if (calls.length === 0) return <div className="muted text-[11.5px] mt-1">No calls followed.</div>
  return (
    <ul className="text-[12px] mt-1 mb-0" style={{ paddingLeft: 18 }}>
      {calls.map((call, at) => {
        const line = callLine(call)
        return (
          <li key={at}>
            <span className="font-mono">{line.tool}</span>
            {line.rest !== '' && <span className="muted"> {line.rest}</span>}
          </li>
        )
      })}
    </ul>
  )
}

/** A run that walks phases has steps and a summary; there is nothing to tab between.
 *  `suppressEmpty` holds the placeholder while a replay read is still out, and while
 *  an investigate body is already showing its decisions. */
function ComposeDetail({ d, suppressEmpty = false }: { d: WfRunDetail; suppressEmpty?: boolean }) {
  const agentMeta = useAgentMeta()
  if (!d.result_summary && !d.phases?.length) {
    if (d.error || suppressEmpty) return null
    // Not compose (no phases, no summary) and nothing folded to read: say so rather than imply it is empty.
    const unreadable = !d.hunt && (typeof d.projection !== 'object' || d.projection === null) && !IN_FLIGHT.includes(d.status)
    return <div className="muted" style={{ padding: '10px 4px' }}>{unreadable ? 'Couldn’t read this run’s record' : 'No additional detail recorded for this run.'}</div>
  }
  return (
    <>
      {d.result_summary && (
        <div className="modal-section">
          <h4>Result summary</h4>
          <ReportBody md={d.result_summary} />
        </div>
      )}
      {!!d.phases?.length && (
        <div className="modal-section">
          <h4>Phases</h4>
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>#</th><th>Agent</th><th>Status</th><th>Duration</th><th>Cost</th></tr></thead>
              <tbody>
                {d.phases.map((p) => (
                  <tr key={p.phase_id}>
                    <td className="muted tight">{p.phase_order}</td>
                    <td>{agentMeta(p.agent_id).label}{p.error && shownPhaseStatus(p) !== 'rejected' && <span className="ml-2" style={{ color: 'var(--crit)' }} title={p.error}>⚠</span>}</td>
                    <td className="tight"><span style={{ color: runStatusColor(shownPhaseStatus(p)) }}>{PHASE_WORD[shownPhaseStatus(p)] ?? p.status}</span></td>
                    <td className="muted tight">{fmtDuration(p.duration_ms)}</td>
                    <td className="muted tight"><Cost usd={p.cost_usd} digits={3} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  )
}

/** Markdown at the panel's type scale rather than the document scale it is written at. */
function ReportBody({ md }: { md: string }) {
  return (
    <div className="text-[12.5px] text-tx-2 leading-[1.55] [&_h1]:text-[15px] [&_h1]:font-semibold [&_h2]:text-[13.5px] [&_h2]:font-semibold [&_h3]:text-[12.5px] [&_h3]:font-semibold [&_h1]:mt-1 [&_h2]:mt-2.5 [&_h3]:mt-2">
      <Markdown>{md}</Markdown>
    </div>
  )
}

/** queued for the worker holding the ledger, so nothing here is instant — the
 *  panel re-reads rather than claiming the run obeyed */
const STEER_ROUTE = 'post /api/agent-runs/{run_id}/directives' as const
const STEER_NEEDS = 'Steering a run needs a role that can start agent runs.'

export function Steer({ runId, hunt, unbilled = false, onSteered }: { runId: string; hunt: boolean; unbilled?: boolean; onSteered: () => void }) {
  const [note, setNote] = useState('')
  const [entity, setEntity] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [said, setSaid] = useState<string | null>(null)
  const may = useAuth().can(STEER_ROUTE)
  const failText = useFailText()

  const send = (kind: string, text: string, fields?: Record<string, unknown>) => {
    setBusy(kind)
    setSaid(null)
    workflowApi
      .steer(runId, kind, text, fields)
      .then(() => { setSaid(`${kind} queued`); setNote(''); setEntity(''); onSteered() })
      .catch((e) => setSaid(failText(e, 'steer runs')))
      .finally(() => setBusy(null))
  }

  // what was typed stays on screen with the refusal; the buttons go
  if (!may) return (
    <div className="modal-section">
      <h4>Steer</h4>
      {(note || entity) && <div className="text-[12.5px] break-words">{[note, entity].filter(Boolean).join(' · ')}</div>}
      <div className="muted text-[11.5px] mt-2">{said ?? STEER_NEEDS}</div>
    </div>
  )

  return (
    <div className="modal-section">
      <h4>Steer</h4>
      {hunt && <SteerExtend busy={busy !== null} unbilled={unbilled} note={note} send={send} />}
      <div className="flex gap-2 items-center flex-wrap">
        {hunt && (
          <button className="btn ghost" disabled={busy !== null} onClick={() => send('conclude', note.trim())}>
            conclude
          </button>
        )}
        <TextInput
          className="grow"
          placeholder="A note for the run — sent with the button you press, or on its own."
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
        <button className="btn ghost" disabled={busy !== null || !note.trim()} onClick={() => send('note', note.trim())}>
          note
        </button>
      </div>
      {hunt && <SteerEntity busy={busy !== null} entity={entity} setEntity={setEntity} note={note} send={send} />}
      {said && <div className="muted text-[11.5px] mt-2">{said}</div>}
    </div>
  )
}

/** Keep going on the run page: the shared control, sending the shared directive with the note typed below. */
function SteerExtend({
  busy, unbilled, note, send,
}: {
  busy: boolean
  unbilled: boolean
  note: string
  send: (kind: string, text: string, fields?: Record<string, unknown>) => void
}) {
  return (
    <div className="mb-2">
      <KeepGoing busy={busy} unbilled={unbilled} onGrant={(grant) => send('extend', note.trim(), { grant })} />
    </div>
  )
}

/** The directives that name something rather than just say something, and so need a
 *  typed field the note cannot carry. */
function SteerEntity({
  busy, entity, setEntity, note, send,
}: {
  busy: boolean
  entity: string
  setEntity: (value: string) => void
  note: string
  send: (kind: string, text: string, fields?: Record<string, string>) => void
}) {
  return (
    <div className="flex gap-2 items-center flex-wrap mt-2">
      <TextInput
        className="grow"
        placeholder="type:value — e.g. ip:45.77.53.176"
        value={entity}
        onChange={(e) => setEntity(e.target.value)}
      />
      <button
        className="btn ghost"
        disabled={busy || !entity.trim()}
        title="Mark known-benign: its evidence stands, the hunt opens no new work on it."
        onClick={() => send('benign', note.trim(), { entity_key: entity.trim() })}
      >
        known-benign
      </button>
      <button
        className="btn ghost"
        disabled={busy || !note.trim()}
        title="Put a lead on the frontier — what you want looked at, and the entity it is about."
        onClick={() => send('lead', note.trim(), entity.trim() ? { entity_key: entity.trim() } : undefined)}
      >
        add lead
      </button>
      <button
        className="btn ghost"
        disabled={busy || !note.trim()}
        title="Declare a blind spot no query will report — 'we have no EDR on that subnet'."
        onClick={() => send('gap', note.trim())}
      >
        declare gap
      </button>
    </div>
  )
}

/** What evidence actually cited, falling back to a declared technique so a run
 *  from before the two were separated still reads correctly. */
function techniquesOf(h: HuntStanding): string {
  const cited = h.techniques_cited ?? []
  return cited.length > 0 ? cited.join(', ') : h.attack_technique || ''
}

/** The corroboration a verdict rested on, in the report's own words. */
function strengthLine(s: HuntStrength): string {
  return [
    `${s.corroborating_sources} corroborating source ${s.corroborating_sources === 1 ? 'system' : 'systems'}`,
    `${s.contradicting_records} contradicting ${s.contradicting_records === 1 ? 'record' : 'records'}`,
    `${s.open_gaps} open ${s.open_gaps === 1 ? 'gap' : 'gaps'}`,
    s.attacker_influenceable_only ? 'support is attacker-influenceable only' : 'support is not attacker-authored alone',
    s.survived_disconfirmation ? 'survived disconfirmation' : 'did not survive disconfirmation',
  ].join(', ')
}

/** What a hunt has tested and how each belief stands — its equivalent of phase rows. */
/** A belief nothing has been ruled against yet reads differently from one every record
 *  was weighed against and set aside: the second is a hunt that looked. */
function BearingCell({ tally }: { tally?: Bearing }) {
  if (tally === undefined || tally.supports + tally.weakens + tally.ruledOut === 0) {
    return <span className="muted">nothing ruled yet</span>
  }
  if (tally.supports + tally.weakens === 0) {
    return <span className="muted" title={`weighed against ${tally.ruledOut} record(s), none bore on it`}>not engaged</span>
  }
  return (
    <span className="whitespace-nowrap">
      <b>{tally.supports}</b> for · <b>{tally.weakens}</b> against
    </span>
  )
}

function HuntStandings({ hunt }: { hunt: HuntView }) {
  const strengthOf = (id: string) =>
    hunt.report?.hypotheses.find((h) => h.hypothesis_id === id)?.evidence_strength ?? null
  // Sorted rather than filtered: the benign account is what the others are measured against.
  const ordered = [...hunt.hypotheses].sort(
    (a, b) => Number(a.provenance === 'base_rate') - Number(b.provenance === 'base_rate'),
  )
  const tallies = bearings(hunt.evidence ?? [])
  // One run-level fact, said once. A terminal coerces every unresolved belief with the
  // same sentence, which printed per row is the run bar's news repeated nine times.
  const reasons = new Set(ordered.map((h) => h.resolution_reason).filter((why) => !!why))
  const shared = reasons.size === 1 && ordered.length > 1 ? [...reasons][0] : null
  // The rulings are counted over the records the projection carries, which is capped.
  const partial = (hunt.evidence?.length ?? 0) < hunt.evidence_count
  return (
    <div style={{ marginTop: 12 }}>
      <div className="muted text-[11.5px] mb-2">
        {hunt.evidence_count} piece{hunt.evidence_count === 1 ? '' : 's'} of evidence gathered so far.
        {partial && ` Rulings counted over the ${hunt.evidence?.length} most recent.`}
        {shared !== null && <> All of them: {shared}.</>}
      </div>
      {hunt.hypotheses.length === 0 && <div className="muted" style={{ padding: '4px 0' }}>No hypotheses on the board yet.</div>}
      {hunt.hypotheses.length > 0 && (
        <div className="table-wrap">
          <table className="tbl">
            <thead><tr><th className="tight" /><th>Statement</th><th className="tight">Evidence</th><th>Techniques cited</th><th>Standing</th></tr></thead>
            <tbody>
              {ordered.map((h) => {
                const strength = strengthOf(h.hypothesis_id)
                const tag = provenanceTag(h.provenance)
                return (
                  <tr key={h.hypothesis_id}>
                    <td className="tight"><Hyp id={h.hypothesis_id} /></td>
                    <td>
                      {h.statement}
                      {tag && <span className="chip ml-2" style={{ fontSize: 10 }} title={tag.title}>{tag.text}</span>}
                      {h.resolution_reason && shared === null && <div className="muted text-[11px]">{h.resolution_reason}</div>}
                      {strength && <div className="muted text-[11px]">{strengthLine(strength)}</div>}
                      <RefusedSubjects subjects={h.refused_subjects} unhunted={h.unhunted === true} />
                    </td>
                    <td className="tight"><BearingCell tally={tallies.get(h.hypothesis_id)} /></td>
                    <td className="muted">{techniquesOf(h) || '—'}</td>
                    <td className="tight"><HypothesisWord status={h.status} supports={h.supports ?? tallies.get(h.hypothesis_id)?.supports} weakens={h.weakens ?? tallies.get(h.hypothesis_id)?.weakens} unhunted={h.unhunted === true} /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** Questions the hunt could not answer. Its own section because "not there" and
 *  "could not look" read identically otherwise, and only one clears a hypothesis. */
/** Rows across every kind, notes included. Null when the read could not be served: a zero there
 *  would read as "memory holds nothing about these entities", which is what an
 *  answered read that came back empty says. */
function recalledCount(recall: HuntRecall): number | null {
  if (recall.unavailable !== undefined) return null
  return (recall.verdicts?.length ?? 0) + (recall.gaps?.length ?? 0) + (recall.sightings?.length ?? 0) + (recall.notes?.length ?? 0)
}

function fmtWindow(w: RecalledWindow): string {
  return w.first_seen === w.last_seen ? fmtStarted(w.first_seen) : `${fmtStarted(w.first_seen)} → ${fmtStarted(w.last_seen)}`
}

/** Which investigation left the row, not which run read it: one read returns rows
 *  from many, and a Case is not a hunt. */
function RecalledFromCell({ row }: { row: RecalledFrom }) {
  return (
    <>
      <span className="mono text-[11px]">{row.investigation_id}</span>
      <div className="muted text-[11px]">{row.investigation_kind}, concluded {fmtStarted(row.concluded_at)}</div>
    </>
  )
}

/** Per kind and per reason: a per-key cap says one entity had more history than its
 *  share, an overall cap says the read was simply broad, and summing them keeps the
 *  number while discarding the half a reader would act on. */
function droppedNote(recall: HuntRecall): string | null {
  const dropped = recall.dropped
  if (dropped === undefined) return null
  const held: string[] = []
  for (const kind of ['notes', 'verdicts', 'gaps', 'sightings'] as const) {
    const rows = dropped[kind]
    if (rows === undefined) continue
    if (rows.per_key_cap > 0) held.push(`${rows.per_key_cap} ${kind} past one entity's share`)
    if (rows.overall_cap > 0) held.push(`${rows.overall_cap} ${kind} past the read's own limit`)
  }
  // Not lost: each burst's newest close says how many it stands for on its own row.
  const collapsed = dropped.verdicts.collapsed ?? 0
  const lines: string[] = []
  if (held.length > 0) lines.push(`Some history was not carried: ${held.join(', ')}.`)
  if (collapsed > 0) lines.push(`${collapsed} verdicts were folded into the newest close of their burst.`)
  return lines.length === 0 ? null : lines.join(' ')
}

/** What the hunt was shown before its first decision. Rendered from the payload the
 *  run journaled, so this is the record it actually opened on — re-reading memory
 *  here would show a neighbourhood that has moved since. */
function HuntMemory({ recall }: { recall: HuntRecall }) {
  const asked = recall.keys.length === 0 ? 'no entities' : recall.keys.join(', ')

  if (recall.unavailable !== undefined) {
    return (
      <div style={{ marginTop: 12 }}>
        <h4>What this hunt knew going in</h4>
        <div className="text-[12.5px]">Episodic memory could not be read, so the hunt ran without it.</div>
        <div className="muted text-[11.5px] mt-2">{recall.unavailable}</div>
        <div className="muted text-[11.5px] mt-2">
          It would have asked about <span className="mono">{asked}</span>. Nothing this hunt concluded rests on what
          earlier investigations found.
        </div>
      </div>
    )
  }

  const verdicts = recall.verdicts ?? []
  const gaps = recall.gaps ?? []
  const sightings = recall.sightings ?? []
  const notes = recall.notes ?? []
  const dropped = droppedNote(recall)

  return (
    <div style={{ marginTop: 12 }}>
      <h4>What this hunt knew going in</h4>
      <div className="muted text-[11.5px] mb-2">
        Read on <span className="mono">{asked}</span>, as of {fmtStarted(recall.as_of)}. The state of memory read by
        the hunt when opened.
      </div>

      {verdicts.length + gaps.length + sightings.length + notes.length === 0 && (
        <div className="muted text-[12.5px] py-2">
          Nothing had been concluded about {recall.keys.length === 1 ? 'this entity' : 'these entities'} before this
          hunt. The read ran and came back empty: this is the first investigation on record to look.
        </div>
      )}

      {notes.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4>Told by your team ({notes.length})</h4>
          <div className="muted text-[11.5px] mb-2">What a person on the team said. Context to weigh, not a finding.</div>
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>Note</th><th>Entity</th><th>From</th></tr></thead>
              <tbody>
                {notes.map((n) => (
                  <tr key={n.investigation_id}>
                    <td>{n.statement}</td>
                    <td className="mono tight text-[11px]">{n.entity_key}</td>
                    <td className="tight">
                      {n.written_by || '—'}
                      <div className="muted text-[11px]">{utcDay(n.concluded_at) ?? '—'}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {verdicts.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4>Settled by earlier investigations ({verdicts.length})</h4>
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>Outcome</th><th>Claim</th><th>Subjects</th><th>From</th></tr></thead>
              <tbody>
                {verdicts.map((v) => (
                  <tr key={`${v.investigation_id}|${v.hypothesis_id}`}>
                    <td className="tight">{v.outcome}</td>
                    <td>
                      {v.statement}
                      {v.rationale && <div className="muted text-[11px]">{v.rationale}</div>}
                      {v.attacker_influenceable_only && (
                        <div className="muted text-[11px]">Rests only on evidence an adversary could have written.</div>
                      )}
                      <div className="muted text-[11px]">
                        activity {fmtWindow(v.window)}{v.window_source === 'asserted' ? ' (asserted)' : ''} · {v.trust}
                      </div>
                      {v.burst != null && v.burst.count > 1 && (
                        <div className="muted text-[11px]">
                          One of {v.burst.count} same-outcome closes on <span className="mono">{v.burst.entity_key}</span>{' '}
                          between {fmtStarted(v.burst.first_concluded_at)} and {fmtStarted(v.burst.last_concluded_at)}; the newest is shown.
                        </div>
                      )}
                    </td>
                    <td className="mono tight text-[11px]">{v.subject_entities.join(', ')}</td>
                    <td className="tight"><RecalledFromCell row={v} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {gaps.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4>Left unanswered by earlier investigations ({gaps.length})</h4>
          <div className="muted text-[11.5px] mb-2">Asked before and never settled — an open question, not a finding.</div>
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>Claim</th><th>Why it stands open</th><th>Subjects</th><th>From</th></tr></thead>
              <tbody>
                {gaps.map((g) => (
                  <tr key={`${g.investigation_id}|${g.hypothesis_id}`}>
                    <td>{g.statement}</td>
                    {/* Not tight: the disposition is one word but the reason under it is a
                        sentence, and nowrap on a sentence takes the whole row -- which leaves
                        the claim beside it a column one character wide. */}
                    <td>
                      {g.disposition}
                      {g.reason && <div className="muted text-[11px]">{g.reason}</div>}
                    </td>
                    <td className="mono tight text-[11px]">{g.subject_entities.join(', ')}</td>
                    <td className="tight"><RecalledFromCell row={g} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {sightings.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h4>Seen by earlier investigations ({sightings.length})</h4>
          <div className="muted text-[11.5px] mb-2">Where an entity turned up before. A lead, not a conclusion.</div>
          <div className="table-wrap">
            <table className="tbl">
              <thead><tr><th>Entity</th><th>Source</th><th>Hits</th><th>Window</th><th>From</th></tr></thead>
              <tbody>
                {sightings.map((one) => (
                  <tr key={`${one.investigation_id}|${one.entity_key}|${one.source_system}`}>
                    <td className="mono tight text-[11px]">
                      {one.entity_key}
                      {one.attacker_influenceable && <div className="muted text-[11px]">attacker-influenceable</div>}
                    </td>
                    <td className="muted tight">{one.source_system}</td>
                    <td className="muted tight">{one.hit_count}</td>
                    <td className="muted tight text-[11px]">{fmtWindow(one.window)}</td>
                    <td className="tight"><RecalledFromCell row={one} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {dropped !== null && <div className="muted text-[11px] mt-2">{dropped}</div>}
    </div>
  )
}

function HuntGaps({ gaps }: { gaps: HuntGap[] }) {
  if (gaps.length === 0) return null
  const asked = groupedGaps(gaps)
  return (
    <div style={{ marginTop: 12 }}>
      <h4>Visibility gaps ({gaps.length})</h4>
      <div className="muted text-[11.5px] mb-2">Each is a blind spot, not a finding.</div>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th>Turn</th><th>Bears on</th><th>What went unanswered</th></tr></thead>
          <tbody>
            {asked.map((g) => (
              <tr key={g.key}>
                <td className="muted tight">{g.iteration}</td>
                <td className="muted tight"><Hyp id={g.hypothesis_id} /></td>
                <td>
                  {g.query_intent || g.reasons[0]}
                  {g.query_intent && g.reasons.map((reason) => (
                    <div key={reason} className="muted text-[11px]">{reason}</div>
                  ))}
                  {g.workers > 1 && <div className="muted text-[11px]">{g.workers} workers, same question.</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** One row per question, not per worker: a fan-out sends the same query_intent to
 *  every worker, so a failure would otherwise repeat it and bury the reasons. */
function groupedGaps(gaps: HuntGap[]) {
  const byQuestion = new Map<string, { key: string; iteration: number; hypothesis_id: string | null; query_intent: string; reasons: string[]; workers: number }>()
  for (const gap of gaps) {
    const intent = gap.query_intent ?? ''
    const key = `${gap.iteration}|${gap.hypothesis_id ?? ''}|${intent}`
    const held = byQuestion.get(key)
    if (held === undefined) {
      byQuestion.set(key, {
        key,
        iteration: gap.iteration,
        hypothesis_id: gap.hypothesis_id ?? null,
        query_intent: intent,
        reasons: [gap.summary],
        workers: 1,
      })
      continue
    }
    held.workers += 1
    if (!held.reasons.includes(gap.summary)) held.reasons.push(gap.summary)
  }
  return [...byQuestion.values()]
}

function HuntEscalations({ handoffs }: { handoffs: HuntHandoff[] }) {
  if (handoffs.length === 0) return null
  return (
    <div style={{ marginTop: 12 }}>
      <h4>Escalated to incident response ({handoffs.length})</h4>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th>Case</th><th>Hypothesis</th><th>Why</th></tr></thead>
          <tbody>
            {handoffs.map((h, i) => (
              <tr key={`${h.case_id}:${h.handoff_key ?? i}`}>
                <td className="mono tight" style={{ fontSize: 11 }}>
                  <Link to={{ pathname: '/cases', search: `?case=${encodeURIComponent(h.case_id)}` }} className="underline" title={h.handoff_key ? `The hunt calls it ${h.handoff_key}` : undefined}>
                    {h.case_id}
                  </Link>
                </td>
                <td className="muted tight"><Hyp id={h.hypothesis_id} /></td>
                <td>{h.rationale}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Where a human was in the loop, and where policy stood in for one. */
function HuntCheckpoints({ checkpoints }: { checkpoints: HuntCheckpoint[] }) {
  if (checkpoints.length === 0) return null
  return (
    <div style={{ marginTop: 16 }}>
      <h4>Checkpoints ({checkpoints.length})</h4>
      <div className="table-wrap">
        <table className="tbl">
          <thead><tr><th>Class</th><th>Question</th><th>Answer</th></tr></thead>
          <tbody>
            {checkpoints.map((c) => (
              <tr key={c.checkpoint_id}>
                <td className="muted tight">{c.class}</td>
                <td>{c.question}</td>
                <td className="muted">
                  {c.resolution ? `${c.resolution.answer} by ${c.resolution.actor}${c.resolution.text ? ` — ${c.resolution.text}` : ''}` : 'still pending'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function EditModal({ wf, onClose, onSaved }: { wf: Workflow; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(wf.name)
  const [description, setDescription] = useState(wf.desc)
  const [useCase, setUseCase] = useState(wf.useCase)
  const [triggers, setTriggers] = useState(wf.cmds.join('\n'))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failText = useFailText()
  // refused for a missing permission: what was typed stays, and Save does not offer itself again
  const [refused, setRefused] = useState(false)

  const save = () => {
    setBusy(true)
    setError(null)
    workflowApi
      .updateCustom(wf.id, {
        name: name.trim(),
        description: description.trim(),
        use_case: useCase.trim(),
        trigger_examples: triggers.split('\n').map((t) => t.trim()).filter(Boolean),
      })
      .then(onSaved)
      .catch((e) => { setRefused(refusalOf(e) === 'permission'); setError(failText(e, 'change workflows')); setBusy(false) })
  }

  return (
    <Popup open onClose={onClose} title={`Edit · ${wf.name}`}>
      <div className="flex flex-col gap-3.5">
        <Field label="Name" value={name} onChange={setName} />
        <Field label="Description" value={description} onChange={setDescription} textarea />
        <Field label="Use case" value={useCase} onChange={setUseCase} textarea />
        <Field label="Trigger examples (one per line)" value={triggers} onChange={setTriggers} textarea mono />
        <p className="text-[11.5px] text-tx-3">Stages are not editable yet.</p>
        {error && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{error}</div>}
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={busy || refused || !name.trim()} onClick={save}>{busy ? 'Saving…' : 'Save changes'}</button>
        </div>
      </div>
    </Popup>
  )
}

function DeleteModal({ wf, onClose, onDeleted }: { wf: Workflow; onClose: () => void; onDeleted: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failText = useFailText()
  const [refused, setRefused] = useState(false)

  const del = () => {
    setBusy(true)
    setError(null)
    workflowApi
      .deleteCustom(wf.id)
      .then(onDeleted)
      .catch((e) => { setRefused(refusalOf(e) === 'permission'); setError(failText(e, 'delete workflows')); setBusy(false) })
  }

  return (
    <Popup open onClose={onClose} title="Delete workflow" width={460}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[13px] text-tx-2 leading-[1.5]">Delete <strong>{wf.name}</strong>? This removes the custom workflow definition. Past run history is retained.</p>
        {error && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{error}</div>}
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn danger" disabled={busy || refused} style={{ opacity: busy || refused ? 0.5 : 1 }} onClick={del}><Icon name="trash" /> {busy ? 'Deleting…' : 'Delete'}</button>
        </div>
      </div>
    </Popup>
  )
}

const CHANGES_LABEL = { read_only: 'Read-only', asks_first: 'Asks first', on_its_own: 'On its own' } as const
const CHANGES_TIP = 'Its actions wait for you unless Settings › Limits & autonomy lets the run take them.'
const SUCCESS_TIP = {
  source: 'Workflow steps and chat turns.',
  calculation: 'The share that ran to the end.',
  limit: 'Running to the end does not mean the conclusion was right.',
}
const ASSIGNMENT_NOTE = 'Workflow runs use the investigation assignment in Settings › AI models.'

/** `onToggled` runs after an agent is switched, so the workflow cards (which say when an agent they need is off) read the new state. */
function AgentsTab({ feed, onToggled, openChat }: { feed: Feed<AgentTemplate>; onToggled: () => void; openChat?: ConsoleScreenProps['openChat'] }) {
  const { rows, phase, error, reload } = feed
  const [editId, setEditId] = useOpenItem('agent', 'agents')
  // the builder opens from the address: ?agent=<id> a saved one, ?new=investigate, ?new=blank or ?new=<custom id> to start
  // from investigate, a blank file or a copy, ?new=import with the file in the history entry's state, ?build=<description>
  // as /build opens it
  const { can } = useAuth()
  const failText = useFailText()
  // a new agent or a copy opens the builder on investigate's file or the copy, is checked, then saved
  const canEdit = can('put /api/v1/agents/{agent_id}') && can('post /api/agents/custom/check')
  const canCreate = canEdit && can('get /api/agents/custom/_starter')
  const canDelete = can('delete /api/v1/agents/{agent_id}')
  const canToggle = can('put /api/agents/agents/{agent_id}/enabled')
  const canRun = can('post /api/workflows/{workflow_id}/execute')
  const [creating, setCreating] = useState(false)
  const [params, setParams] = useSearchParams()
  const location = useLocation()
  const newFrom = editId ? null : params.get('new')
  const build = editId || newFrom ? null : params.get('build')
  // Opening the builder adds a history entry, so Back returns to the list; a built-in's drawer replaces it as before.
  // The entry is marked, so Close goes back to the list rather than adding another.
  const BUILDER = { builder: true }
  const navState = location.state as { builder?: boolean; imported?: Imported } | null
  const opened = navState?.builder === true
  // an imported file is too large for the address, so it rides in the history entry
  const startNew = (from: string, imported?: Imported) => { setCreating(false); setParams({ tab: 'agents', new: from }, { state: imported ? { ...BUILDER, imported } : BUILDER }) }
  const openAgent = (handle: string) => (handle.startsWith('custom-') ? setParams({ tab: 'agents', agent: handle }, { state: BUILDER }) : setEditId(handle))
  const closeBuilder = () => (opened ? navigate(-1) : setEditId(null))
  // a create moves the address to the new id without reopening the builder
  const adopted = useRef<{ id: string; key: string } | null>(null)
  // one key for /build: a second one drafts into the open builder instead of replacing it
  const want = editId ? `agent:${editId}` : newFrom ? `new:${newFrom}` : build !== null ? 'build' : null
  const builderKey = adopted.current && adopted.current.id === editId ? adopted.current.key : want
  const [deleteAgent, setDeleteAgent] = useState<AgentTemplate | null>(null)
  const [runAgent, setRunAgent] = useState<AgentTemplate | null>(null)
  const navigate = useNavigate()
  // optimistic On switches, dropped when the list reloads
  const [enabledNow, setEnabledNow] = useState<Record<string, boolean>>({})
  const [toggleErr, setToggleErr] = useState<string | null>(null)
  useEffect(() => setEnabledNow({}), [rows])

  const [query, setQuery] = useState('')
  const [origin, setOrigin] = useState('all')
  const [changes, setChanges] = useState('all')
  const clearFilters = () => { setQuery(''); setOrigin('all'); setChanges('all') }
  const term = query.trim().toLowerCase()
  const builtins = rows.filter((a) => !a.custom)
  const custom = rows.filter((a) => a.custom)
  const matches = [...builtins, ...custom].filter((a) =>
    (origin === 'all' || a.custom === (origin === 'custom')) &&
    [a.name, a.handle, a.does, a.model].some((field) => field?.toLowerCase().includes(term)),
  )
  const byChange = (value: string) => matches.filter((a) => (a.changes ?? 'unknown') === value)
  const visible = changes === 'all' ? matches : byChange(changes)
  // by id, not by row: a fresh copy is open before the reloaded list has it
  const builtinOpen = !!editId && !editId.startsWith('custom-')
  const editOpen = editId ? rows.find((a) => a.handle === editId) : undefined

  const setEnabled = (a: AgentTemplate, on: boolean) => {
    setToggleErr(null)
    setEnabledNow((m) => ({ ...m, [a.handle]: on }))
    agentsApi.setEnabled(a.handle, on).then(onToggled).catch((e) => {
      setEnabledNow((m) => ({ ...m, [a.handle]: !on }))
      setToggleErr(`Couldn’t turn ${a.name} ${on ? 'on' : 'off'}: ${failText(e, 'turn agents on or off')}`)
    })
  }

  // the builder is a page in place of the list
  if (!builtinOpen && builderKey) return (
    <AgentBuilder
      key={builderKey}
      agentId={editId}
      from={newFrom}
      imported={newFrom === 'import' ? navState?.imported ?? null : null}
      intent={build}
      toolChanges={rows.find((a) => a.handle === editId)?.toolChanges}
      // offered while the agent is on: chat refuses one that is off
      onAsk={openChat && editOpen && (enabledNow[editOpen.handle] ?? editOpen.enabled) ? () => {
        closeBuilder()
        openChat(undefined, { agent: { id: editOpen.handle, name: editOpen.name } })
      } : undefined}
      onClose={() => { adopted.current = null; closeBuilder() }}
      // the builder stays open on what the save noted; the list reads the agent again. The address moves to the
      // new id in place, so Back never reopens the "new" address
      onSaved={(id, created) => {
        reload()
        if (created && builderKey) { adopted.current = { id, key: builderKey }; setParams({ tab: 'agents', agent: id }, { replace: true, state: location.state }) }
      }}
    />
  )

  return (
    <div className="ag-page">
      <div className="ag-bar">
        <span className="ag-summary">
          {phase === 'ready' ? `${builtins.length} built in · ${custom.length} of your own` : 'Built-in agents and your own'}
        </span>
        <button className="ag-btn" title="Refresh" aria-label="Refresh" onClick={reload}><Icon name="refresh" /></button>
        {canCreate && <button className="ag-btn primary" onClick={() => setCreating(true)}><Icon name="plus" /> Create agent</button>}
      </div>

      {toggleErr && <div className="ag-err" role="alert">{toggleErr}</div>}
      {phase === 'loading' && <StateMsg><EmptyState loading compact icon="brain" title="Loading agents…" /></StateMsg>}
      {phase === 'error' && <StateMsg><EmptyState error icon="alert" title="Couldn’t load agents" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></StateMsg>}
      {phase === 'refused' && <StateMsg><EmptyState icon="lock" title="Agents are not shown" body={error} /></StateMsg>}
      {phase === 'ready' && rows.length === 0 && <StateMsg><EmptyState icon="brain" title="No agents yet" body={canCreate ? 'Build a custom SOC agent or refresh to load built-in templates.' : 'Refresh to load built-in templates.'} primary={canCreate ? { label: 'Create agent', onClick: () => setCreating(true), icon: 'plus' } : undefined} secondary={{ label: 'Refresh', onClick: reload, icon: 'refresh' }} /></StateMsg>}

      {phase === 'ready' && rows.length > 0 && (
        <>
          <div className="agent-filters flex flex-wrap items-center gap-2">
            <input type="search" className="field-input" style={{ flex: '1 1 240px', minWidth: 0, maxWidth: 360 }} aria-label="Search agents" placeholder="Search agents, descriptions or models" value={query} onChange={(e) => setQuery(e.target.value)} />
            <select className="field-input" style={{ width: 'auto' }} aria-label="Agent origin" value={origin} onChange={(e) => setOrigin(e.target.value)}>
              <option value="all">All agents</option>
              <option value="builtin">Built in</option>
              <option value="custom">Yours</option>
            </select>
            <select className="field-input" style={{ width: 'auto' }} aria-label="How agents make changes" value={changes} onChange={(e) => setChanges(e.target.value)}>
              <option value="all">Any behavior</option>
              {Object.entries({ ...CHANGES_LABEL, unknown: 'Not reported' }).map(([value, label]) => (
                <option key={value} value={value}>{label} ({byChange(value).length})</option>
              ))}
            </select>
            <span className="ag-foot" role="status">{visible.length} of {rows.length} agents</span>
            {(term || origin !== 'all' || changes !== 'all') && <button type="button" className="ag-btn" onClick={clearFilters}>Clear filters</button>}
          </div>
          {visible.length === 0 ? <EmptyState icon="filter" title="No matching agents" body="Try a different name or clear the filters." /> : (
            <AgentTable
              agents={visible.map((a) => ({ ...a, enabled: enabledNow[a.handle] ?? a.enabled }))}
              onOpen={(a) => openAgent(a.handle)}
              onToggle={canToggle ? setEnabled : undefined}
              renderActions={(a) => a.custom ? (
                <span className="row-act">
                  {canRun && <RunAgentButton agent={a} onRun={setRunAgent} />}
                  <button title={canEdit ? 'Edit' : `Open ${a.name}, read only`} aria-label={`${canEdit ? 'Edit' : 'Open'} ${a.name}`} onClick={() => openAgent(a.handle)}><Icon name={canEdit ? 'edit' : 'eye'} /></button>
                  {canCreate && <button title="Copy into a new agent" aria-label={`Copy ${a.name}`} onClick={() => startNew(a.handle)}><Icon name="copy" /></button>}
                  {canDelete && <button title="Delete" aria-label={`Delete ${a.name}`} onClick={() => setDeleteAgent(a)}><Icon name="trash" /></button>}
                </span>
              ) : (
                <span className="row-act">
                  {canRun && <RunAgentButton agent={a} onRun={setRunAgent} />}
                  <button title={`Open ${a.name}, read only`} aria-label={`Open ${a.name}`} onClick={() => setEditId(a.handle)}><Icon name="eye" /></button>
                </span>
              )}
            />
          )}
          <p className="ag-foot">{ASSIGNMENT_NOTE}</p>
          {(!canCreate || !canToggle || !canRun) && (
            <p className="ag-foot">
              {[!canRun && 'Running an agent needs a role that can start agent runs.', (!canCreate || !canToggle) && 'Building, changing or switching agents needs a role that can edit workflows and agents.'].filter(Boolean).join(' ')}
            </p>
          )}
        </>
      )}

      {builtinOpen && editId && (
        <AgentDrawer
          key={editId}
          agentId={editId}
          onAsk={openChat && editOpen && (enabledNow[editOpen.handle] ?? editOpen.enabled) ? () => {
            setEditId(null)
            openChat(undefined, { agent: { id: editOpen.handle, name: editOpen.name } })
          } : undefined}
          onClose={() => setEditId(null)}
        />
      )}
      {creating && (
        <CreateAgentDialog
          customs={rows.filter((a) => a.custom)}
          onClose={() => setCreating(false)}
          onOpen={(from) => startNew(from)}
          onImport={(name, text) => startNew('import', { name, text })}
        />
      )}
      {deleteAgent && <AgentDeleteModal agent={deleteAgent} onClose={() => setDeleteAgent(null)} onDeleted={() => { setDeleteAgent(null); reload() }} />}
      {runAgent && (
        <RunModal
          wf={{ id: `agent-run-${runAgent.handle}`, name: runAgent.name, huntLike: false, runKind: 'compose' }}
          agent
          onClose={() => setRunAgent(null)}
          onStarted={() => setRunAgent(null)}
          onWatch={(runId) => { setRunAgent(null); navigate(`/workflows?run=${encodeURIComponent(runId)}`) }}
        />
      )}
    </div>
  )
}

function RunAgentButton({ agent, onRun }: { agent: AgentTemplate; onRun: (agent: AgentTemplate) => void }) {
  return (
    <button
      title={agent.enabled ? `Run ${agent.name} on an alert or case` : `${agent.name} is off`}
      aria-label={`Run ${agent.name}`}
      disabled={!agent.enabled}
      onClick={() => onRun(agent)}
    >
      <Icon name="play" />
    </button>
  )
}

/** `onToggle` absent: the On column reads as plain words. */
function AgentTable({ agents, onOpen, onToggle, renderActions }: {
  agents: AgentTemplate[]
  onOpen: (a: AgentTemplate) => void
  onToggle?: (a: AgentTemplate, on: boolean) => void
  renderActions: (a: AgentTemplate) => React.ReactNode
}) {
  // a click on the switch or a row action must not also open the row
  const stop = (e: React.SyntheticEvent) => e.stopPropagation()
  return (
    <div className="ag-card">
      <table className="tbl agents-tbl">
        <colgroup>
          <col className="c-agent" /><col className="c-does" /><col className="c-model" /><col className="c-skills col-low" /><col className="c-changes col-low" />
          <col className="c-runs col-low" /><col className="c-success" /><col className="c-on" />
        </colgroup>
        <thead><tr>
          <th>Agent<span className="col-low-note ag-hide-note">Skills, changes things and runs are hidden while Ask Vigil is open</span></th>
          <th>What it does</th><th>Model</th><th className="col-low">Skills</th><th className="col-low">Changes things?</th><th className="col-low">Runs, 7 days</th>
          <th><span className="ag-th-info">Success<InfoTip label="How success is calculated" {...SUCCESS_TIP} /></span></th><th>On</th>
        </tr></thead>
        <tbody>
          {agents.map((a) => {
            const source = modelSource(a)
            return (
              <tr key={a.handle} className={`clickable${a.enabled ? '' : ' ag-off'}`} onClick={() => onOpen(a)}>
                <td>
                  <div className="ag-agent">
                    <button type="button" className="ag-who" title={a.custom ? `Edit ${a.name}` : `Open ${a.name}`}>
                      <span className="ag-ini">{a.ini}</span>
                      <span className="ag-who-txt"><span className="ag-name">{a.name}</span><span className="ag-sub">{a.custom ? 'Yours' : 'Built in'}</span></span>
                    </button>
                    <span onClick={stop}>{renderActions(a)}</span>
                  </div>
                </td>
                <td><span className="ag-does" title={a.does}>{a.does}</span></td>
                <td>
                  {a.model
                    ? <span className="ag-model"><span className="ag-model-name" title={a.model}>{a.model}</span>{source && <span className="ag-sub">{source}</span>}</span>
                    : <span className="ag-dash">—</span>}
                </td>
                <td className="ag-num col-low">{a.skills}</td>
                <td className="col-low">
                  {a.changes
                    ? <span className={`ag-chg ${a.changes}`} title={a.changes === 'asks_first' ? CHANGES_TIP : undefined}>{CHANGES_LABEL[a.changes]}</span>
                    : <span className="ag-dash">—</span>}
                </td>
                <td className="ag-num col-low">{a.runs7d === null ? '—' : a.runs7d.toLocaleString('en-US')}</td>
                <td>
                  <span className="ag-rate flex-wrap">
                    {a.successPct === null ? '—' : `${a.successPct.toFixed(1)}%`}
                    {a.successPct !== null && <LevelBadge variant="pill" level={a.successLevel} />}
                  </span>
                </td>
                <td className="ag-on" onClick={stop}>
                  {onToggle ? <Toggle checked={a.enabled} label={`${a.name} on`} onChange={(v) => onToggle(a, v)} /> : <span className="ag-sub">{a.enabled ? 'On' : 'Off'}</span>}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function AgentDeleteModal({ agent, onClose, onDeleted }: { agent: AgentTemplate; onClose: () => void; onDeleted: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failText = useFailText()
  const [refused, setRefused] = useState(false)

  const del = () => {
    setBusy(true)
    setError(null)
    agentsApi
      .deleteManifest(agent.handle)
      .then(onDeleted)
      .catch((e) => { setRefused(refusalOf(e) === 'permission'); setError(failText(e, 'delete agents')); setBusy(false) })
  }

  return (
    <Popup open onClose={onClose} title="Delete agent" width={460}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[13px] text-tx-2 leading-[1.5]">Delete <strong>{agent.name}</strong>? This cannot be undone. Built-in agents are unaffected.</p>
        {error && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{error}</div>}
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn danger" disabled={busy || refused} style={{ opacity: busy || refused ? 0.5 : 1 }} onClick={del}><Icon name="trash" /> {busy ? 'Deleting…' : 'Delete'}</button>
        </div>
      </div>
    </Popup>
  )
}

const SKILL_GRANT_INFO = 'Each of these is offered the whole library, not a chosen set. Every workflow run except playbooks is also offered the skills you add, beside the built-in ones its kind uses. How much each skill is used is on its row.'
const SKILL_USAGE_INFO = 'Reads of the skill body by an agent, counted over the last 7 days. Reads of a supporting file do not count again.'

// The row's usage line (#1560): skill reads are recorded now, so this
// renders the 7-day counts the API returns.
function SkillUsage({ skill, align }: { skill: Skill; align: 'start' | 'end' }) {
  return (
    <span className="sk-usage">
      {skillUsageText(skill.reads7d, skill.agents7d)}
      <InfoTip label={SKILL_USAGE_INFO} text={SKILL_USAGE_INFO} align={align} />
    </span>
  )
}

// Skills installed from one repo folder at one ref form a group, even a group of one;
// the rest group by where they live. Repo groups come first.
type SkillKind = 'repo' | 'bundled' | 'local' | 'managed'
type SkillGroup = { key: string; title: string; sub: string; repo: boolean; skills: Skill[] }

const skillKind = (s: Skill): SkillKind => (s.library ? 'repo' : s.bundled ? 'bundled' : s.managed ? 'managed' : 'local')
const STANDALONE: { kind: Exclude<SkillKind, 'repo'>; title: string; option: string }[] = [
  { kind: 'bundled', title: 'Built-in skills', option: 'Built-in' },
  { kind: 'local', title: 'Local skills', option: 'Local' },
  { kind: 'managed', title: 'Git-managed skills', option: 'Git-managed' },
]
const SKILL_HELD_TIP = 'Held: agents cannot use this skill until its scan clears it or someone approves it. Open it for the scan.'

function groupSkills(rows: Skill[]): SkillGroup[] {
  const repos = new Map<string, SkillGroup>()
  for (const s of rows) {
    const lib = s.library
    if (!lib) continue
    const key = JSON.stringify([lib.label, lib.ref, lib.path])
    const g = repos.get(key)
    if (g) g.skills.push(s)
    else repos.set(key, { key, title: lib.label, sub: [lib.ref, lib.path].filter(Boolean).join(' · '), repo: true, skills: [s] })
  }
  const rest = STANDALONE.map(({ kind, title }) => ({ key: kind, title, sub: '', repo: false, skills: rows.filter((s) => skillKind(s) === kind) }))
  return [...repos.values(), ...rest].filter((g) => g.skills.length > 0)
}

function SkillsTab({ feed, workflows, agents }: { feed: Feed<Skill>; workflows: Feed<Workflow>; agents: ReturnType<typeof useAgents> }) {
  const { rows, phase, error, reload } = feed
  const { can } = useAuth()
  const failText = useFailText()
  // Import offers a file and a repo; the file's upload and the repo's read and install
  const canImport = can('post /api/skills/upload') && can('post /api/skills/repo/preview') && can('post /api/skills/repo/install')
  const canBuild = can('post /api/skills')
  const canDelete = can('delete /api/skills/{name}')
  const canUpdateLibrary = can('post /api/skills/{name}/library/preview') && can('post /api/skills/{name}/library/update')
  const canDeleteLibrary = can('delete /api/skills/{name}/library')
  const canManage = canUpdateLibrary || canDeleteLibrary
  const [editName, setEditName] = useOpenItem('skill', 'skills')
  const [building, setBuilding] = useState(false)
  const [deleteSkill, setDeleteSkill] = useState<Skill | null>(null)
  const [libraryKey, setLibraryKey] = useState<string | null>(null)
  const [importing, setImporting] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  // One line under the bar: the import's error, or which skills a zip of several installed
  // and how many it skipped.
  const [importNotice, setImportNotice] = useState<{ text: string; error: boolean } | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const offered = workflows.phase === 'ready' && agents.phase === 'ready'
    ? workflowsOffered(workflows.rows, agents.grants)
    : null
  const offeredText = offered === null ? '…' : offered.join(', ')
  const groups = useMemo(() => groupSkills(rows), [rows])
  const [query, setQuery] = useState('')
  const [picked, setFilter] = useState<'all' | 'held' | SkillKind>('all')
  const filterOptions = [
    { value: 'all', label: 'All skills' },
    { value: 'held', label: 'Held' },
    ...(rows.some((s) => s.library) ? [{ value: 'repo', label: 'From repositories' }] : []),
    ...STANDALONE.filter((o) => rows.some((s) => skillKind(s) === o.kind)).map((o) => ({ value: o.kind, label: o.option })),
  ]
  // a delete can take away the picked kind's last skill, and with it the option
  const filter = filterOptions.some((o) => o.value === picked) ? picked : 'all'
  // what the user opened; a search or filter opens every group with a match on top of this
  const [opened, setOpened] = useState<Set<string>>(() => new Set())
  const needle = query.trim().toLowerCase()
  const narrowed = !!needle || filter !== 'all'
  // groups closed by hand while narrowed, for the search and filter they were closed under
  const narrowKey = `${filter}\n${needle}`
  const [shutFor, setShutFor] = useState<{ key: string; set: Set<string> }>({ key: '', set: new Set() })
  const shut = shutFor.key === narrowKey ? shutFor.set : new Set<string>()
  const matches = (s: Skill) =>
    (filter === 'all' || (filter === 'held' ? s.held : skillKind(s) === filter)) &&
    (!needle || [s.name, s.desc, s.library?.label ?? ''].some((t) => t.toLowerCase().includes(needle)))
  const shown = groups.map((g) => ({ ...g, visible: narrowed ? g.skills.filter(matches) : g.skills })).filter((g) => g.visible.length > 0)
  const heldTotal = rows.filter((s) => s.held).length
  const toggle = (key: string) => {
    const flip = (set: Set<string>) => { const next = new Set(set); if (next.has(key)) next.delete(key); else next.add(key); return next }
    if (narrowed) setShutFor({ key: narrowKey, set: flip(shut) })
    else setOpened(flip)
  }
  // Skills under the declared directory change by commit there; every write control is off with this reason.
  const managed = rows.find((r) => r.managed)?.managed ?? null
  const managedText = managed ? skillsManagedText(managed) : undefined
  const openLibrary = groups.find((g) => g.repo && g.key === libraryKey)

  const importFile = (file: File | undefined) => {
    if (!file) return
    setImporting(true)
    setImportNotice(null)
    skillsApi
      .upload(file)
      .then(({ skills, skipped_note }) => {
        reload()
        if (skills.length === 1) setEditName(skills[0].name)
        if (skills.length > 1 || skipped_note) {
          const names = `Imported ${skills.length} skill${skills.length === 1 ? '' : 's'}: ${skills.map((s) => s.name).join(', ')}`
          setImportNotice({ text: skipped_note ? `${names}; ${skipped_note}` : names, error: false })
        }
      })
      .catch((e) => setImportNotice({ text: refusalOf(e) === 'permission' ? failText(e, 'import skills') : e?.response?.data?.detail || e?.message || 'Could not import the skill', error: true }))
      .finally(() => setImporting(false))
  }

  return (
    <>
      <div className="sk-bar flex items-center gap-3 px-[22px] pt-[14px]">
        <div className="flex-1 min-w-0">
          <span className="block text-[12px] leading-[1.45] text-tx-3">A skill is a folder with a SKILL.md file: when to use it, the steps, and any scripts. Agents read the skills they are given. Editing one saves a new version.</span>
          {/* the list comes from the workflow and agent reads; refused, it is left out rather than left loading */}
          {workflows.phase !== 'refused' && agents.phase !== 'refused' && <span className="sk-offered" title={`Every skill is offered to: ${offeredText}`}>
            Every skill is offered to:
            <InfoTip label={SKILL_GRANT_INFO} text={SKILL_GRANT_INFO} align="start" />
            <span className="sk-offered-list">{offeredText}</span>
          </span>}
        </div>
        {canImport && (
          <>
            <input ref={fileInput} type="file" accept=".md,.zip" hidden aria-label="Skill file" onChange={(e) => { importFile(e.target.files?.[0]); e.target.value = '' }} />
            <button className="btn ghost h-[34px] rounded-[10px] font-semibold shrink-0" disabled={phase !== 'ready' || importing || !!managed} title={managedText} style={{ borderColor: 'var(--ln2)', color: 'var(--tx0)', opacity: phase === 'ready' && !importing && !managed ? 1 : 0.5 }} onClick={() => setImportOpen(true)}><Icon name="upload" /> {importing ? 'Importing…' : 'Import'}</button>
          </>
        )}
        {canBuild && <button className="btn primary h-[34px] rounded-[10px] font-semibold" disabled={phase !== 'ready' || !!managed} title={managedText} onClick={() => setBuilding(true)}><Icon name="sparkle" /> Build a skill</button>}
      </div>
      {phase === 'ready' && !canBuild && !canImport && (
        <div className="px-[22px] pt-2 text-[12.5px] text-tx-3">Adding, changing or removing skills needs a role that can edit workflows and agents.</div>
      )}
      {managed && (
        <div role="status" className="px-[22px] pt-2 text-[12.5px] text-tx-2 break-words">
          Managed by <span className="mono break-all">{managed.directory}</span> at <span className="mono break-all">{managed.revision}</span>. Change these skills by committing there; Vigil does not save, import, update or delete them.
        </div>
      )}
      {importNotice && (
        <div role={importNotice.error ? 'alert' : 'status'} className={`px-[22px] pt-2 text-[12.5px]${importNotice.error ? '' : ' text-tx-2'}`} style={importNotice.error ? { color: 'var(--crit)' } : undefined}>{importNotice.text}</div>
      )}
      {phase === 'loading' && <StateMsg><EmptyState loading compact icon="sparkle" title="Loading skills…" /></StateMsg>}
      {phase === 'error' && <StateMsg><EmptyState error icon="alert" title="Couldn’t load skills" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></StateMsg>}
      {phase === 'refused' && <StateMsg><EmptyState icon="lock" title="Skills are not shown" body={error} /></StateMsg>}
      {phase === 'ready' && rows.length === 0 && <StateMsg><EmptyState icon="sparkle" title="No skills found" body="Add skill files to the repository or the mounted skills directory and refresh." primary={{ label: 'Refresh', onClick: reload, icon: 'refresh' }} /></StateMsg>}
      {phase === 'ready' && rows.length > 0 && (
        <div className="sk-list px-[22px] pt-4 pb-24">
          <div className="sk-tools">
            <label className="sk-search">
              <Icon name="search" />
              <input type="search" aria-label="Search skills" placeholder="Search skills…" value={query} onChange={(e) => setQuery(e.target.value)} />
              {query && <button type="button" aria-label="Clear search" onClick={() => setQuery('')}><Icon name="close" /></button>}
            </label>
            <div className="sk-filter"><Select label="Filter skills" value={filter} options={filterOptions} onSelect={(v) => setFilter(v as typeof filter)} /></div>
            {heldTotal > 0 && (
              <button type="button" className="btn ghost sk-held-btn" aria-pressed={filter === 'held'} title="Show only held skills" onClick={() => setFilter(filter === 'held' ? 'all' : 'held')}>
                <Icon name="alert" /> {heldTotal} held
              </button>
            )}
          </div>
          {shown.length === 0 && <div className="sk-none">No skills match{needle ? ` “${query.trim()}”` : ''}.</div>}
          {shown.map((g) => {
            const isOpen = narrowed ? !shut.has(g.key) : opened.has(g.key)
            const held = g.visible.filter((s) => s.held).length
            const n = g.skills.length
            return (
              <section className="sk-grp" key={g.key}>
                <div className="sk-grp-head">
                  <button type="button" className="sk-grp-toggle" aria-expanded={isOpen} onClick={() => toggle(g.key)}>
                    <Icon name={isOpen ? 'chevD' : 'chevR'} className="sk-chev" />
                    <span className="sk-ico"><Icon name={g.repo ? 'link' : 'folder'} /></span>
                    <span className="sk-txt">
                      <span className="sk-title" title={g.title}>{g.title}</span>
                      {g.sub && <span className="sk-sub" title={g.sub}>{g.sub}</span>}
                    </span>
                  </button>
                  <span className="sk-side">
                    {held > 0 && <span className="sk-pill" title={SKILL_HELD_TIP}>{held} held</span>}
                    <span className="sk-count">{narrowed && g.visible.length < n ? `${g.visible.length} of ${plural(n, 'skill')}` : plural(n, 'skill')}</span>
                    {/* Update library / Delete library live in the side panel until a Sources view replaces it (#6596) */}
                    {g.repo && <button type="button" className="btn ghost sk-act" title={canManage ? 'Update or delete this library' : 'The library this group was installed from'} aria-label={`Library ${g.title}`} onClick={() => setLibraryKey(g.key)}>{canManage ? 'Manage' : 'Details'}</button>}
                  </span>
                </div>
                {isOpen && g.visible.map((s) => (
                  <div className="sk-row" key={s.id}>
                    <button type="button" className="sk-row-open" aria-label={`Open ${s.name}`} onClick={() => setEditName(s.name)}>
                      <span className="sk-ico"><Icon name="folder" /></span>
                      <span className="sk-txt">
                        <span className="sk-title" title={s.name}>{s.name}</span>
                        <span className="sk-sub" title={s.desc}>{s.desc}</span>
                      </span>
                    </button>
                    <span className="sk-side">
                      {s.held && <span className="sk-pill" title={SKILL_HELD_TIP}>Held</span>}
                      <SkillUsage skill={s} align="end" />
                      <button type="button" className="sk-icon-btn" aria-hidden="true" tabIndex={-1} onClick={() => setEditName(s.name)}><Icon name="chevR" /></button>
                      {s.bundled
                        ? null
                        : managed
                          ? <span className="sk-ro" title={managedText}>Managed</span>
                          : canDelete && <button type="button" className="sk-icon-btn" aria-label={`Delete ${s.name}`} title="Delete" onClick={() => setDeleteSkill(s)}><Icon name="trash" /></button>}
                    </span>
                  </div>
                ))}
              </section>
            )
          })}
        </div>
      )}
      {(editName || building) && (
        <SkillDrawer
          key={editName ?? 'new'} // a link to another skill opens a fresh drawer
          name={editName}
          existingNames={rows.map((r) => r.name)}
          onClose={() => { setEditName(null); setBuilding(false) }}
          onSaved={() => { setEditName(null); setBuilding(false); reload() }}
        />
      )}
      {importOpen && (
        <SkillImportDialog
          onClose={() => setImportOpen(false)}
          onChooseFile={() => { setImportOpen(false); fileInput.current?.click() }}
          onInstalled={({ skills }, label) => {
            setImportOpen(false)
            reload()
            setImportNotice({ text: `Installed ${skills.length} skill${skills.length === 1 ? '' : 's'} from ${label}: ${skills.map((s) => s.name).join(', ')}`, error: false })
          }}
        />
      )}
      {openLibrary && !editName && (
        <SkillLibraryPanel
          skills={openLibrary.skills}
          canUpdate={canUpdateLibrary}
          canDelete={canDeleteLibrary}
          onClose={() => setLibraryKey(null)}
          onOpenSkill={(name) => { setLibraryKey(null); setEditName(name) }}
          onChanged={() => { setLibraryKey(null); reload() }}
        />
      )}
      {deleteSkill && (
        <SkillDeleteModal
          skill={deleteSkill}
          onClose={() => setDeleteSkill(null)}
          onDeleted={() => { setDeleteSkill(null); reload() }}
        />
      )}
    </>
  )
}

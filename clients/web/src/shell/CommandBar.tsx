import { useCallback, useEffect, useId, useRef, useState, type ClipboardEvent, type DragEvent, type KeyboardEvent, type ReactNode } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { searchApi, workflowApi } from '../services/api'
import { Icon } from '../shared/icons'
import { useToast } from './toast'
import { ENTITIES_CLEAR } from './landing'
import type { ConsoleScreenGoOptions, SeedDocument } from '../shared/types'
import {
  argumentRows,
  attachBlockedBy,
  ATTACH_TYPES,
  attachRefusal,
  bindLine,
  buildRows,
  exactHits,
  fetchRefs,
  huntHypothesis,
  keyAction,
  lookupWanted,
  moveEnabled,
  parseLine,
  PASTE_ATTACH_CHARS,
  PASTED_NAME,
  proposalFrom,
  runningHunt,
  startedText,
  type RunningHunt,
  readRecents,
  removeRecent,
  SEARCH_OFF,
  tagText,
  targetRow,
  writeRecent,
  type BarView,
  type BoardLink,
  type HuntAttachment,
  type PaletteRow,
  type RefLookup,
  type TextSearch,
  useAgentCommands,
  useJiraReadiness,
} from './commandBarModel'
import { errorText } from '../shared/errorText'
import { RunModal, WIDE_HUNT_WF, wideHuntSeed, type RunSeed } from '../screens/workflows/WorkflowsScreen'
import { LOOK_COUNTS, SEQUENCE_LINE, byProvider, runModelKey, runModelOf, runModelWords, suggestionLine, useLooksSuggestion, useRunModels, type RunModel } from '../shared/runModels'

interface SearchRound {
  query: string
  hidden: boolean
  controller: AbortController
  timer: ReturnType<typeof setTimeout> | null
  started: boolean
  live: boolean
  start: () => void
}

// A disabled button gets no hover, so the tooltip sits on a wrapper.
function LaterTip({ later, children }: { later: boolean; children: ReactNode }) {
  return later ? <span className="vg-command-later" title="Coming in a later release">{children}</span> : <>{children}</>
}

// Apple platforms have ⌘; anywhere else, or when the platform can't be told, Ctrl is the key that exists.
const IS_APPLE = typeof navigator !== 'undefined'
  && /Mac|iPhone|iPad|iPod/.test((navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform || navigator.platform || navigator.userAgent)

export default function CommandBar({
  boards,
  onOpenChat,
  onOpenCase,
  onRunStarted,
  onGo,
  openCaseId = null,
  fill,
  placement = 'header',
}: {
  boards: BoardLink[]
  onOpenChat: (prompt?: string, document?: SeedDocument) => void
  onOpenCase: (caseId: string) => void
  /** A command that started a run on a case: the dock follows it there, with the turn that says so. */
  onRunStarted?: (caseId: string, text: string) => void
  onGo: (screen: string, options?: ConsoleScreenGoOptions) => void
  /** The open case: asking goes to its composer instead of the dock, and a case command defaults to it. */
  openCaseId?: string | null
  /** A new `seq` puts `text` in the bar and opens it. Nothing runs; the person still presses Enter or Run. */
  fill?: { text: string; seq: number } | null
  /** Home draws the bar full width under the headline. Everywhere else it stays in the header. */
  placement?: 'header' | 'hero'
}) {
  const { user, can, hasPermission } = useAuth()
  // without real values the bar finds by exact id alone: free text would confirm a guessed name (#6998)
  const hidden = !hasPermission(ENTITIES_CLEAR)
  // asking Vigil is chat; without it the bar still searches and runs what the person may run
  const canChat = can('post /api/claude/chat/stream')
  const { notify } = useToast()
  const userId = user?.user_id
  const hintId = useId()
  const slotRef = useRef<HTMLFormElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState<number | null>(null)
  const [recents, setRecents] = useState<string[]>([])
  const [search, setSearch] = useState<TextSearch | null>(null)
  const [answer, setAnswer] = useState<RefLookup | null>(null)
  const searchRoundRef = useRef<SearchRound | null>(null)
  const pendingEnterRef = useRef<string | null>(null)
  const latestRef = useRef({
    query,
    recents,
    boards,
    can,
    hidden,
    choose: (() => {}) as (row: PaletteRow) => void,
  })
  const jira = useJiraReadiness()
  // Read again as the bar opens and closes, so a command saved since shows up.
  useAgentCommands(open)
  const [running, setRunning] = useState(false)
  const [attachment, setAttachment] = useState<HuntAttachment | null>(null)
  // /hunt's optional model (#7610): null runs on the site's assignment. A refusal shows beside it.
  const [huntModel, setHuntModel] = useState<RunModel | null>(null)
  const [huntRefused, setHuntRefused] = useState<string | null>(null)
  // /hunt's independent looks (#7611), each blind to the others' work.
  const [huntLooks, setHuntLooks] = useState(1)
  // The wide-hunt form /hunt's suggestion handed off to (#7639); /hunt itself starts nothing new.
  const [wideSeed, setWideSeed] = useState<RunSeed | null>(null)
  const [dragging, setDragging] = useState(false)
  const attachSeq = useRef(0)
  const fileRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (userId) setRecents(readRecents(userId))
  }, [userId])

  useEffect(() => {
    const onKey = (event: globalThis.KeyboardEvent) => {
      // On a non-Latin layout the K key types another character, so fall back to its position.
      const isK = event.key.toLowerCase() === 'k' || (event.code === 'KeyK' && !/^[a-z]$/i.test(event.key))
      if ((event.metaKey || event.ctrlKey) && isK) {
        if (document.querySelector('[aria-modal="true"]')) return // the bar sits behind a modal dialog
        event.preventDefault()
        setOpen(true)
        inputRef.current?.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const seenFill = useRef(fill?.seq)
  useEffect(() => {
    if (!fill || fill.seq === seenFill.current) return // a remount must not replay an old fill
    seenFill.current = fill.seq
    pendingEnterRef.current = null
    setQuery(fill.text)
    setSearch(null)
    setActive(null)
    setOpen(true)
    // Restart immediately when fill repeats the current open plain-text query, since the search effect won't re-run.
    const nextLine = parseLine(fill.text, latestRef.current.can)
    const nextPlain = !nextLine && fill.text.trim() ? fill.text.trim() : null
    if (open && nextPlain && nextPlain === plainQuery && !searchRoundRef.current?.live) {
      startPlainSearch(nextPlain, 150)
    }
    inputRef.current?.focus()
  }, [fill?.seq]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!open) return
    const onDoc = (event: MouseEvent) => {
      if (!slotRef.current?.contains(event.target as Node)) {
        pendingEnterRef.current = null
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])

  const cancelPlainSearch = useCallback(() => {
    pendingEnterRef.current = null
    const current = searchRoundRef.current
    if (!current) return
    current.live = false
    if (current.timer !== null) clearTimeout(current.timer)
    current.controller.abort()
    searchRoundRef.current = null
  }, [])

  const startPlainSearch = useCallback((q: string, delayMs: number) => {
    // Supersede any older round without clearing pendingEnterRef: flushPlainSearch may have just set it.
    const previous = searchRoundRef.current
    if (previous) {
      previous.live = false
      if (previous.timer !== null) clearTimeout(previous.timer)
      previous.controller.abort()
      searchRoundRef.current = null
    }
    const { hidden: isHidden } = latestRef.current
    const controller = new AbortController()
    const round: SearchRound = {
      query: q,
      hidden: isHidden,
      controller,
      timer: null,
      started: false,
      live: true,
      start: () => {
        if (!round.live || round.started) return
        round.started = true
        round.timer = null
        const settle = (result: TextSearch) => {
          if (!round.live) return
          round.live = false
          if (searchRoundRef.current === round) searchRoundRef.current = null
          setSearch(result)
          if (pendingEnterRef.current === q) {
            pendingEnterRef.current = null
            const latest = latestRef.current
            if (latest.query.trim() !== q) return
            const first = buildRows(latest.query, result.hits, latest.recents, latest.boards, latest.can)
              .find((row) => !row.disabled && !row.echo)
            if (first) latest.choose(first)
            return
          }
          setActive(null)
        }
        const request = isHidden
          ? exactHits(q, latestRef.current.can, controller.signal)
          : searchApi.query(q, controller.signal).then((res) => res.data)
        void request.then(
          (found) => settle({ query: q, failed: false, hits: found }),
          () => settle({ query: q, failed: true, hits: null }),
        )
      },
    }
    searchRoundRef.current = round
    if (delayMs > 0) round.timer = setTimeout(round.start, delayMs)
    else round.start()
  }, [])

  const flushPlainSearch = useCallback((q: string) => {
    const current = searchRoundRef.current
    if (current?.live && current.query === q && current.hidden === latestRef.current.hidden) {
      if (!current.started) {
        if (current.timer !== null) clearTimeout(current.timer)
        current.start()
      }
      return
    }
    startPlainSearch(q, 0)
  }, [startPlainSearch])

  const line = parseLine(query, can)
  const plainQuery = !line && query.trim() ? query.trim() : null
  const settledSearch = plainQuery && search?.query === plainQuery ? search : null
  const searchingText = Boolean(plainQuery) && !settledSearch
  const shownHits = settledSearch?.hits ?? null

  useEffect(() => {
    if (!open || !plainQuery) {
      cancelPlainSearch()
      setSearch(null)
      return
    }
    const current = searchRoundRef.current
    if (current?.live && current.query === plainQuery && current.hidden === hidden) return
    pendingEnterRef.current = null
    setSearch(null)
    startPlainSearch(plainQuery, 150)
  }, [open, plainQuery, hidden, cancelPlainSearch, startPlainSearch])

  useEffect(() => cancelPlainSearch, [cancelPlainSearch])

  const commandLine = line?.kind === 'command' ? line : null
  const want = lookupWanted(line)
  const wantKind = want?.kind
  const wantWord = want?.word
  // The cases or alerts a command's argument can name, so nobody has to know the id.
  useEffect(() => {
    if (!wantKind || wantWord === undefined) return
    let live = true
    const round = new AbortController()
    const timer = setTimeout(() => {
      fetchRefs(wantKind, wantWord, round.signal, hidden ? can : undefined).then(
        (found) => {
          if (live) setAnswer({ kind: wantKind, word: wantWord, failed: false, ...found })
        },
        () => {
          if (live) setAnswer({ kind: wantKind, word: wantWord, failed: true, exact: null, hits: [] })
        },
      )
    }, 150)
    return () => {
      live = false
      round.abort()
      clearTimeout(timer)
    }
  }, [wantKind, wantWord, hidden]) // eslint-disable-line react-hooks/exhaustive-deps -- can is read when the round starts

  // Rows from another kind are never offered: a case id must not land after /investigate.
  const shownAnswer = answer?.kind === wantKind ? answer : null
  const lookup = shownAnswer?.word === wantWord ? shownAnswer : null
  const huntLine = commandLine?.command.id === 'hunt'
  const huntModels = useRunModels(open && huntLine)
  // What /hunt's stakes suggest (#7613): the server opens its Case, so only the proposal's subjects are read.
  const proposed = !commandLine?.word && attachment?.status === 'ready' && attachment.proposal?.status === 'proposed' ? attachment.proposal.subjects : undefined
  const { suggestion: looksSuggestion, pick: pickLooks } = useLooksSuggestion(proposed ? { hypothesis_subjects: proposed } : {}, open && huntLine, setHuntLooks)
  const env = { openCaseId, jira, attachment, can, huntModel: huntLine ? huntModel : null, huntLooks: huntLine ? huntLooks : 1 }
  const binding = commandLine ? bindLine(commandLine, lookup, env) : null
  const argRows = commandLine && binding ? argumentRows(commandLine, binding, shownAnswer) : []
  const rows = [...buildRows(query, shownHits, recents, boards, can), ...argRows]
  const view: BarView = { query, line, binding, rows, active, running, searching: searchingText, canChat }
  const highlighted = targetRow(view)
  const enterAction = keyAction('Enter', view)
  const tabAction = keyAction('Tab', view)
  const alreadyRunning = commandLine?.command.id === 'hunt' && !commandLine.word ? runningHunt(attachment) : null

  const highlightedKey = open ? rows[highlighted]?.key : undefined
  useEffect(() => {
    if (highlightedKey) document.getElementById(highlightedKey)?.scrollIntoView?.({ block: 'nearest' })
  }, [highlightedKey])

  // A command row click hands focus back to the input, caret at the end, once the new query has rendered.
  const [refocus, setRefocus] = useState(0)
  useEffect(() => {
    const input = inputRef.current
    if (!refocus || !input) return
    input.focus()
    input.setSelectionRange(input.value.length, input.value.length)
  }, [refocus])

  // With no hypothesis typed, the coverage check proposes one from the document.
  const huntNoArg = commandLine?.command.id === 'hunt' && !commandLine.word
  const needsProposal = attachment?.status === 'ready' && attachment.proposal === null
  useEffect(() => {
    if (!huntNoArg || !needsProposal) return
    const seq = attachSeq.current
    const ready = attachment
    if (ready?.status !== 'ready') return
    setAttachment({ ...ready, proposal: { status: 'checking' } })
    const settle = (proposal: Extract<HuntAttachment, { status: 'ready' }>['proposal']) => {
      if (attachSeq.current === seq) setAttachment((now) => (now?.status === 'ready' ? { ...now, proposal } : now))
    }
    workflowApi
      .checkCoverage({ report: ready.text })
      .then((res) => settle(proposalFrom(res.data)))
      .catch((error: unknown) => {
        const status = (error as { response?: { status?: number } })?.response?.status
        settle({
          status: 'none',
          reason: status === 400
            ? 'Nothing in this document to propose a hypothesis from. Type one to hunt with it.'
            : `A hypothesis could not be proposed: ${errorText(error, 'the coverage check failed')}`,
        })
      })
    // `attachment` is read once, when the proposal is first asked for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [huntNoArg, needsProposal])

  const attach = useCallback(async (file: File, pasted = false) => {
    const name = pasted ? PASTED_NAME : file.name
    const seq = ++attachSeq.current
    const refusal = attachRefusal(file)
    if (refusal) {
      setAttachment({ status: 'refused', name, reason: refusal })
      return
    }
    setAttachment({ status: 'reading', name })
    try {
      const { data } = await workflowApi.readHuntDocument(file)
      if (attachSeq.current !== seq) return
      setAttachment({ status: 'ready', name, file, pasted, pages: data.pages, condensed: data.condensed, text: data.text, proposal: null })
    } catch (error) {
      if (attachSeq.current === seq) setAttachment({ status: 'refused', name, reason: errorText(error, `${name} could not be read`) })
    }
  }, [])

  const removeAttachment = useCallback(() => {
    attachSeq.current += 1
    setAttachment(null)
  }, [])

  // The typed command takes a case, or is not here yet: no file for it.
  const attachBlocked = attachBlockedBy(query)

  // Only a dragged file is taken, anywhere on the bar or its menu.
  const carriesFile = (event: DragEvent<HTMLFormElement>) => !attachBlocked && event.dataTransfer.types.includes('Files')
  const onDropFile = (event: DragEvent<HTMLFormElement>) => {
    if (!carriesFile(event)) return
    event.preventDefault()
    setDragging(false)
    const file = event.dataTransfer.files?.[0]
    if (file) void attach(file)
  }

  // A pasted file attaches, as in the chat dock. Long or multi-line text attaches as text; a short line pastes.
  const onPaste = (event: ClipboardEvent<HTMLInputElement>) => {
    if (attachBlocked) return
    const text = event.clipboardData.getData('text/plain')
    const file = event.clipboardData.files?.[0]
    if (file && !event.clipboardData.types.includes('text/plain')) {
      event.preventDefault()
      void attach(file)
    } else if (text.trim() && (text.length > PASTE_ATTACH_CHARS || /\r|\n/.test(text.trim()))) {
      event.preventDefault()
      void attach(new File([text], `${PASTED_NAME}.txt`, { type: 'text/plain' }), true)
    }
  }

  // Ask Vigil gets the read file with the question; one still being read, or refused, holds it back.
  const ask = useCallback((text?: string): boolean => {
    if (attachment?.status === 'reading') {
      notify('info', `Still reading ${attachment.name}`)
      return false
    }
    if (attachment?.status === 'refused') {
      notify('err', `${attachment.reason} Remove ${attachment.name} to ask without it.`)
      return false
    }
    const ready = attachment?.status === 'ready' ? attachment : null
    onOpenChat(text, ready ? { name: ready.name, text: ready.text, pages: ready.pages, condensed: ready.condensed, file: ready.file, pasted: ready.pasted } : undefined)
    if (ready) removeAttachment()
    return true
  }, [attachment, notify, onOpenChat, removeAttachment])

  // The door to the hunt already running on the attached document.
  const openRunning = useCallback((hunt: RunningHunt) => {
    if (hunt.caseId) onOpenCase(hunt.caseId)
    else if (hunt.runId) onGo('workflows', { search: `?run=${encodeURIComponent(hunt.runId)}` })
    else return
    setOpen(false)
  }, [onGo, onOpenCase])

  const remember = useCallback((text: string) => {
    if (!userId) return
    setRecents(writeRecent(userId, text))
  }, [userId])

  const forget = useCallback((text: string) => {
    pendingEnterRef.current = null
    if (userId) setRecents(removeRecent(userId, text))
    inputRef.current?.focus()
  }, [userId])

  const follow = useCallback((row: PaletteRow) => {
    pendingEnterRef.current = null
    if (row.dest === 'Recent' && row.recent) {
      setQuery(row.recent)
      setOpen(true)
      setActive(null)
      return
    }
    if (row.dest === 'Ask') {
      if (!ask(query.trim() || undefined)) return
      setOpen(false)
      return
    }
    setOpen(false)
    remember(query)
    if (row.dest === 'Case' && row.caseId) onOpenCase(row.caseId)
    else if (row.dest === 'Page' && row.page) {
      if (row.search) onGo(row.page, { search: row.search })
      else onGo(row.page)
    }
    else if (row.dest === 'Alert' && row.findingId) {
      // The popup hands focus back to its opener, which would reopen this menu.
      inputRef.current?.blur()
      onGo('overview', { search: `?alert=${encodeURIComponent(row.findingId)}` })
    }
  }, [ask, onGo, onOpenCase, query, remember])

  const choose = useCallback((row: PaletteRow) => {
    pendingEnterRef.current = null
    if (row.disabled) return
    if (row.fill !== undefined) {
      setQuery(row.fill)
      setOpen(true)
      setActive(null)
      setRefocus((n) => n + 1)
      return
    }
    follow(row)
  }, [follow])

  latestRef.current = { query, recents, boards, can, hidden, choose }

  const run = async () => {
    if (binding?.state !== 'bound' || !commandLine || running) return
    setRunning(true)
    // A file attached while the run starts is not the one it sent, so it stays.
    const sentSeq = attachSeq.current
    try {
      const { command } = commandLine
      await command.run(binding.target, {
        ...env,
        notify,
        // the Case page opens as before; a run started on it also opens the dock on the case
        onOpenCase: command.workflowId
          ? (caseId) => { onOpenCase(caseId); onRunStarted?.(caseId, startedText(command)) }
          : onOpenCase,
        onGo,
        ask,
        dropSent: () => {
          if (attachSeq.current === sentSeq) removeAttachment()
        },
      })
      setQuery('')
      setOpen(false)
      setHuntRefused(null)
    } catch (error) {
      const text = errorText(error, 'Command failed')
      // A refused start (422) of a hunt that named a model keeps the bar open with the
      // reason beside the picker; anything else is told as before.
      const refused = (error as { response?: { status?: number } })?.response?.status === 422
      if (commandLine.command.id === 'hunt' && huntModel && refused) setHuntRefused(text)
      else notify('err', text)
    } finally {
      setRunning(false)
    }
  }

  const onInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      pendingEnterRef.current = null
      setOpen(true)
      setActive(moveEnabled(rows, highlighted, event.key === 'ArrowDown' ? 1 : -1))
      return
    }
    if (event.key !== 'Enter' && event.key !== 'Tab') return
    const action = event.key === 'Enter' ? enterAction : tabAction
    if (action.kind === 'default') return
    event.preventDefault()
    if (action.kind === 'search' && plainQuery) {
      pendingEnterRef.current = plainQuery
      setOpen(true)
      flushPlainSearch(plainQuery)
      return
    }
    pendingEnterRef.current = null
    if (action.kind === 'run') void run()
    else if (action.kind === 'row') choose(rows[action.index])
    else if (action.kind === 'ask' && ask(query.trim())) setOpen(false)
  }

  const groups: { section: string; items: { row: PaletteRow; index: number }[] }[] = []
  rows.forEach((row, index) => {
    const last = groups[groups.length - 1]
    if (last?.section === row.section) last.items.push({ row, index })
    else groups.push({ section: row.section, items: [{ row, index }] })
  })
  // Restricted cases the person may not read: counted, never listed, whatever matched.
  const casesHidden = !line && query.trim() ? shownHits?.cases_hidden ?? 0 : 0
  const hiddenNote = casesHidden > 0 ? ` · ${casesHidden.toLocaleString()} hidden` : ''

  return (
    <>
    {/* Its own search form, so browser password managers stop grouping the bar with formless
        secret fields elsewhere on the page (#6087). It never submits: Enter is handled on the input. */}
    <form
      role="search"
      autoComplete="off"
      noValidate
      className={`vg-command-slot${placement === 'hero' ? ' is-hero' : ''}`}
      data-command-slot=""
      ref={slotRef}
      onSubmit={(event) => event.preventDefault()}
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.stopPropagation()
          event.preventDefault()
          cancelPlainSearch()
          setOpen(false)
        }
      }}
      // Tabbing out closes it, as a click outside does; a click's blur has no relatedTarget
      onBlur={(event) => {
        if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget as Node)) {
          pendingEnterRef.current = null
          setOpen(false)
        }
      }}
      onDragOver={(event) => {
        if (!carriesFile(event)) return
        event.preventDefault()
        setDragging(true)
      }}
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false)
      }}
      onDrop={onDropFile}
    >
      <div className={`vg-command-bar${open ? ' is-open' : ''}${dragging ? ' dragging' : ''}`}>
        <input
          ref={fileRef}
          type="file"
          hidden
          accept={ATTACH_TYPES.join(',')}
          aria-label="File to attach"
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (file) void attach(file)
          }}
        />
        {/* A disabled button gets no hover, so the reason sits on a wrapper. */}
        <span className="vg-command-clip-wrap" title={attachBlocked ?? (attachment ? `Attached: ${attachment.name}` : 'Attach a file')}>
          <button
            type="button"
            className={`vg-command-clip${attachment && attachment.status !== 'refused' ? ' is-on' : ''}`}
            aria-label="Attach a file"
            aria-description={attachBlocked ?? undefined}
            disabled={attachBlocked !== null}
            onClick={() => fileRef.current?.click()}
          >
            <Icon name="paperclip" size={placement === 'hero' ? 20 : 16} />
          </button>
        </span>
        {/* the narrow header's search button face; clicks fall through to the input */}
        <span className="vg-command-search" aria-hidden="true"><Icon name="search" size={16} /></span>
        <input
          ref={inputRef}
          role="combobox"
          name="vigil-command"
          autoComplete="off"
          data-1p-ignore
          data-lpignore="true"
          data-bwignore
          data-form-type="other"
          aria-label={canChat ? 'Find a case, ask Vigil, or run a command' : 'Find a case or run a command'}
          aria-keyshortcuts={IS_APPLE ? 'Meta+K' : 'Control+K'}
          aria-describedby={hintId}
          aria-expanded={open}
          aria-controls="vg-command-results"
          aria-activedescendant={open && rows[highlighted] ? rows[highlighted].key : undefined}
          placeholder={canChat ? 'Ask Vigil, search, or type / for a command' : 'Search, or type / for a command'}
          value={query}
          onChange={(event) => {
            pendingEnterRef.current = null
            setQuery(event.target.value)
            setOpen(true)
            setActive(null)
          }}
          onFocus={() => setOpen(true)}
          onBlur={() => {
            pendingEnterRef.current = null
          }}
          onKeyDown={onInputKeyDown}
          onPaste={onPaste}
        />
        {query && (
          <button
            type="button"
            className="vg-command-clear"
            aria-label="Clear search"
            onClick={() => {
              pendingEnterRef.current = null
              setQuery('')
              removeAttachment()
              setSearch(null)
              setActive(null)
              inputRef.current?.focus()
            }}
          >
            <Icon name="close" size={14} />
          </button>
        )}
        {/* The visual hint hides on a narrow screen; this stays for screen readers. */}
        <span id={hintId} className="rh-sr">Shortcut: {IS_APPLE ? 'Command K' : 'Control K'}</span>
        <span className="vg-command-kbd" aria-hidden="true">{IS_APPLE ? '⌘K' : 'Ctrl K'}</span>
        {canChat && (
          <button
            type="button"
            className="vg-command-ask"
            onClick={() => {
              pendingEnterRef.current = null
              if (ask()) setOpen(false)
            }}
          >
            <Icon name="sparkle" size={placement === 'hero' ? 15 : 13} />
            Ask Vigil
          </button>
        )}
      </div>
      {open && (
        <div className="vg-command-menu">
          {attachment && (
            <div className="vg-command-files">
              <span
                className={`vg-command-file${attachment.status === 'refused' ? ' is-refused' : ''}`}
                title={attachment.status === 'refused' ? attachment.reason : attachment.name}
                role={attachment.status === 'refused' ? 'alert' : undefined}
              >
                <Icon name="paperclip" size={13} />
                <span className="vg-command-file-name">{attachment.name}</span>
                <span className="vg-command-file-meta">
                  {attachment.status === 'reading' && 'reading…'}
                  {attachment.status === 'ready' && `${attachment.pages} page${attachment.pages === 1 ? '' : 's'}${attachment.condensed ? ' · condensed' : ''}`}
                  {attachment.status === 'refused' && attachment.reason}
                </span>
                <button type="button" aria-label={`Remove ${attachment.name}`} onClick={removeAttachment}>
                  <Icon name="close" size={12} />
                </button>
              </span>
            </div>
          )}
          {hidden && query.trim() && !query.trim().startsWith('/') && <div className="vg-command-empty" role="status">{SEARCH_OFF}</div>}
          {!canChat && <div className="vg-command-empty">Asking Vigil needs chat access, which your account does not have. Search and commands still work.</div>}
          <div className="vg-command-scroll" id="vg-command-results" role="listbox">
            {rows.length === 0 && <div className="vg-command-empty">{line?.kind === 'unknown' ? `No command ${line.token}.${canChat ? ' Tab asks Vigil.' : ''}` : 'No matches'}</div>}
            {hiddenNote && !groups.some((group) => group.section === 'Cases') && (
              <div className="vg-command-section">Cases{hiddenNote}</div>
            )}
            {groups.map((group) => (
              <div key={group.section} role="group" aria-label={group.section}>
                <div className="vg-command-section" aria-hidden="true">
                  {group.section}
                  {group.section === 'Cases' && hiddenNote}
                </div>
                {group.items.map(({ row, index }) => {
                  const on = index === highlighted
                  return (
                    <div key={row.key} className={`vg-command-item${on ? ' is-on' : ''}`}>
                      <LaterTip later={row.disabled}>
                        <button
                          id={row.key}
                          type="button"
                          role="option"
                          aria-selected={on}
                          disabled={row.disabled}
                          className="vg-command-row"
                          onClick={() => choose(row)}
                        >
                          <span className="vg-command-icon"><Icon name={row.icon} size={15} /></span>
                          <span className="vg-command-label">{row.label}</span>
                          {row.hint && <span className="vg-command-hint">{row.hint}</span>}
                          <span className="vg-command-desc" title={row.desc}>{row.desc}</span>
                          <span className="vg-command-dest">
                            {tagText(row)}
                            {on && <span className="vg-command-enter">↵</span>}
                          </span>
                        </button>
                      </LaterTip>
                      {row.dest === 'Recent' && row.recent && (
                        <button
                          type="button"
                          className="vg-command-remove"
                          aria-label="Remove from history"
                          onClick={() => forget(row.recent as string)}
                        >
                          <Icon name="close" size={13} />
                        </button>
                      )}
                    </div>
                  )
                })}
              </div>
            ))}
          </div>
          {binding && (
            <div className="vg-command-preview">
              <p>{binding.state === 'bound' ? binding.line : binding.reason}</p>
              <button
                type="button"
                className="btn primary"
                disabled={binding.state !== 'bound' || running}
                onClick={() => void run()}
              >
                Run
              </button>
              {huntLine && (
                <div className="vg-command-attach vg-command-model">
                  <label title="Each look is a full hunt of the same question on one case, and none sees another's work until they end">
                    <span>Looks</span>
                    <select className="vg-side-input" value={huntLooks} onChange={(event) => pickLooks(Number(event.target.value))}>
                      {LOOK_COUNTS.map((n) => <option key={n} value={n}>{n === 1 ? '1 (one hunt)' : n}{looksSuggestion?.count === n ? ' (suggested)' : ''}</option>)}
                    </select>
                  </label>
                  {huntModels.length > 0 && <label>
                    <span>Model</span>
                    <select
                      className="vg-side-input"
                      value={runModelKey(huntModel)}
                      title={huntModel ? runModelWords(huntModel) : undefined}
                      onChange={(event) => { setHuntModel(runModelOf(event.target.value)); setHuntRefused(null) }}
                    >
                      <option value="">Site assignment</option>
                      {byProvider(huntModels).map(([provider, list]) => (
                        <optgroup key={provider} label={provider}>
                          {list.map((m) => <option key={m.model_id} value={runModelKey({ provider, model: m.model_id })}>{m.display_name || m.model_id}</option>)}
                        </optgroup>
                      ))}
                    </select>
                    {huntModel && <span className="vg-command-model-on">on {huntModel.provider}{huntLooks > 1 ? ', look 1' : ''}</span>}
                  </label>}
                  {huntRefused && <span className="vg-command-note is-refused" role="alert">{huntRefused}</span>}
                  <span className="vg-command-note">{looksSuggestion ? `${suggestionLine(looksSuggestion)} ` : ''}{SEQUENCE_LINE}</span>
                  {looksSuggestion?.shape === 'wide_hunt' && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        setWideSeed(wideHuntSeed({ hypothesis: huntHypothesis(commandLine?.word ?? '', attachment), subjects: proposed }))
                        setOpen(false)
                      }}
                    >
                      Open the wide-hunt form
                    </button>
                  )}
                </div>
              )}
              {((binding.state === 'bound' && binding.note) || alreadyRunning) && (
                <div className="vg-command-attach">
                  {binding.state === 'bound' && binding.note && <span className="vg-command-note">{binding.note}</span>}
                  {alreadyRunning && (alreadyRunning.caseId || alreadyRunning.runId) && (
                    <button type="button" className="btn" onClick={() => openRunning(alreadyRunning)}>
                      Open its case
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
          <div className="vg-command-foot">
            <span><kbd>↑↓</kbd> move</span>
            {(enterAction.kind === 'run' || enterAction.kind === 'row') && (
              <span><kbd>Enter</kbd> {enterAction.kind === 'run' ? 'run' : enterAction.label}</span>
            )}
            {(tabAction.kind === 'ask' || tabAction.kind === 'row') && (
              <span><kbd>Tab</kbd> {tabAction.kind === 'row' ? tabAction.label : openCaseId ? 'ask on this case' : 'ask Vigil'}</span>
            )}
            <span><kbd>/</kbd> commands</span>
          </div>
        </div>
      )}
    </form>
    {wideSeed && (
      <RunModal
        wf={WIDE_HUNT_WF}
        seed={wideSeed}
        onStarted={() => setWideSeed(null)}
        onWatch={(id) => { setWideSeed(null); onGo('workflows', { search: `?run=${encodeURIComponent(id)}` }) }}
        onClose={() => setWideSeed(null)}
      />
    )}
    </>
  )
}

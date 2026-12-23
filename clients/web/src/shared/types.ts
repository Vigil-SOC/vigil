/* Implemented by the keyed screens only. Login, Setup and the 404 render
   outside the shell and do not implement it. */
import type { ConsoleScreenKey } from '../data/data'

export type SettingsSectionKey =
  | 'ai-config'
  | 'services'
  | 'integrations'
  | 'users'
  | 'sla'
  | 'autoinvestigate'
  | 'alert-collection'
  | 'system'
  | 'general'
  | 'dev'
  | 'data'
  | 'audit'
  | 'appearance'

/** A file the command bar already read, handed to Ask Vigil with the question. */
export interface SeedDocument {
  name: string
  text: string
  pages: number
  condensed: boolean
  /** The original, so a run the dock starts with it can keep it on the case. */
  file?: File
  pasted?: boolean
}

/** What opens a chat turn: the question, and the file that goes with it. Empty text with a file only attaches it. */
export interface ChatSeed {
  text: string
  document?: SeedDocument
  /** A run started on this case: the dock opens a conversation on it, so the run shows there. */
  caseId?: string
  /** The agent a new conversation runs under, sent on its every turn. */
  agent?: ChatAgent
  /** One of the reader's own conversations, reopened as from history. */
  conversationId?: string
}

/** An agent a conversation runs under: its id, sent as `agent_id`, and the name the dock shows. */
export interface ChatAgent {
  id: string
  name: string
}

export interface ConsoleScreenGoOptions {
  search?: string
  replace?: boolean
}

export interface ConsoleScreenProps {
  /** a prompt is auto-sent on open; an agent opens a new conversation under it. Absent without chat access: draw no ask button. */
  openChat?: (prompt?: string, options?: { agent?: ChatAgent; conversationId?: string }) => void
  go: (screen: ConsoleScreenKey, options?: ConsoleScreenGoOptions) => void
  goSettings: (section: SettingsSectionKey) => void
  /** Opens a case in the drawer, over whatever screen is showing. */
  openCase: (id: string) => void
  /** full-height, non-scrolling view — the master-detail splits want this */
  setViewFull: (full: boolean) => void
  /** Whether the view is full-height now: the shell clears it (a tour starting, say), so a screen that needs it can ask again. */
  viewFull?: boolean
  /** Overview's wall mode. Hides the nav row and the top bar. */
  setWallMode?: (wall: boolean) => void
  /** Text for the open case's composer, typed in the command bar. */
  caseSeed?: ChatSeed | null
  onCaseSeedConsumed?: () => void
  /** Starts the console tour. Absent where the shell can't run it. */
  startTour?: () => void
  /** Puts text in the command bar and opens it. Absent where the shell has no bar. */
  fillCommand?: (text: string) => void
  /** Home reports the element the shell portals its one command bar into. */
  onCommandHost?: (node: HTMLElement | null) => void
  /** The chat dock is open. Overview hides its alert rail then. */
  chatOpen?: boolean
}

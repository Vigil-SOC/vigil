/* The shapes /api/medic/* returns (services/medic/contracts/medic-api.openapi.yaml). The
   proxy passes Medic's bytes through, so every field is read defensively. */

export type Eval = 'true' | 'false' | 'unknown'

export interface Incident {
  incident_id: string
  subject: 'vigil' | 'watcher'
  rule: { id: string | null; revision: number; pack_id: string; pack_version: string }
  title: string
  lane: { value: 1 | 2 | 3; reason: string }
  state: 'firing' | 'resolving' | 'held' | 'suppressed' | 'resolved'
  last_eval: Eval
  opened_at: string
  active_since: string
  routed_at: string | null
  held_until: string | null
  suppressed_by: string | null
  suppressed_children: { count: number; incident_ids: string[] }
  reopen_count: number
  escalation_simulated: boolean
  resolved_at: string | null
  resolved_how: 'cleared' | 'rule_retired' | 'group_retired' | 'closed_quietly' | null
  group: { name: string; value: string }[]
  has_fix: boolean
  rateable: boolean
  allowed_feedback: string[]
  ratings: { admin: string; value: string; suggested_lane?: number; at: string; seq: number }[]
  last_seq: number
}

export interface IncidentPage {
  items: Incident[]
  next_cursor: string | null
  counts: { incidents: number; rateable: number; rated: number }
}

export interface EvidenceItem {
  observation_id: string
  signal: string
  t: string
  key?: string
  value?: string | number | boolean
  excerpt?: { text: string; redaction_version: string }
}

/** One record of the decision log; `body` is typed by `type`, read loosely. */
export interface DecisionRecord {
  seq: number
  at: string
  type: string
  body: Record<string, unknown>
}

export interface IncidentOpened {
  active_since?: string
  route?: string
  held_by_upgrade_until?: string
  lane?: { value: number; reason: string }
  evidence?: EvidenceItem[]
  advice?: { summary: string; fix: string } | null
  would_have?: { L0: string; L1: string; L2: { action: string; not_eligible?: string } }
  /** Present only when this install can run the restart. Null means there is no runbook. */
  runbook?: { id: string; verify_after_s: number } | null
}

export interface IncidentDetail {
  summary: Incident
  opened: DecisionRecord
  /** Vigil's record of the notice for this reopen. Medic does not send it. */
  told?: 'none' | 'opened' | 'summary'
}

export interface StatusRead {
  state: 'off' | 'running' | 'down' | 'unknown'
  last_seen_at?: string
  medic?: {
    state: string
    heartbeat_at: string
    uptime_s: number
    restarts_24h: number
    last_exit: { reason: string; at: string } | null
    dev_mode: boolean
    store: { states: string[]; bytes_used: number; cap_bytes: number }
    sensors: { reporting: number; cant_see: number; off: number }
    pack: { id: string; version: string; channel: string; expires_at: string; stale: boolean } | null
    /** The stored add-on (AddonBrief); `loaded` false when a check kept it out at start. */
    addon: { id: string; version: string; channel: string; expires_at: string; stale: boolean; in_vigil_range: boolean; loaded: boolean } | null
  }
}

/** One row of GET /api/medic/sensors (Sensor). `state` and `reason` are enums on the contract but read as any string. */
export interface Sensor {
  id: string
  state: string
  since: string | null
  last_good_at: string | null
  reason: string | null
  dropped_last_hour: number | null
  watcher_incident_id: string | null
}

export interface SensorList {
  as_of: string
  items: Sensor[]
}

/** The feedback request (FeedbackRequest): no user field, no source; an empty comment is left out. */
export interface FeedbackBody {
  value: string
  suggested_lane?: number
  comment?: string
}

/** One pack's facts (PackFacts). */
export interface PackFacts {
  pack: { id: string; version: string; channel: string; created_at: string; expires_at: string; publisher: string; slot?: 'base' | 'addon' }
  sha256: string
  vigil: { min: string; max_exclusive: string }
  /** `bundled`: not an admin's import (on the add-on, it came with the install). `admin_import` with a null `imported_by`: origin not recorded. */
  source: 'bundled' | 'admin_import' | string
  imported_by: string | null
  activated_at: string
  stale: boolean
  in_vigil_range: boolean
  rules_skipped: number
}

/** What becomes of the add-on file supplied with the install, set against the slot as it is now (PackState.supplied_addon). */
export type SuppliedStatus = 'loads_next_start' | 'same' | 'refused' | 'no_base' | 'held_back' | 'other_line' | 'older' | 'different'

export interface SuppliedAddon {
  /** The file's identity; null when it could not be read as a pack. */
  pack: { id: string; channel: string; version: string } | null
  sha256: string | null
  status: SuppliedStatus | string
  /** The checks that refused it at the last start (status `refused`). */
  refused: string[]
  /** Pack state could not be read at the last start: earlier removals were unknown. */
  removals_unreadable: boolean
}

export type FixLevelName = 'L0' | 'L1' | 'L2'

/** One fix type from the pack read (FixLevel); every count is Medic's, from its decision log. */
export interface FixLevel {
  fix_type: string
  level: FixLevelName
  unreadable: boolean
  raised_on: { at: string; revision: number; pack_id: string } | null
  track_record: {
    since: string | null
    proposed: number
    ran: { person: number; medic: number }
    cleared: number
    failed: number
    not_back: number
    not_verified: number
    escalations: number
    lowered_by_medic: number
    resets: { kind: 'store_reset' | 'early_purge'; at: string }[]
  } | null
}

/** GET /api/medic/pack, and what each pack write returns (PackState). */
export interface PackState {
  fix_types?: FixLevel[]
  active: PackFacts | null
  previous: PackFacts | null
  bundled: PackFacts | null
  /** The stored add-on (rules only); null with a non-empty `addon_refused` when its file is unreadable. */
  addon: PackFacts | null
  /** The codes that kept the stored add-on from running at start; empty when loaded or none is stored. */
  addon_refused: string[]
  /** The add-on file that came with the install; null when none is supplied. */
  supplied_addon?: SuppliedAddon | null
  withdrawn: { id: string; channel: string; version: string }[]
  suppression_7d: { rule: string; suppressed: number }[]
}

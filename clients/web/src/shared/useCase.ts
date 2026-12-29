/* A use case scenario's outcome and expectations in words, as the use case
   check page and the model comparison both show them. */

export const SCENARIO_OUTCOME: Record<string, { word: string; tone: string }> = {
  passed: { word: 'Passed', tone: 'good' },
  failed: { word: 'Failed', tone: 'needs' },
  stopped: { word: 'Stopped', tone: 'fair' },
  not_configured: { word: 'Not configured', tone: 'idle' },
}

export function outcomeOf(outcome: string | null | undefined): { word: string; tone: string } {
  return (outcome && SCENARIO_OUTCOME[outcome]) || { word: outcome || 'No outcome', tone: 'idle' }
}

/** "4 s", "2 min 12 s"; null when not measured. */
export function took(ms: number | null | undefined): string | null {
  if (typeof ms !== 'number') return null
  const seconds = Math.round(ms / 1000)
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`
}

/** "$0.0123", noting calls the ledger could not price; null when not measured. */
export function scenarioCost(s: { cost_usd?: number | null; unpriced?: boolean }): string | null {
  if (typeof s.cost_usd !== 'number') return null
  const dollars = `$${s.cost_usd.toFixed(4)}`
  return s.unpriced ? `${dollars}, some calls not priced` : dollars
}

export interface WrittenExpectation {
  kind?: string | null
  tool?: string | null
  in?: string[] | null
  with?: string[] | null
}

/** An expectation as the scenario writes it. */
export function written(expectation: WrittenExpectation): string {
  switch (expectation.kind) {
    case 'disposition':
      return `Disposition is one of ${(expectation.in ?? []).join(', ')}`
    case 'called': {
      const terms = expectation.with ?? []
      return terms.length > 0 ? `${expectation.tool} is called with ${terms.join(', ')}` : `${expectation.tool} is called`
    }
    case 'not_called':
      return `${expectation.tool} is not called`
    case 'hypothesis': {
      const terms = expectation.with ?? []
      const statuses = (expectation.in ?? []).join(' or ')
      return terms.length > 0 ? `A hypothesis naming ${terms.join(', ')} is ${statuses}` : `The hunt's hypothesis is ${statuses}`
    }
    case 'cited': {
      const terms = expectation.with ?? []
      return terms.length > 0 ? `A cited ${expectation.tool} result was queried with ${terms.join(', ')}` : `A ${expectation.tool} result is cited`
    }
    default:
      return expectation.kind ?? 'expectation'
  }
}

export function heldWord(held: boolean): string {
  return held ? 'held' : 'did not hold'
}

/** "7 of 9 musts held · 3 scenarios run": a kept result's must expectations over the
   scenarios that ran to passed or failed. */
export function mustsHeld(m: { held: number; counted: number; scenarios: number }): string {
  return `${m.held} of ${m.counted} musts ${heldWord(true)} · ${m.scenarios} ${m.scenarios === 1 ? 'scenario' : 'scenarios'} run`
}

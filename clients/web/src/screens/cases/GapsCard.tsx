import type { RunFold } from './caseFold'
import { CitedCalls } from './GuideCard'

// Beside the run's answer: the conclusion's gaps as the kernel evaluated them.
// Tried gaps link to the calls that attempted them (opening CallDetail inline),
// untried gaps state why no tool could answer them, and legacy plain strings render as text.

export function GapsCard({ fold, runId }: { fold: RunFold | null; runId: string | null }) {
  if (fold?.kind !== 'lead' || !fold.conclusionGaps || fold.conclusionGaps.length === 0) return null
  const tried = fold.conclusionGaps.filter((row) => !row.plain && row.tried)
  const notTried = fold.conclusionGaps.filter((row) => !row.plain && !row.tried)
  const plain = fold.conclusionGaps.filter((row) => row.plain === true)
  return (
    <section className="case-card case-gaps" aria-label="Blind spots">
      <h3>Blind spots</h3>
      {tried.length > 0 && (
        <div className="guide-group">
          <h4>Tried · {tried.length}</h4>
          <ul className="guide-items">
            {tried.map((row, i) => (
              <li key={i}>
                <p className="guide-q">{row.question}</p>
                <CitedCalls runId={runId} refs={row.refs} fold={fold} gap />
                {row.open_because && <p className="guide-why">{row.open_because}</p>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {notTried.length > 0 && (
        <div className="guide-group">
          <h4>Not tried · {notTried.length}</h4>
          <ul className="guide-items">
            {notTried.map((row, i) => (
              <li key={i}>
                <p className="guide-q">{row.question}</p>
                <p className="guide-why">{row.open_because || 'Not tried — no call cited and no reason given.'}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
      {plain.length > 0 && (
        <ul className="guide-items">
          {plain.map((row, i) => (
            <li key={i}>
              <p className="guide-q">{row.question}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

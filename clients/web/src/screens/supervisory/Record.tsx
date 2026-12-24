import type { ApplyResult, Attempt, PredictedMeasure } from './supervisoryTypes'
import { HELD_WORD, MEASURE_WORD, VERDICT_WORD, changeWords, examplesWords, predictedWords, resultMeasures } from './words'

const SHORT_DAY = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' })

/** A card's prediction per measure, or "No prediction" and the card's reason — never a zero. */
export function Prediction({ prediction, reason }: { prediction: PredictedMeasure[] | null; reason: string | null }) {
  if (!prediction?.length) {
    return (
      <p className="spv-predict-none"><span className="spv-strong">No prediction</span>{reason ? ` · ${reason}` : ''}</p>
    )
  }
  return (
    <div className="spv-predict">
      <span className="spv-sub">Prediction · what the follow-up should measure</span>
      {prediction.map((m) => (
        <div key={m.measure} className="spv-replay-row">
          <span>{MEASURE_WORD[m.measure] ?? m.measure} <span className="spv-quiet">· {examplesWords(m)}</span></span>
          <span className="spv-mono spv-next">{predictedWords(m)}</span>
        </div>
      ))}
    </div>
  )
}

/** A followed-up apply's verdict, and whether the prediction held (or that there was none). */
export function ResultVerdict({ result, sayNoPrediction = true }: { result: ApplyResult; sayNoPrediction?: boolean }) {
  const [verdict, tone] = VERDICT_WORD[result.verdict] ?? [result.verdict, 'muted']
  const held = result.held ? HELD_WORD[result.held] : null
  return (
    <span className={`spv-outcome ${tone}`}>
      {verdict}
      {held
        ? <span className="spv-outcome muted"> · prediction <span className={`spv-outcome ${held[1]}`}>{held[0]}</span></span>
        : sayNoPrediction && <span className="spv-outcome muted"> · No prediction recorded</span>}
    </span>
  )
}

/** The measured before → after values of a followed-up apply. */
export function ResultMeasured({ result }: { result: ApplyResult }) {
  const measured = resultMeasures(result)
  return measured ? <span className="spv-note spv-measured">{measured}</span> : null
}

function who(a: Attempt): string {
  const verb = a.outcome === 'applied' ? 'Applied' : a.outcome === 'undone' ? 'Undone' : 'Dismissed'
  return `${verb} by ${a.actor}`
}

/** Earlier attempts at a setting, oldest first; `marked` names the one that holds a card back. */
export function Attempts({ attempts, marked }: { attempts: Attempt[]; marked?: string }) {
  if (!attempts.length) return null
  const inOrder = [...attempts].reverse()
  return (
    <div className="spv-attempts">
      <span className="spv-sub">Earlier attempts on this setting · oldest first</span>
      <ol>
        {inOrder.map((a) => (
          <li key={a.id} className={`spv-attempt${a.id === marked ? ' marked' : ''}`}>
            <span className="spv-attempt-head">
              <span className="spv-quiet" title={a.at}>{SHORT_DAY.format(new Date(a.at))}</span>
              <code>{changeWords(a.key, a.from, a.to)}</code>
              <span>{who(a)}{a.outcome === 'dismissed' && a.note ? ` · "${a.note}"` : a.outcome === 'undone' && a.note ? ` · ${a.note}` : ''}</span>
              {a.outcome === 'applied' && a.context?.model && <span className="spv-attempt-model">under <code>{a.context.model}</code></span>}
              {a.id === marked && <span className="spv-tag fair">Holds this back</span>}
            </span>
            {a.outcome !== 'undone' && (
              a.prediction?.length
                ? <span className="spv-note">Predicted {a.prediction.map((m) => `${(MEASURE_WORD[m.measure] ?? m.measure).toLowerCase()} ${predictedWords(m)}`).join(' · ')}</span>
                : <span className="spv-note">No prediction{a.no_prediction ? ` · ${a.no_prediction}` : ''}</span>
            )}
            {a.outcome === 'applied' && (
              a.result
                ? <><ResultVerdict result={a.result} sayNoPrediction={false} /><ResultMeasured result={a.result} /></>
                : <span className="spv-note">{a.note || 'Not followed up yet'}</span>
            )}
          </li>
        ))}
      </ol>
    </div>
  )
}

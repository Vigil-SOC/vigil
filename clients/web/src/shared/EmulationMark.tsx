import { Link } from 'react-router-dom'
import type { FindingEmulation } from '../services/api'

/** The quiet label on an alert an emulated step explains: the technique and step, opening the run.
 * The words why it was not offered stay in the alert's own reason. */
export function EmulationMark({ mark }: { mark: FindingEmulation }) {
  // a step's id names itself; an id-less step is its index
  const step = typeof mark.step === 'number' ? `step ${mark.step}` : (mark.step ?? '')
  const what = [mark.technique, step].filter(Boolean).join(', ')
  return (
    <Link
      className="emu-mark"
      to={`/workflows?run=${encodeURIComponent(mark.run_id)}`}
      title={`Emulation run ${mark.run_id}${mark.hostname ? ` on ${mark.hostname}` : ''}: open the run`}
      onClick={(event) => event.stopPropagation()}
    >
      <b>Emulation</b>
      {what && <span>{what}</span>}
    </Link>
  )
}

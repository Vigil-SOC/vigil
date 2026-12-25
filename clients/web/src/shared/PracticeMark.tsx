import { PRACTICE_TITLE } from './practice'

/** The "Practice" chip on a practice alert or case (#7217). */
export function PracticeMark() {
  return (
    <span className="practice-mark" title={PRACTICE_TITLE}>
      Practice
    </span>
  )
}

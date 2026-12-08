// A rule's investigation guide (entity_context.rule_guide), collapsed: the author's note as
// text, the known false positives as a list. Context to weigh, not instruction. The one
// disclosure for it, wherever a finding is shown.

import type { RuleGuideView } from './ruleGuideOf'

/** `label` says whose guide it is where a screen shows more than one finding. */
export function RuleGuide({ guide, label = 'Rule guide' }: { guide: RuleGuideView; label?: string }) {
  return (
    <details className="fd-guide">
      <summary>{label}</summary>
      {guide.note && <pre>{guide.note}</pre>}
      {guide.false_positives.length > 0 && (
        <>
          <h5>Known false positives</h5>
          <ul>{guide.false_positives.map((fp, i) => <li key={i}>{fp}</li>)}</ul>
        </>
      )}
    </details>
  )
}

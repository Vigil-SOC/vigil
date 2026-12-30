import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { detectionEngineeringApi, type LinkedProposal } from '../../services/api'
import { refusalOf } from '../../shared/decisionOffer'
import { utcWhen } from '../../shared/utc'
import { copyStage, proposalHref, proposalWord, ruleHref } from '../detections/proposalLinks'

type Copy = LinkedProposal['rules'][number]

/** A copy's proof in words: how it was shown to fire, a person's acceptance unproven, or why
 *  it is not proven, as the Rules list says it. */
function proofWords(r: Copy): string | null {
  const p = r.proof
  if (!p) return null
  if (p.shown) return `Proven: ${p.shown}`
  if (p.accepted) {
    const at = utcWhen(p.accepted.at)
    return `Accepted unproven by ${p.accepted.by ?? 'a person'}${at ? ` on ${at} UTC` : ''}: ${p.accepted.reason || 'no reason given'}`
  }
  return p.why_not ? p.why_not[0].toUpperCase() + p.why_not.slice(1) : null
}

/** The detection rule copies drafted from this case, each with its stage and proof, beside the
 *  case's acts. Nothing when the case has none; a failed read says so. */
export function CaseRules({ caseId }: { caseId: string }) {
  const [rows, setRows] = useState<LinkedProposal[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    detectionEngineeringApi.caseProposals(caseId)
      .then((res) => { if (live) { setRows(res.data.proposals); setError(null) } })
      .catch((e) => {
        if (!live) return
        if (refusalOf(e) === 'permission') setError('Rules from this case not shown: your role can’t read proposed rules.')
        else setError('Could not load the rules drafted from this case')
      })
    return () => { live = false }
  }, [caseId])
  if (error) {
    return (
      <section className="case-needs case-recs" aria-label="Rules from this case">
        <p role="alert" className="needs-error">{error}</p>
      </section>
    )
  }
  if (!rows?.length) return null
  return (
    <section className="case-needs case-recs" aria-label="Rules from this case">
      <div className="needs-more">
        <h3>Rules from this case · {rows.length.toLocaleString()}</h3>
        <ul aria-label="Rules from this case">
          {rows.map((p) => (
            <li key={p.proposal_id}>
              <div className="needs-row">
                <Link className="needs-row-title" to={proposalHref(p.proposal_id)}>{p.title}</Link>
                <span className="needs-row-rev">{[p.technique, proposalWord(p)].filter(Boolean).join(' · ')}</span>
              </div>
              {p.rules.length === 0 && (
                <p className="needs-row-reason">{p.run_working ? 'Its run is still drafting a rule.' : 'No rule copy saved yet.'}</p>
              )}
              {p.rules.map((r) => {
                const proof = proofWords(r)
                return (
                  <p key={r.rule_id} className="needs-row-reason">
                    {r.status === 'removed'
                      ? <>Rule {r.rule_id}</>
                      : <Link to={ruleHref(r.rule_id)}>{r.name ?? `Rule ${r.rule_id}`}</Link>}
                    {' · '}{[r.language, r.version != null ? `v${r.version}` : null, copyStage(r)].filter(Boolean).join(' · ')}
                    {proof && <span className="rec-reason">{proof}</span>}
                  </p>
                )
              })}
            </li>
          ))}
        </ul>
      </div>
    </section>
  )
}

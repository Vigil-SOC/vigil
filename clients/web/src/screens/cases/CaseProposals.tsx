import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { detectionEngineeringApi, type LinkedProposal } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { ProposalHunts } from '../detections/RuleProposals'
import { copyProof, copyStage, proposalHref, proposalWord, ruleHref } from '../detections/proposalLinks'

/** The rule copies Vigil drafted from this case or its hunts, each with its stage and proof, beside
 *  the case's acts. Nothing when the case has no proposals; a failed read says so. */
export function CaseProposals({ caseId }: { caseId: string }) {
  const [rows, setRows] = useState<LinkedProposal[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    detectionEngineeringApi.caseProposals(caseId)
      .then((res) => { if (live) { setRows(res.data.proposals); setError(null) } })
      .catch((e) => { if (live) setError(refusalOf(e) === 'permission' ? 'Proposed rules not shown: your role can’t read them.' : `Could not load this case’s proposed rules: ${errorText(e, 'no answer from Vigil')}`) })
    return () => { live = false }
  }, [caseId])
  if (error) {
    return (
      <section className="case-needs case-recs" aria-label="Proposed rules">
        <p role="alert" className="needs-error">{error}</p>
      </section>
    )
  }
  if (!rows?.length) return null
  return (
    <section className="case-needs case-recs" aria-label="Proposed rules">
      <div className="needs-more">
        <h3>Proposed rules · {rows.length.toLocaleString()}</h3>
        <ul aria-label="Proposed rules">
          {rows.map((p) => (
            <li key={p.proposal_id}>
              <div className="needs-row">
                <span className="needs-row-title"><Link className="parked-link" to={proposalHref(p.proposal_id)}>{p.title}</Link></span>
                <span className="needs-row-rev">{[p.technique, proposalWord(p)].filter(Boolean).join(' · ')}</span>
              </div>
              {Object.keys(p.hunts).length > 0 && <p className="needs-row-reason">From <ProposalHunts p={p} /></p>}
              {p.rules.length === 0 && <p className="needs-row-reason">{p.run_working ? 'Its run is still drafting a copy' : 'No copy saved yet'}</p>}
              {p.rules.map((r) => {
                const proof = copyProof(r)
                return (
                  <p key={r.rule_id} className="needs-row-reason">
                    {r.status === 'removed'
                      ? <>Rule {r.rule_id}</>
                      : <Link className="parked-link" to={ruleHref(r.rule_id)}>{r.name ?? `Rule ${r.rule_id}`}</Link>}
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

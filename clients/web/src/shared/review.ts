/** How the calls behind a pending request were reviewed, as the approval read returns it. */
export type ApprovalReview = {
  state: 'held' | 'upheld' | 'none' | 'running' | 'unreadable'
  asked?: string | null
  because?: string | null
  contradicted?: boolean | null
  run_id?: string | null
}

function heldWords(review: ApprovalReview): string {
  const asked = review.asked?.trim() ?? ''
  const because = review.because?.trim() ?? ''
  if (!asked && !because && !review.contradicted) return ''
  const bits = [asked ? `Held: asked ${asked}` : 'Held']
  if (because) bits.push(because)
  if (review.contradicted) bits.push('The review contradicted it')
  return bits.join('. ')
}

/** The sentence a person reads on the approval. Empty when the field is absent. */
export function reviewWords(review: ApprovalReview | null | undefined): string {
  if (!review?.state) return ''
  const held = heldWords(review)
  switch (review.state) {
    case 'held':
      return held || 'Held'
    case 'upheld': {
      const named = review.run_id ? `Upheld, run ${review.run_id}` : 'Upheld'
      return held ? `${named}. ${held}` : named
    }
    case 'none':
      return 'No review'
    case 'running':
      return 'The run is still running'
    case 'unreadable':
      return 'Ending unreadable'
    default: {
      const _never: never = review.state
      return _never
    }
  }
}

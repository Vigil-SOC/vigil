/** A share as a whole percent: 100% only when it is all, 0% only when it is none. */
export function fmtPercent(share: number): string {
  if (share <= 0) return '0%'
  if (share >= 1) return '100%'
  // floored, so 987 of 988 reads 99%; the epsilon keeps 0.29 from reading 28%
  const pct = Math.floor(share * 100 + 1e-9)
  return pct < 1 ? '<1%' : `${Math.min(pct, 99)}%`
}

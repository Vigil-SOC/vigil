// What a typed pseudonym starts with; anything else is a real value, which matches no row.
const TYPED = /^(?:user|host|ip|email)-/i

/** The loaded rows a typed pseudonym matches. Nothing is sent: text that is no pseudonym matches nothing. */
export function pseudonymFilter<T>(rows: T[], query: string, texts: (row: T) => (string | undefined)[]): T[] {
  const q = query.trim().toLowerCase()
  if (!q) return rows
  if (!TYPED.test(q)) return []
  return rows.filter((row) => texts(row).some((text) => text?.toLowerCase().includes(q)))
}

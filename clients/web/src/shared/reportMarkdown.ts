/** Drops a hunt report's metadata header (everything before its first `## ` section),
 *  which the screens around it already show. */
export function withoutHeader(md: string): string {
  const at = md.indexOf('\n## ')
  return at === -1 ? md : md.slice(at + 1)
}

/** Level 1 and 2 ATX headings rewritten to `###`, so an account written before the narrator
 *  asked for `###` sits under the card's own sections. Fenced code is left as written. */
export function headingsToH3(md: string): string {
  let fence: string | null = null
  return md
    .split('\n')
    .map((line) => {
      const mark = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1]
      if (fence !== null) {
        if (mark && mark[0] === fence[0] && mark.length >= fence.length && line.trim() === mark) fence = null
        return line
      }
      if (mark) { fence = mark; return line }
      return line.replace(/^ {0,3}#{1,2}(?=[ \t]|$)/, '###')
    })
    .join('\n')
}

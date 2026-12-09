/**
 * Starts a download of `url` with a plain link, so the browser streams the
 * file to disk as it arrives: no size cap and nothing held in page memory.
 * The cookies go with it, as with any same-origin link.
 */
export function downloadUrl(url: string, filename?: string): void {
  const anchor = document.createElement('a')
  anchor.href = url
  if (filename) anchor.download = filename
  anchor.rel = 'noopener'
  anchor.style.display = 'none'
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
}

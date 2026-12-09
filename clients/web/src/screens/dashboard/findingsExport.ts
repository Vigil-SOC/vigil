import axios from 'axios'
import { findingsApi, type FindingsExportFilters } from '../../services/api'

export async function downloadFindingsCsv(filters: FindingsExportFilters, signal: AbortSignal): Promise<void> {
  const response = await findingsApi.exportCsv(filters, signal).catch((error: unknown) => {
    if (axios.isAxiosError(error) && error.response?.status === 503) {
      const seconds = Number(error.response.headers['retry-after'])
      throw new Error(Number.isInteger(seconds) && seconds > 0
        ? `Export is busy. Try again in ${seconds} seconds.`
        : 'Export is temporarily unavailable. Try again shortly.')
    }
    throw error
  })
  signal.throwIfAborted()
  const filename = /filename="(vigil-findings-\d{8}-\d{6}\.csv)"/.exec(
    response.headers['content-disposition'] ?? '',
  )?.[1]
  const url = URL.createObjectURL(response.data)
  try {
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = filename ?? 'vigil-findings.csv'
    anchor.click()
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}

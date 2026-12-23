import { useEffect, useSyncExternalStore } from 'react'
import { getAllIntegrations, loadDefinitions, subscribeIntegrations } from '../config/integrations'
import type { IntegrationMetadata } from '../config/integrationSchema'

/** getAllIntegrations(), re-rendering once the served definitions arrive (loaded on first use). */
export function useIntegrations(): IntegrationMetadata[] {
  useEffect(() => void loadDefinitions(), [])
  return useSyncExternalStore(subscribeIntegrations, getAllIntegrations)
}

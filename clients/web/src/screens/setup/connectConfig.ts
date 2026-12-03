import { fieldValueError, fieldsWithProxy, type IntegrationMetadata } from '../../config/integrationSchema'

export type ConnectConfig = Record<string, unknown>

export const fieldsOf = fieldsWithProxy

/**
 * Required fields still empty. A stored secret satisfies its check (it comes back
 * redacted and is kept when left blank), so secret fields key off `secretsSet`.
 */
export function missingFields(
  i: IntegrationMetadata,
  config: ConnectConfig,
  secretsSet: Record<string, boolean>,
) {
  return fieldsOf(i).filter((f) => {
    if (!f.required) return false
    const v = config[f.name] ?? f.default
    return (v === undefined || v === '') && secretsSet[f.name] !== true
  })
}

/** Fields whose value cannot be saved as entered (a key that is not JSON). */
export function invalidFields(i: IntegrationMetadata, config: ConnectConfig) {
  return fieldsOf(i).filter((f) => fieldValueError(f, config[f.name]))
}

import { useState } from 'react'
import { Icon } from '../../shared/icons'
import { urlIsLoopback } from '../../shared/loopback'
import { PasswordInput, SettingsCard, TextInput } from '../../shared/ui'
import { isMasked, secretText, type BifrostKey } from '../../services/bifrostApi'
import { CLOUD_PROVIDERS } from '../../shared/residency'
import CheckMark from './CheckMark'
import type { Outcome } from './providerOutcome'

export function OutcomeBanner({ outcome }: { outcome: Outcome }) {
  const good = outcome.tone === 'good'
  return (
    <div className={`su-banner${good ? '' : ' poor'}`} role={good ? 'status' : 'alert'}>
      {good ? <CheckMark phase="passed" /> : <Icon name="alert" size={18} />}
      <span>{outcome.text}</span>
    </div>
  )
}

const PICK_LABEL = { bedrock: 'AWS Bedrock', vertex: 'Google Vertex', azure: 'Azure' }
const LEMONADE_DEFAULT_URL = 'http://host.docker.internal:13305/v1'

/**
 * The key card under the provider cards. Anthropic/OpenAI take an inline key,
 * Ollama a server URL, Lemonade a server URL plus an optional API key, and a
 * cloud account opens the key dialog (Vertex needs service-account JSON). With
 * a key already held and nothing typed, "Test again" only re-checks it; the
 * stored secret is never rewritten.
 */
export default function ProviderKeyCard({
  kind,
  provider,
  name,
  existing,
  existingBaseUrl,
  keyLess,
  outcome,
  busy,
  onTest,
  onPickCloud,
  onOpenDialog,
}: {
  kind: 'key' | 'cloud' | 'local' | 'lemonade'
  provider: string
  /** "Anthropic", "OpenAI" — for the placeholder */
  name: string
  existing: BifrostKey | undefined
  existingBaseUrl?: string
  /** a Lemonade provider already created without a key; the gateway would ignore one added now */
  keyLess?: boolean
  outcome: Outcome | undefined
  busy: boolean
  /** the typed key or server URL (plus optional API key for Lemonade); '' retests what is stored */
  onTest: (value: string, extra?: string) => Promise<void>
  onPickCloud: (provider: string) => void
  onOpenDialog: () => void
}) {
  const storedUrl = secretText(existing?.ollama_key_config?.url)
  const [value, setValue] = useState(
    kind === 'local'
      ? !isMasked(storedUrl)
        ? storedUrl
        : ''
      : kind === 'lemonade'
        ? existingBaseUrl || LEMONADE_DEFAULT_URL
        : '',
  )
  const [optionalKey, setOptionalKey] = useState('')
  const isServer = kind === 'local' || kind === 'lemonade'
  const label = busy ? 'Testing…' : outcome ? 'Test again' : isServer ? 'Test server' : 'Test key'
  const submit = async () => {
    if (busy) return
    await onTest(value.trim(), kind === 'lemonade' ? optionalKey.trim() : undefined)
    if (kind === 'key') setValue('') // the secret is never kept on screen
    if (kind === 'lemonade') setOptionalKey('')
  }

  return (
    <SettingsCard
      title={
        kind === 'cloud'
          ? 'Cloud account'
          : kind === 'local'
            ? 'Ollama server'
            : kind === 'lemonade'
              ? 'Lemonade server'
              : 'API key'
      }
    >
      <div className="flex flex-col gap-3">
        {kind === 'cloud' ? (
          <div className="su-actions">
            <div className="inline-flex gap-1.5" role="group" aria-label="Cloud provider">
              {CLOUD_PROVIDERS.map((p) => (
                <button
                  key={p}
                  type="button"
                  aria-pressed={provider === p}
                  className={`btn ${provider === p ? 'primary' : 'ghost'}`}
                  onClick={() => onPickCloud(p)}
                >
                  {PICK_LABEL[p]}
                </button>
              ))}
            </div>
            <button type="button" className="btn ghost test" onClick={onOpenDialog}>
              <Icon name="plus" size={14} />
              {existing ? 'Edit key' : 'Add key'}
            </button>
            {existing && (
              <button type="button" className="btn ghost" disabled={busy} onClick={submit}>
                <Icon name="bolt" size={14} />
                {busy ? 'Testing…' : 'Test again'}
              </button>
            )}
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            <div className="su-keyrow">
              <div className="grow min-w-0">
                {kind === 'local' ? (
                  <TextInput
                    aria-label="Ollama server URL"
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && submit()}
                    placeholder="env.OLLAMA_URL"
                    autoComplete="off"
                    spellCheck={false}
                  />
                ) : kind === 'lemonade' ? (
                  <TextInput
                    aria-label="Lemonade server URL"
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && submit()}
                    placeholder={LEMONADE_DEFAULT_URL}
                    autoComplete="off"
                    spellCheck={false}
                  />
                ) : (
                  <PasswordInput
                    aria-label="API key"
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && submit()}
                    placeholder={existing ? '•••••••• (unchanged)' : `Paste ${/^[AEIOU]/.test(name) ? 'an' : 'a'} ${name} API key`}
                    autoComplete="new-password"
                  />
                )}
              </div>
              <button
                type="button"
                className="btn ghost test"
                disabled={busy || (kind === 'key' && !value.trim() && !existing)}
                onClick={submit}
              >
                <Icon name="bolt" size={14} />
                {label}
              </button>
            </div>
            {kind === 'lemonade' && keyLess && (
              <p className="su-note">
                Added without an API key. To use one, remove the lemonade provider in Settings › AI models and add it
                again with the key.
              </p>
            )}
            {kind === 'lemonade' && !keyLess && (
              <PasswordInput
                aria-label="Optional Lemonade API key"
                value={optionalKey}
                onChange={(e) => setOptionalKey(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && submit()}
                placeholder={existing ? '•••••••• (unchanged)' : 'Optional API key (leave blank for same-host keyless)'}
                autoComplete="new-password"
              />
            )}
          </div>
        )}
        <p className="su-note">
          {kind === 'local'
            ? 'Vigil talks to Ollama over your network. No data leaves this site. Leave blank to use the address the deployment already set.'
            : kind === 'lemonade'
              ? 'Vigil connects to AMD Lemonade Server as a custom OpenAI-compatible provider (lemonade/*). Replace host.docker.internal with a LAN address for another host, and leave the API key blank unless LEMONADE_API_KEY is set.'
              : kind === 'cloud'
                ? 'Credentials are stored encrypted in the model gateway and never shown again. Vertex takes a service-account JSON.'
                : 'Stored encrypted in the model gateway and never shown again.'}
        </p>
        {isServer && urlIsLoopback(value) && (
          <p className="su-note warn">
            The gateway resolves this, and it runs in a container, so loopback is the container itself, not this
            machine. {kind === 'lemonade' ? 'Lemonade' : 'Ollama'} on the host is{' '}
            <code>{kind === 'lemonade' ? LEMONADE_DEFAULT_URL : 'http://host.docker.internal:11434'}</code>.
          </p>
        )}
        {outcome && <OutcomeBanner outcome={outcome} />}
      </div>
    </SettingsCard>
  )
}

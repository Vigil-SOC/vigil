// Row copy for the Settings model table.
// Ids come from core/llm/providers/registry.py COMPONENTS.
export const CHAT_DEFAULT_KEY = 'chat_default'
// Where ai_model_configs.settings keeps a component's fallback model, and the provider
// row serving it (absent: the row's own provider). Every call carries it to the gateway,
// which tries it when the model is refused or down.
export const FALLBACK_KEY = 'fallback_model_id'
export const FALLBACK_PROVIDER_KEY = 'fallback_provider_id'

export const COMPONENT_LABELS: Record<string, { label: string; description: string }> = {
  chat_default: {
    label: 'Chat (Ask Vigil)',
    description: 'Chats with no agent, and anything not set below',
  },
  triage: {
    label: 'Triage agent',
    description: 'Runs on every alert: fast and cheap',
  },
  investigation: {
    label: 'Investigation agents',
    description: 'Agent chats in Ask Vigil; investigation, correlation, forensics, malware, network',
  },
  summarization: {
    label: 'Summarizing long context',
    description: 'Condenses long documents before a hunt reads them',
  },
  reporting: {
    label: 'Reporting agent',
    description: 'Summaries and briefs',
  },
}

export const AI_CONFIG_DESC =
  'Which models Vigil uses, for which agent, and what happens when one is unavailable. Keys are stored encrypted and never shown again.'

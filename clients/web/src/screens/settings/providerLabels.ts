/** Display names for gateway providers, shared by the AI models cards and the Keys panel. */
export const PROVIDER_LABELS: Record<string, string> = {
  openai: 'OpenAI',
  bedrock: 'AWS Bedrock',
  vertex: 'Google Vertex',
  azure: 'Azure OpenAI',
  xai: 'xAI',
  openrouter: 'OpenRouter',
  together_ai: 'Together AI',
  anthropic: 'Anthropic',
  ollama: 'Ollama',
  lemonade: 'Lemonade (AMD)',
  gemini: 'Gemini',
  mistral: 'Mistral',
  cohere: 'Cohere',
  groq: 'Groq',
  perplexity: 'Perplexity',
  cerebras: 'Cerebras',
  huggingface: 'Hugging Face',
  nebius: 'Nebius',
  parasail: 'Parasail',
  replicate: 'Replicate',
}
// stock and preset providers have a display name; another custom one keeps the name it was typed with, as the Keys table shows it
export const providerLabel = (name: string) => PROVIDER_LABELS[name] || name

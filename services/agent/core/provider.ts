import { ZERO_TOKENS, type ModelAttempt, type QueuedWait, type TokenCounts } from "../contracts/budget.js";
import type { StopCause } from "../contracts/events.js";

export interface ToolCall {
  id: string;
  tool: string;
  args: string;
}

// The harness's own message shape rather than a vendor's, so the loop imports no
// SDK and a second surface or a scripted provider is a drop-in.
export type Message =
  | { role: "system" | "user"; content: string }
  | { role: "assistant"; content: string; tool_calls: readonly ToolCall[] }
  | { role: "tool"; call_id: string; content: string };

export interface ToolSchema {
  id: string;
  description: string;
  parameters: Record<string, unknown>;
}

export interface TurnRequest {
  messages: readonly Message[];
  tools: readonly ToolSchema[];
  // Set on the emission turn: answer against this schema, offer no tools. Combining
  // tools with a strict output format degrades unpredictably across providers.
  emit?: Record<string, unknown>;
  // Call this tool, and no other: tool_choice forced to it. A surface whose gateway refuses a
  // forced choice offers only that tool instead; one that refuses tools at all asks for the
  // tool's arguments as an emission. The run's emission turn covers a miss.
  force?: string;
  // Answer in text over what the transcript holds: the same tools are declared, so the cached
  // prefix still matches, with tool_choice "none". A gateway that refuses that is sent the tools
  // offered, and any call in the reply is dropped.
  answer?: boolean;
  // Pass the answer's text on as the model writes it: a person is reading. A call that
  // breaks after its first words is then not retried, so only a conversation sets it.
  live?: boolean;
  // Last recorded message to mark for the conversation cache. Absent: system prompt only.
  cacheThrough?: number;
  signal?: AbortSignal;
}

// One model call assembled from its stream. Nothing on the wire returns this; it
// is what a consumer holds once the stream has ended.
export interface Turn {
  content: string;
  tool_calls: readonly ToolCall[];
  tokens: TokenCounts;
  // What a reasoning model reasoned before answering, when the gateway returned it as text.
  reasoning?: string;
  // Set when the provider stopped the reply before the model finished it: its output limit or its content filter.
  cut?: Cut;
}

// The model that answered when the gateway fell back to the run's fallback route.
export interface Served {
  model_id: string;
  provider_type: string;
}

// The provider's finish reasons that leave an answer unfinished. stop and tool_calls are a model that finished.
export type Cut = "length" | "content_filter";

// Usage arrives before the stream ends, so a call that dies afterwards has still
// reported what it spent. Tool calls come last, once the model has asked for them.
export type ProviderEvent =
  | { type: "text_delta"; text: string }
  // What a reasoning model thinks before it answers. Shown to the reader, never sent back.
  | { type: "reasoning_delta"; text: string }
  // attempts: every request the call took, where the surface records them.
  // served: who answered, set only when the gateway fell back from the asked-for model.
  // cut: the provider stopped the reply before the model finished it.
  // queued: time the call waited in the limiter, where the surface measures it.
  | { type: "usage"; tokens: TokenCounts; attempts?: ModelAttempt[]; served?: Served; cut?: Cut; queued?: QueuedWait[] }
  | { type: "tool_call"; call: ToolCall };

// Exactly one model call, streamed. The loop belongs to the harness, which keeps
// the turn cap, approval gate and injection scan out of a component a workflow can swap.
export interface Provider {
  readonly model: string;
  readonly provider_type: string;
  // The sampling parameters every call is sent with, journaled on each frame so a
  // replay knows what the model was asked under. Absent is the provider's defaults.
  readonly sampling?: Readonly<Record<string, unknown>>;
  stream(request: TurnRequest): AsyncIterable<ProviderEvent>;
}

// Carries what was already burned, so a call that fails does not drop spend the
// budget still has to account for, and what stopped it, so no reader parses the message.
export class ProviderError extends Error {
  // Every request the failed call took, set by a surface that records them.
  attempts?: ModelAttempt[];
  // Time the failed call waited in the limiter, set by a surface that measures it.
  queued?: QueuedWait[];

  constructor(
    message: string,
    readonly tokens: TokenCounts = ZERO_TOKENS,
    readonly kind: StopCause = "unknown",
  ) {
    super(message);
  }
}

const CAUSE_OF_STATUS: Readonly<Record<number, StopCause>> = {
  401: "provider_auth_refused",
  402: "gateway_budget_refused",
  403: "provider_auth_refused",
  404: "model_unavailable",
  408: "model_unavailable",
  429: "rate_limited",
};

// No status is a call nobody answered, and a 5xx is the far side failing: both mean the model
// could not be reached. Any other status is a refusal this table has no words for yet.
export function stopCauseOfStatus(status: number | undefined): StopCause {
  if (status === undefined || status >= 500) return "model_unavailable";
  return CAUSE_OF_STATUS[status] ?? "unknown";
}

// Undefined for anything but a failed model call: a defect in this process is not the model path.
export function stopCauseOf(error: unknown): StopCause | undefined {
  return error instanceof ProviderError ? error.kind : undefined;
}

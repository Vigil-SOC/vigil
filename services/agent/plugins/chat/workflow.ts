import type { RunPayload } from "../../contracts/events.js";
import { streamAgent, type AgentKinds, type AgentReport } from "../../core/agent.js";
import { forPeople, guardedReads, hasHandle, openHandle, runValues, unmarked, type RunValues } from "../../core/guards.js";
import type { Harness, Outcome } from "../../core/loop.js";
import type { Message } from "../../core/provider.js";
import { SpecError, type RunSpec } from "../../core/spec.js";
import type { StreamEvent } from "../../core/stream.js";
import { loadPlugin } from "../index.js";
import { toolsFrom } from "../../tools/remote.js";

const KIND = "chat";

export interface Turn {
  role: "user" | "assistant";
  content: string;
}

export interface ChatOptions {
  run_id: string;
  spec: RunSpec;
  turns: readonly Turn[];
  started_by?: string;
  principal?: string;
  origin?: RunPayload["origin"];
  // The agent this conversation belongs to, when it belongs to one (#1560):
  // its skill reads are credited to it. Absent for a plain chat.
  agent_id?: string;
  // Aborted when the reader leaves, so the call in flight is cancelled rather than paid for whole.
  signal?: AbortSignal;
}

export interface ChatReport {
  status: Outcome<string>["status"];
  answer: string;
  reason: string;
  pending: Outcome<string>["pending"];
}

// The client is stateless and posts the whole conversation each turn: the opening
// message is what the prefix caches on, the rest is history the fold may take.
export function conversationOf(turns: readonly Turn[]): { task: string; history: Message[] } {
  const [opening, ...rest] = turns;
  if (opening === undefined) throw new SpecError("a chat turn needs at least one message");
  return { task: opening.content, history: rest.map(messageOf) };
}

// One turn of a conversation that is one run: the chat plugin on the kernel. The
// ledger carries what the turn spent and called, the client what was said.
export async function* runChat(harness: Harness, options: ChatOptions): AsyncGenerator<StreamEvent<string>, ChatReport> {
  const conversation = conversationOf(options.turns);
  const { manifest, hooks } = loadPlugin("chat");
  // A reader who walks away mid-answer does not un-bill the calls already made. The
  // loop writes each spend before yielding it, so there is nothing to compensate.
  const stream = streamAgent(harness as unknown as Harness<AgentKinds>, {
    run_id: options.run_id,
    run_kind: KIND,
    spec: options.spec,
    plugin: manifest,
    ...(hooks === undefined ? {} : { hooks }),
    tools: toolsFrom(options.spec.tools),
    started_by: options.started_by ?? "console",
    ...(options.principal === undefined ? {} : { principal: options.principal }),
    ...(options.origin === undefined ? {} : { origin: options.origin }),
    conversation,
    ...(options.agent_id === undefined ? {} : { agent_id: options.agent_id }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  });
  // Delegated rather than pumped, so a reader's return() reaches the kernel's finally.
  const report = yield* forReader(harness, options.run_id, stream as AsyncGenerator<StreamEvent<string>, AgentReport>);
  return reportOf(report, await valuesOf(harness, options.run_id));
}

// The run's values as its ledger holds them now: what a handle in the answer stands for.
async function valuesOf(harness: Harness, run_id: string): Promise<RunValues> {
  return runValues(guardedReads(await harness.state.read(run_id)));
}

// The answer as a person reads it while it streams: each handle becomes the value it
// stands for, marked as the subject's. A tail that could still be the start of a handle
// waits for the next piece of text, or goes out as it is when the text stops.
async function* forReader(harness: Harness, run_id: string, stream: AsyncGenerator<StreamEvent<string>, AgentReport>): AsyncGenerator<StreamEvent<string>, AgentReport> {
  let held = "";
  const shown = async (text: string): Promise<string> => (hasHandle(text) ? forPeople(text, await valuesOf(harness, run_id)) : text);
  // A reader's return() lands on the yield, unwinds through here and closes the kernel's stream.
  try {
    for (;;) {
      const next = await stream.next();
      if (next.done === true) {
        if (held !== "") yield { type: "text_delta", text: await shown(held) };
        return next.value;
      }
      const event = next.value;
      if (event.type === "text_delta") {
        const text = held + event.text;
        const cut = openHandle(text);
        held = text.slice(cut);
        if (cut > 0) yield { type: "text_delta", text: await shown(text.slice(0, cut)) };
        continue;
      }
      // Reasoning is its own stream: the answer's held tail waits on through it.
      if (held !== "" && event.type !== "reasoning_delta") {
        const rest = held;
        held = "";
        yield { type: "text_delta", text: await shown(rest) };
      }
      yield event;
    }
  } finally {
    await stream.return(undefined as never);
  }
}

// Prose only: what each answer read is on the ledger, and the kernel carries it (#2281).
function messageOf(turn: Turn): Message {
  // An answer a person read showed the subject's values; the model gets them back withheld.
  if (turn.role === "assistant") return { role: "assistant", content: unmarked(turn.content), tool_calls: [] };
  return { role: "user", content: turn.content };
}

function reportOf(report: AgentReport, values: RunValues): ChatReport {
  const answer = typeof report.value === "string" ? forPeople(report.value, values) : "";
  return { status: report.status === "waiting_approval" ? "waiting_approval" : report.status === "completed" ? "completed" : "failed", answer, reason: report.reason, pending: report.pending };
}

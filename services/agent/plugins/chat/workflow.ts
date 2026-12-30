import type { RunPayload } from "../../contracts/events.js";
import { streamAgent, type AgentKinds, type AgentReport } from "../../core/agent.js";
import { forPeople, guardedReads, heldBack, peopleToModels, runValues, type RunValues } from "../../core/guards.js";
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
  return reportOf(yield* forPeopleAsItStreams(harness, options.run_id, stream as AsyncGenerator<StreamEvent<string>, AgentReport>));
}

const NO_VALUES: RunValues = { byKey: new Map(), byRef: new Map() };

// The answer as a person reads it: each handle becomes its value, marked as written by
// the subject, over the values the ledger holds when the text goes out. A handle split
// across deltas is held until it is whole. The ledger is read only when a handle shows.
async function* forPeopleAsItStreams(harness: Harness, run_id: string, stream: AsyncGenerator<StreamEvent<string>, AgentReport>): AsyncGenerator<StreamEvent<string>, AgentReport> {
  let held = "";
  let values: RunValues | null = null;
  const shown = async (text: string): Promise<string> => {
    if (text.includes("{{h:")) values ??= runValues(guardedReads(await harness.state.read(run_id)));
    return forPeople(text, values ?? NO_VALUES);
  };
  try {
    for (;;) {
      const next = await stream.next();
      if (next.done) {
        if (held !== "") yield { type: "text_delta", text: await shown(held) };
        return next.value;
      }
      const event = next.value;
      if (event.type !== "text_delta") {
        // A new result may hold values a later handle names.
        if (event.type === "tool_result") values = null;
        // Whatever was held is not finished by text that comes after a call.
        if (held !== "" && event.type !== "reasoning_delta" && event.type !== "usage") {
          yield { type: "text_delta", text: await shown(held) };
          held = "";
        }
        yield event;
        continue;
      }
      const { now, held: rest } = heldBack(held + event.text);
      held = rest;
      if (now !== "") yield { type: "text_delta", text: await shown(now) };
    }
  } finally {
    // A reader's return() still reaches the kernel's finally.
    await stream.return(undefined as never);
  }
}

// Prose only: what each answer read is on the ledger, and the kernel carries it (#2281).
function messageOf(turn: Turn): Message {
  // What a person was shown goes back to the model with the subject's values withheld.
  if (turn.role === "assistant") return { role: "assistant", content: peopleToModels(turn.content), tool_calls: [] };
  return { role: "user", content: turn.content };
}

function reportOf(report: AgentReport): ChatReport {
  const answer = typeof report.value === "string" ? report.value : "";
  return { status: report.status === "waiting_approval" ? "waiting_approval" : report.status === "completed" ? "completed" : "failed", answer, reason: report.reason, pending: report.pending };
}

export type Proof = "proven" | "rejected" | "unproven" | "none";

export interface StepPayload {
  step_id: string;
  event: string;
  who: string;
  at: string;
  link: string;
  artifact: string;
  cause_id: string | null;
  origin: boolean;
  link_status: Proof;
  origin_status: Proof;
}

export interface NoticePayload {
  text: string;
}

export type RootCauseKinds = { step: StepPayload; notice: NoticePayload };

// A step is proven when its cause link is proven, and, if it claims to be the
// origin, that claim is proven too. A step that claims neither is still open.
export function isProven(step: StepPayload): boolean {
  const cause = step.cause_id !== null && step.link_status === "proven";
  const origin = step.origin && step.origin_status === "proven";
  if (step.origin && step.cause_id !== null) return cause && origin;
  return cause || origin;
}

// Latest write wins, so a step revised after a failed proof replaces the open one.
export function latestSteps(events: readonly { kind: string; payload: unknown }[]): StepPayload[] {
  const byId = new Map<string, StepPayload>();
  for (const event of events) {
    if (event.kind !== "step") continue;
    const step = event.payload as StepPayload;
    if (typeof step?.step_id === "string") byId.set(step.step_id, step);
  }
  return [...byId.values()];
}

// A who stays only when it is the who of a proven step. Every other recorded who
// is replaced, including inside the summary the model wrote.
export function redact(summary: string, steps: readonly StepPayload[]): string {
  const proven = new Set(steps.filter(isProven).map((step) => step.who).filter((who) => who !== ""));
  const hidden = [...new Set(steps.map((step) => step.who).filter((who) => who !== "" && !proven.has(who)))];
  hidden.sort((left, right) => right.length - left.length);
  let text = summary;
  for (const who of hidden) text = text.split(who).join("[unlinked]");
  return text;
}

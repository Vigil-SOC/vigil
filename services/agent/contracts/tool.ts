// One of the four Phase-0 contracts. Consumed by the registry and dispatch, the
// query port and its SIEM adapters, and the hunt workflow's tools.
import type { FailureKind, FailureOwner } from "./sharedFacts.generated.js";

export interface ToolBounds {
  readonly maxRows: number;
  readonly timeoutMs: number;
}

// Opaque to this layer: the API signs it for a session's user, InvokeRequest.principal
// verifies it. Absent means no person is behind the run, and tools record "agent".
export type ToolPrincipal = string;

// timeout and unavailable are genuine visibility gaps; refused and invalid_args
// are defects and must never be recorded as one (CONTEXT.md, Visibility gap).
// denied is neither: the call was sound, and whom it runs as may not make it now
// -- the autonomy ceiling, or a person's live role. A run parks on its detail (#3306).
// The kinds come from contracts/facts.json; a timeout states its limit, the rest a detail.
// owner: whose it is, set only where the kind's own default (facts.json) is wrong.
export type ToolFailure =
  | { kind: Exclude<FailureKind, "timeout">; detail: string; owner?: FailureOwner }
  | { kind: "timeout"; timeoutMs: number; owner?: FailureOwner };

// definitionHash: the SHA-256 of the definition an MCP server's tool ran against, the
// same hash its class row pins. Absent for whatever Vigil or this process answers.
export type ToolResult =
  // count: how many results the tool found, when that is not rowCount (a tool that answers one wrapper row);
  // null when it has none to state. Absent means rowCount (or a single wrapper's own results) is the count.
  | { ok: true; rows: readonly unknown[]; rowCount: number; capped: boolean; sourceSystem: string; definitionHash?: string; count?: number | null }
  // sourceSystem on a failure: the server or integration the call was tried against, when it resolved to one.
  | { ok: false; failure: ToolFailure; sourceSystem?: string };

// What an adapter author writes. Receives the bounds and must enforce them at
// the source: capping a serialised result afterwards yields malformed data.
export interface ToolAdapter {
  readonly id: string;
  readonly description: string;
  readonly parameters: Record<string, unknown>;
  execute(args: Record<string, unknown>, bounds: ToolBounds, signal: AbortSignal): Promise<ToolResult>;
  // What a local tool checks beyond its schema, without writing anything: each problem one
  // `<path> <message>` entry, refused in one answer with the schema's own.
  check?(args: Record<string, unknown>): Promise<string[]>;
  close?(): Promise<void>;
}

declare const registered: unique symbol;

// The only tool shape the registry and the harness ever hold. Unconstructable
// outside defineTool, which is how a caller is prevented from opting out of bounds.
export interface RegisteredTool {
  readonly [registered]: true;
  readonly id: string;
  readonly description: string;
  readonly parameters: Record<string, unknown>;
  readonly bounds: ToolBounds;
  // Whether this tool answers in this process. Dispatch reads it: the remote one
  // posts an id to a backend that has never heard of the run's own ledger.
  readonly local: boolean;
  // A local tool that returns estate data or raw stored payloads rather than what the run
  // wrote: the guarded reader reads its results like a remote tool's (core/guards.ts).
  readonly reads_estate?: true;
  invoke(args: Record<string, unknown>): Promise<ToolResult>;
  check?(args: Record<string, unknown>): Promise<string[]>;
  close(): Promise<void>;
}

// Marks a local tool as one the guarded reader reads.
export function readByGuards(tool: RegisteredTool): RegisteredTool {
  return { ...tool, reads_estate: true } as RegisteredTool;
}

// An adapter returning more rows than it was told to is a defect in the adapter,
// so it throws rather than resolving; truncating here would malform the result.
export class ToolBoundsViolation extends Error {}

// The brand is type-only and is never materialised, so the cast is the whole
// mechanism: an object literal cannot satisfy RegisteredTool on its own.
export function defineTool(adapter: ToolAdapter, bounds: ToolBounds, local = false): RegisteredTool {
  return {
    id: adapter.id,
    description: adapter.description,
    parameters: adapter.parameters,
    bounds,
    local,
    invoke: (args) => invokeBounded(adapter, bounds, args),
    ...(adapter.check === undefined ? {} : { check: adapter.check.bind(adapter) }),
    close: async () => void (await adapter.close?.()),
  } as RegisteredTool;
}

async function invokeBounded(
  adapter: ToolAdapter,
  bounds: ToolBounds,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), bounds.timeoutMs);
  try {
    const result = await adapter.execute(args, bounds, controller.signal);
    if (result.ok && result.rowCount > bounds.maxRows) {
      throw new ToolBoundsViolation(
        `${adapter.id} returned ${result.rowCount} rows against a cap of ${bounds.maxRows}`,
      );
    }
    return result;
  } catch (error) {
    if (error instanceof ToolBoundsViolation) throw error;
    if (controller.signal.aborted) return { ok: false, failure: { kind: "timeout", timeoutMs: bounds.timeoutMs } };
    return { ok: false, failure: { kind: "backend_error", detail: messageOf(error) } };
  } finally {
    clearTimeout(timer);
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

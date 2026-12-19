import assert from "node:assert/strict";
import test from "node:test";
import type { RegisteredTool, ToolResult } from "../contracts/tool.js";
import { modelOf, RUN } from "../tests/support/kernel-hunt.js";
import { remoteTool } from "../tools/remote.js";
import { budgetOf, unmeteredQuota } from "./budget.js";
import type { Harness, TurnConfig } from "./loop.js";
import { nullMemory } from "./memory.js";
import { classify } from "./record.js";
import { registryOf } from "./registry.js";
import type { ToolDispatch } from "./seams.js";
import { InProcessState } from "./state.js";
import { drain, streamTurn } from "./stream.js";

const bad = 'datatable(Observed:string) ["example"]\n| project MissingColumn';
const good = bad.replace("MissingColumn", "Observed");
const diagnostic = {
  severity: "Error", code: "FIXTURE_UNKNOWN_COLUMN", message: "Unknown column: MissingColumn",
  span: { startLine: 2, startColumn: 11 },
};
const target = remoteTool({
  id: "azure-sentinel_query", kind: "remote", description: "Search", provides: "telemetry_search",
  parameters: { type: "object", properties: { query: { type: "string" }, limit: { type: "integer" } } },
  kql_environment: "Sentinel",
});
const validator = remoteTool({
  id: "fixture_validate_kql", kind: "remote", description: "Validate", parameters: {},
  provides: "kql_support", read_only: true,
});
const success = (...rows: unknown[]) => ({ ok: true as const, rows, rowCount: rows.length, capped: false, sourceSystem: "fixture" });
const rejection = success({ valid: false, diagnostics: [diagnostic] });
const pass = success({ valid: true, diagnostics: [] });
const example = success({ Observed: "example" });

function fixture(validate: () => ToolResult = () => rejection, telemetry: ToolResult = example) {
  const requests: Parameters<ToolDispatch["invoke"]>[] = [];
  const controller = new AbortController();
  const harness: Harness = {
    memory: nullMemory, state: new InProcessState(), provider: modelOf([]), registry: registryOf([], {}),
    budget: budgetOf({ max_calls: 40, max_cost_usd: 5, max_wall_ms: 60000, max_park_ms: 60000 }, unmeteredQuota),
    dispatch: { invoke: async (...request) => {
      requests.push(request);
      return request[0].id === target.id ? telemetry : validate();
    } },
  };
  const cfg: TurnConfig = {
    run_id: RUN, run_kind: "hunt", role: "lead", agent_id: "analyst", system: "Search", task: "Search",
    schema: null, max_turns: 3, result_cap: 20000, recall_limit: 0, verbs: [], approvals: new Set(), signal: controller.signal,
  };
  function run(query = bad, tools: RegisteredTool[] = [target, validator], overrides: Partial<TurnConfig> = {}) {
    harness.registry = registryOf(tools, { lead: tools.map((tool) => tool.id) });
    harness.provider = modelOf([() => ({ tool: target.id, args: { query, limit: 5 } }), () => ({ say: "done" })]);
    return drain(streamTurn({ ...cfg, ...overrides }, harness));
  }
  return { run, requests, controller, state: harness.state, ids: () => requests.map(([tool]) => tool.id) };
}

test("rejects the exact invalid query twice across turns without a visibility gap", async () => {
  const f = fixture();
  for (let i = 0; i < 2; i++) {
    const { calls } = await f.run();
    assert.equal(calls.length, 1);
    const result = calls[0]!.result;
    assert.equal(classify(result), "defect");
    assert.deepEqual(result, { ok: false, failure: { kind: "invalid_args", detail:
      "KQL pre-flight validation failed; telemetry was not queried.\n[L2:11] FIXTURE_UNKNOWN_COLUMN: Unknown column: MissingColumn" } });
  }
  assert.deepEqual(f.requests, [[validator, {
    query: bad, environment: "Sentinel", profile: "Hunting", lint: { enabled: false },
  }, f.controller.signal, "analyst"]]);
});

test("a correction and whitespace changes validate separately, passes still query every time", async () => {
  let n = 0;
  const f = fixture(() => ++n === 1 ? rejection : pass);
  await f.run();
  for (const query of [good, good, good + " "]) {
    const { calls } = await f.run(query);
    assert.deepEqual(calls[0]?.result, example);
    assert.deepEqual(f.requests.at(-1), [target, { query, limit: 5 }, f.controller.signal, "analyst", undefined, "c1"]);
  }
  assert.deepEqual(f.ids(), [validator.id, validator.id, target.id, target.id, validator.id, target.id]);
});

test("five errors at most, safe positions only, redaction before truncation including cache hits", async () => {
  const errors = [0, -1, 1.2, Number.MAX_SAFE_INTEGER + 1, "2", 2].map((line, i) => ({
    severity: "ERROR", ruleId: `R${i}`, message: "problem", span: { startLine: line, startColumn: 11 },
  }));
  const f = fixture(() => success({ valid: false, diagnostics: errors }));
  const first = (await f.run()).calls[0]!.result;
  assert(!first.ok && first.failure.kind === "invalid_args");
  assert.deepEqual(first.failure.detail.split("\n").slice(1), [0, 1, 2, 3, 4].map(i => `R${i}: problem`));
  errors[4]!.message = "a".repeat(2935) + " ghp_" + "z".repeat(60) + " more text";
  for (let i = 0; i < 2; i++) {
    const call = (await f.run(good)).calls[0]!;
    assert.equal(call.redacted, 1);
    const result = call.result;
    assert(!result.ok && result.failure.kind === "invalid_args");
    const text = result.failure.detail.split("\n").slice(1).join("\n");
    assert.equal(text.length, 3000);
    assert.doesNotMatch(text, /ghp_|zzz|R5/);
  }
});

test("eligibility is checked before cache, including when a trial has no approval gates", async () => {
  const f = fixture();
  await f.run();
  await f.run(bad, [target]);
  await f.run(bad, [target, validator, { ...validator, id: "second_validate_kql" }]);
  await f.run(bad, undefined, { approvals: new Set([validator.id]) });
  await f.run(bad, [target, { ...validator, read_only: false }]);
  await f.run(bad, [target, { ...validator, read_only: undefined }]);
  await f.run(bad, [{ ...target, kql_environment: undefined }, validator]);
  await f.run("  ");
  assert.deepEqual(f.ids(), [validator.id, ...Array(7).fill(target.id)]);
});

test("unusable replies and validator failures fail open and retry", async () => {
  const cases: Array<() => ToolResult> = [
    () => success(), () => success(null), () => success({}, {}), () => ({ ...rejection, capped: true }),
    () => success({ valid: "false", diagnostics: [diagnostic] }), () => success({ valid: false }),
    () => success({ valid: false, diagnostics: [diagnostic, { ...diagnostic, message: 4 }] }),
    () => success({ valid: false, diagnostics: [{ ...diagnostic, code: [] }] }),
    () => ({ ok: false, failure: { kind: "denied", detail: "blocked" } }),
    () => ({ ok: false, failure: { kind: "unavailable", detail: "offline" } }),
    () => ({ ok: false, failure: { kind: "timeout", timeoutMs: 100 } }),
    () => { throw new Error("offline"); },
  ];
  for (const validate of cases) {
    const f = fixture(validate);
    await f.run();
    await f.run();
    assert.deepEqual(f.ids(), [validator.id, target.id, validator.id, target.id]);
  }
});

test("warnings pass and genuine telemetry failures remain gaps", async () => {
  const f = fixture(() => success({ valid: false, diagnostics: [{ ...diagnostic, severity: "Warning" }] }),
    { ok: false, failure: { kind: "unavailable", detail: "offline" } });
  for (let i = 0; i < 2; i++) assert.equal(classify((await f.run()).calls[0]!.result), "visibility_gap");
  assert.deepEqual(f.ids(), [validator.id, target.id, target.id]);
});

test("cache separates validators, environments and runs", async () => {
  const f = fixture();
  await f.run();
  await f.run(bad, [target, { ...validator, id: "other_validate_kql" }]);
  await f.run(bad, [{ ...target, kql_environment: "Other" }, validator]);
  await f.run(bad, undefined, { run_id: "another-run" });
  assert.deepEqual(f.ids(), [validator.id, "other_validate_kql", validator.id, validator.id]);
});

test("guards and schema checks establish the query before validation", async () => {
  const f = fixture(() => pass);
  const schema = { type: "object", properties: { query: { type: "string", enum: [good] } } };
  const tools = [{ ...target, parameters: schema }, validator];
  await f.run(bad, tools);
  assert.deepEqual(f.ids(), []);
  await f.run("handle", tools, { guards: {
    resolve: () => JSON.stringify({ query: good.toLowerCase() }), refAt: () => "r1",
    read: async () => ({ shown: "example", read: null }), failed: () => "failed",
  } });
  assert.deepEqual(f.requests.map(([, args]) => args.query), [good, good]);
});

test("only the approved target receives the checkpoint", async () => {
  const f = fixture(() => pass);
  const approvals = new Set([target.id]);
  const parked = await f.run(good, undefined, { approvals });
  assert.equal(parked.status, "waiting_approval");
  assert.deepEqual(f.ids(), []);
  const checkpointId = parked.pending!.checkpoint_id;
  await f.state.append(RUN, [{ run_id: RUN, run_kind: "hunt", kind: "resolution", payload: {
    checkpoint_id: checkpointId, actor: "operator", answer: "approve", text: "ok", resolved_at: new Date().toISOString(),
  } }]);
  await f.run(good, undefined, { approvals });
  assert.deepEqual(f.ids(), [validator.id, target.id]);
  assert.equal(f.requests[0]?.[4], undefined);
  assert.deepEqual(f.requests[1]?.[4], { runId: RUN, checkpointId });
});

test("cancellation and hard stops prevent telemetry dispatch", async () => {
  const cancelled = fixture(() => { cancelled.controller.abort(); return pass; });
  await assert.rejects(cancelled.run(), { name: "AbortError" });
  assert.deepEqual(cancelled.ids(), [validator.id]);
  const stopped = fixture(() => { throw new TypeError("defect"); });
  await assert.rejects(stopped.run(), TypeError);
  assert.deepEqual(stopped.ids(), [validator.id]);
});

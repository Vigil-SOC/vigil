// The eval half of scripts/check_case_shell_agreement.py: runs the eval's read_case_shell
// (services/agent/eval/case-shell.ts) on the calls the check hands over (JSON on stdin)
// and prints what each answered (JSON on stdout). It holds no inputs and no answers.
// Run from services/agent so `tsx` resolves.
import { readFileSync } from "node:fs";

const ROOT = new URL("../", import.meta.url);
const ENTRY = "services/agent/eval/case-shell.ts";

async function main(): Promise<void> {
  const input = JSON.parse(readFileSync(0, "utf8")) as { own_case: string; calls: Record<string, unknown>[] };
  let shellDispatch: unknown;
  try {
    shellDispatch = ((await import(new URL(ENTRY, ROOT).href)) as Record<string, unknown>)["shellDispatch"];
  } catch (error) {
    console.log(JSON.stringify({ missing: [`shellDispatch (${ENTRY} would not load: ${error instanceof Error ? error.message : error})`] }));
    return;
  }
  if (typeof shellDispatch !== "function") {
    console.log(JSON.stringify({ missing: [`shellDispatch (${ENTRY})`] }));
    return;
  }
  const dispatch = shellDispatch as (one: unknown, inner: unknown, calls: unknown[]) => {
    invoke(tool: unknown, args: Record<string, unknown>): Promise<{ ok: boolean; rows?: unknown[]; failure?: { kind: string; detail?: string } }>;
  };
  // An eval case whose shell rows carry the run's case id; the inner dispatch is never reached.
  const one = { id: "agreement", alert: "-", rationale: "-", truth: "benign", traps: [], tools: { read_case_shell: [{ rows: [{ case_id: input.own_case }] }] } };
  const estate = dispatch(one, { invoke: () => Promise.reject(new Error("no inner dispatch")) }, []);
  const tool = { id: "read_case_shell", local: false };
  // Together, so the call that runs to the eval's time limit costs that limit once.
  const answers = await Promise.all(
    input.calls.map(async (args) => {
      const result = await estate.invoke(tool, args);
      return result.ok ? { row: (result.rows ?? [])[0] ?? null } : { failure: result.failure?.kind ?? "unknown" };
    }),
  );
  console.log(JSON.stringify({ missing: [], node: process.version, answers }));
}

await main();

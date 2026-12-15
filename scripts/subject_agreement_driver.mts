// The harness and console half of scripts/check_subject_agreement.py: runs the
// subject rule's two TypeScript copies on the inputs the check hands over (JSON on
// stdin) and prints what each did (JSON on stdout). It holds no inputs and no answers.
// Run from services/agent so `tsx` resolves; see the check for why.
import { readFileSync } from "node:fs";

type Module = Record<string, unknown>;

const ROOT = new URL("../", import.meta.url);

// Every entry point the check reaches the copies through, by module.
const ENTRY_POINTS: Record<string, string[]> = {
  "services/agent/plugins/hunt/config.ts": ["subjectsOf"],
  "clients/web/src/screens/workflows/subjects.ts": ["subjectRefusal"],
};

async function main(): Promise<void> {
  const input = JSON.parse(readFileSync(0, "utf8")) as { subjects: string[] };
  const modules: Record<string, Module> = {};
  const missing: string[] = [];
  for (const [path, names] of Object.entries(ENTRY_POINTS)) {
    try {
      modules[path] = (await import(new URL(path, ROOT).href)) as Module;
    } catch (error) {
      missing.push(`${names.join(", ")} (${path} would not load: ${error instanceof Error ? error.message : error})`);
      continue;
    }
    for (const name of names) if (modules[path]?.[name] === undefined) missing.push(`${name} (${path})`);
  }
  if (missing.length > 0) {
    console.log(JSON.stringify({ node: process.version, missing }));
    return;
  }

  // The reader the hunt itself runs on a run's subjects, not a function beside it.
  const { subjectsOf } = modules["services/agent/plugins/hunt/config.ts"] as {
    subjectsOf(held: unknown): Record<string, { type: string; value: string }[]>;
  };
  const { subjectRefusal } = modules["clients/web/src/screens/workflows/subjects.ts"] as {
    subjectRefusal(raw: string): string | undefined;
  };

  console.log(
    JSON.stringify({
      node: process.version,
      missing,
      // Each as {key} or {refused}; the console copy only says whether and why.
      harness: input.subjects.map((raw) => {
        try {
          const [entity] = subjectsOf({ claim: [raw] })["claim"] ?? [];
          return { key: `${entity?.type}:${entity?.value}` };
        } catch (error) {
          // SpecError says "<subject> is not a usable subject: <reason>"; any other
          // message is kept whole so a reader that refuses for its own reason shows.
          const message = error instanceof Error ? error.message : String(error);
          return { refused: message.replace(/^.*? is not a usable subject: /s, "") };
        }
      }),
      console: input.subjects.map((raw) => {
        const refused = subjectRefusal(raw);
        return refused === undefined ? {} : { refused };
      }),
    }),
  );
}

await main();

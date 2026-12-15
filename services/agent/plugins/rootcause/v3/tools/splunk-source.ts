import { domainsIn, sizesIn, type Survey } from "../survey.js";
import type { Job, JobOpts, JobRunner, Row } from "./job.js";
import { LiveSearch } from "./search.js";
import type { Invoke, Source, SourceAdapter, SourceScope } from "./source.js";
import { splunkTool } from "./splunk-tool.js";

// Splunk through Vigil's own server, splunk-selfhosted's splunk_execute. It answers one
// envelope, delivered as a single row: the rows under results, the events the search
// matched as event_count, Splunk's warnings, and on failure Splunk's own reason as the
// call's backend_error.

export const SPLUNK_EXECUTE = "splunk-selfhosted_splunk_execute";

const FIELDS = 60; // per sourcetype, in the survey

interface Envelope {
  results?: unknown;
  count?: unknown;
  event_count?: unknown;
  warnings?: unknown;
}

const number = (value: unknown, fallback: number) => (typeof value === "number" && Number.isFinite(value) ? value : fallback);

export function splunkRunner(invoke: Invoke): JobRunner {
  return {
    async runJob(spl: string, o: JobOpts): Promise<Job> {
      const started = Date.now();
      const answer = await invoke({ spl_query: spl, earliest: String(Math.floor(o.earliest)), latest: String(Math.ceil(o.latest)), max_results: o.limit ?? 100 });
      const seconds = (Date.now() - started) / 1000;
      if (!answer.ok) {
        const f = answer.failure;
        // A search Splunk did not finish in time comes back with what is known: nothing, partial.
        if (f.kind === "timeout") return { rows: [], events: 0, results: 0, finalized: true, errors: [], warnings: [], seconds };
        return { rows: [], events: 0, results: 0, finalized: false, errors: [f.detail], warnings: [], seconds };
      }
      const envelope = (answer.rows[0] ?? {}) as Envelope;
      const rows = (Array.isArray(envelope.results) ? envelope.results : []) as Row[];
      const warnings = Array.isArray(envelope.warnings) ? envelope.warnings.map(String) : [];
      return {
        rows,
        // A server without event_count (before it reported one) counts what it returned.
        events: number(envelope.event_count, rows.length),
        results: number(envelope.count, rows.length),
        finalized: false,
        errors: [],
        warnings,
        seconds,
      };
    },
  };
}

// Sourcetype and field names are chosen by whoever sends events, and the survey goes into the
// system prompt. Only identifier-shaped names are written there (no spaces, so no sentences);
// the rest are counted, not named. Fields also allow JSON paths such as a{}.b.
const SOURCETYPE = /^[A-Za-z0-9_][A-Za-z0-9_.:\-/@]{0,79}$/;
const FIELD = /^[A-Za-z0-9_@][A-Za-z0-9_.:\-/@{}[\]]{0,99}$/;

const day = (v: unknown) => new Date(Number(v) * 1000).toISOString().slice(0, 16).replace("T", " ");

// Every sourcetype in the index with its event count, span and real field names. Built
// from the index, so it works on data nobody described; one domain per sourcetype.
export async function surveySplunk(runner: JobRunner, live: LiveSearch, scope: SourceScope): Promise<Survey> {
  const range = { earliest: Date.parse(scope.range[0]) / 1000, latest: Date.parse(scope.range[1]) / 1000, limit: 1000 };
  const srcs = await runner.runJob(`| tstats count min(_time) as first max(_time) as last where index=${scope.index} by sourcetype | sort - count`, range);
  if (srcs.errors.length) throw new Error(`the survey of index ${scope.index} failed: ${srcs.errors.join("; ")}`);
  const plain = srcs.rows.filter((r) => SOURCETYPE.test(String(r["sourcetype"])));
  const withheld = srcs.rows.length - plain.length;
  const parts = await Promise.all(
    plain.map(async (r) => {
      const all = await live.fieldsIn(String(r["sourcetype"]));
      const fields = all.filter((f) => FIELD.test(f));
      const odd = all.length - fields.length;
      return `- ${String(r["sourcetype"])}: ${Number(r["count"]).toLocaleString("en-US")} events, ${day(r["first"])} → ${day(r["last"])}\n  fields: ${fields.slice(0, FIELDS).join(", ")}${fields.length > FIELDS ? ` …+${fields.length - FIELDS}` : ""}${odd ? ` (+${odd} with unusual names, not shown)` : ""}`;
    }),
  );
  const text = `## Your environment (surveyed by code before your first turn)\n\nSplunk index ${scope.index}: ${srcs.rows.length} sourcetypes${withheld ? ` (${withheld} with unusual names not shown)` : ""}.\n\n${parts.join("\n")}`;
  return { text, domains: domainsIn(text), sizes: sizesIn(text) };
}

export const splunkAdapter: SourceAdapter = {
  backend: "splunk-selfhosted",
  tools: [SPLUNK_EXECUTE],
  async indexes(invoke: Invoke): Promise<string[]> {
    // eventcount reads index metadata, not events, so the window does not bound it.
    const job = await splunkRunner(invoke).runJob("| eventcount summarize=false index=* | stats sum(count) as count by index | where count > 0 | sort - count", { earliest: 0, latest: Date.now() / 1000, limit: 200 });
    if (job.errors.length) throw new Error(`could not list the indexes: ${job.errors.join("; ")}`);
    return job.rows.map((r) => String(r["index"])).filter((i) => i !== "" && i !== "undefined");
  },
  open(invoke: Invoke, scope: SourceScope): Source {
    const runner = splunkRunner(invoke);
    const live = new LiveSearch(runner, scope.index, scope.range);
    return {
      backend: "splunk-selfhosted",
      language: "spl",
      evidenceTool: () => splunkTool(live, scope.index),
      survey: () => surveySplunk(runner, live, scope),
    };
  },
};

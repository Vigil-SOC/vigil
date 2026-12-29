// Coverage gaps: an empty search is evidence against an event only if the source searched was recording the event's
// entities in the window that search read. When every search a refuting item cites came back empty (0 events,
// 0 rows), code looks up each of the node's entity values over the whole data range (the sweep's presence lookup,
// one search per value per run). A sourcetype has a gap when it holds none of them (never recorded), or when it was
// silent in the cited search's window: for a host, its events on that host end before the window or start after it
// (an agent stopped, a log rolled over), and it decides for the node; for any other value (an account goes quiet, a source does not), the
// sourcetype recorded nothing at all in the window (one cached lookup per sourcetype and window). A cited search that
// read only such sources is dropped from the item, and the item is dropped when no cited search is left (a host with
// no Sysmon telemetry once took a confirmed alert from 0.50 to 0.03, and the run called it a false positive). A
// lookup that fails or times out keeps the evidence: no gap is invented. Gaps go on the graph (addGaps), so the
// model's prompts and the report name them and a resume keeps them.
import type { CoverageGap, Graph, GraphNode } from "./graph.js";
import { presence, quote, sweepValues } from "./sweep.js";
import { searchedSourcetypes } from "./tools/registry.js";
import type { LoopContext } from "./types.js";

const EMPTY = /^0 events matched, 0 results/m;
const COUNTS = /^[\d,]+ events matched.*$/m;

// The entity values to check, and which of them are hosts (lowercased): only a host's own span says a source stopped.
export interface Entities { values: string[]; hosts: Set<string> }

// Gaps found this turn, not yet on the graph: the orchestrator files them with the turn's patch (takeGaps).
const pending = new WeakMap<object, CoverageGap[]>();
// Per run: the sourcetype's own span up to a window's end, by sourcetype and window.
const spans = new WeakMap<object, Map<string, Promise<Span | undefined>>>();
interface Span { count: number; last?: number }

type Status = { recording: true } | { recording: false; kind: CoverageGap["kind"]; silentFrom?: number; until?: number } | undefined;
const iso = (s: number) => new Date(s * 1000).toISOString();

// The window a cited search read, in epoch seconds: the one its output reports (the tool's default window around the
// target included), else its own earliest/latest, else the data range.
const WINDOW = /^window: (\S+) → (\S+)/m;
function windowOf(ctx: LoopContext, id: string): [number, number] {
  const w = WINDOW.exec(ctx.tools.outputOf!(id) ?? "");
  const i = (ctx.tools.inputOf!(id) ?? {}) as { earliest?: unknown; latest?: unknown };
  const t = (v: unknown, d: string) => { const x = Date.parse(String(v ?? d)); return Number.isNaN(x) ? Date.parse(d) : x; };
  return [t(w?.[1] ?? i.earliest, ctx.range[0]) / 1000, t(w?.[2] ?? i.latest, ctx.range[1]) / 1000];
}

// Did the sourcetype record anything in [start, end]? Its count and last event from the data range's start to the
// window's end: none at or after the start is silence, and the last one is when it fell silent.
function sourceSpan(st: string, [start, end]: [number, number], ctx: LoopContext): Promise<Span | undefined> {
  let m = spans.get(ctx.tools);
  if (!m) spans.set(ctx.tools, m = new Map());
  const key = `${st.toLowerCase()}|${start}|${end}`;
  if (!m.has(key)) m.set(key, (async () => {
    const input = { purpose: `coverage check: was ${st} recording at all in the searched window`, spl: `index=${ctx.index} sourcetype=${quote(st)} | stats count max(_time) as last`, earliest: ctx.range[0], latest: new Date(end * 1000).toISOString() };
    const rec = await ctx.tools.call!("splunk_query", input, { allowedDomains: ctx.domains, allDomains: ctx.domains, timeoutMs: ctx.cfg.toolTimeoutMs, range: ctx.range });
    ctx.trace.write("query", { toolCallId: rec.toolCallId, tool: "splunk_query", input, coverage: st });
    ctx.trace.write("tool-output", { toolCallId: rec.toolCallId, ok: rec.result.ok, output: rec.result.ok ? rec.result.data : rec.result.error, ...(rec.result.count === undefined ? {} : { count: rec.result.count }) });
    const data = rec.result.ok ? rec.result.data ?? "" : "";
    if (!rec.result.ok || !COUNTS.test(data)) { m!.delete(key); return undefined; } // asked again next time
    const row = data.split("\n").filter((l) => l.startsWith("{")).map((l) => { try { return JSON.parse(l); } catch { return null; } }).find(Boolean) as { count?: string; last?: string } | undefined;
    const count = Number(row?.count ?? 0), last = Number(row?.last);
    return { count, last: Number.isFinite(last) && count > 0 ? last : undefined };
  })());
  return m.get(key)!;
}

// Was the sourcetype recording the values in the window? undefined: a lookup could not say. Hosts go first and their
// own span decides: a host the source fell silent on is not seen again through an account on the same event.
async function records(st: string, win: [number, number], e: Entities, ctx: LoopContext): Promise<Status> {
  let unsure = false, never = true, hostSilent = false, silentFrom: number | undefined, until: number | undefined;
  const isHost = (v: string) => e.hosts.has(v.toLowerCase());
  for (const v of [...e.values.filter(isHost), ...e.values.filter((v) => !isHost(v))]) {
    if (hostSilent && !isHost(v)) break;
    const p = await presence(v, ctx, `coverage check: which sources record ${v} at all`, { coverage: v });
    const row = p.rows.find((r) => r.sourcetype.toLowerCase() === st.toLowerCase() && Number(r.count) > 0);
    if (!row) { if (!p.complete) unsure = true; continue; }
    never = false;
    if (isHost(v)) {
      const first = Number(row.first), last = Number(row.last);
      if (!Number.isFinite(first) || !Number.isFinite(last)) { unsure = true; continue; }
      // A span that brackets the window is a recording source, even with nothing on the host in it (a quiet host).
      if (last < win[0]) silentFrom = Math.max(silentFrom ?? 0, last);
      else if (first > win[1]) until = Math.min(until ?? Infinity, first);
      else return { recording: true };
      hostSilent = true;
    } else {
      const s = await sourceSpan(st, win, ctx);
      if (!s) { unsure = true; continue; }
      if (s.last !== undefined && s.last >= win[0]) return { recording: true };
      if (s.last !== undefined) silentFrom = Math.max(silentFrom ?? 0, s.last);
    }
  }
  if (unsure) return undefined;
  return never ? { recording: false, kind: "never-recorded" } : { recording: false, kind: "silent", silentFrom, until };
}

// When the cited searches all came back empty: the gaps among their sources, and the cited searches that still refute
// (they read a source that was recording, or one that could not be checked). undefined when no cited source has a gap.
export async function coverageGap(ctx: LoopContext, toolCallIds: string[], e: Entities): Promise<{ gaps: CoverageGap[]; standing: string[] } | undefined> {
  const t = ctx.tools;
  if (!e.values.length || !toolCallIds.length || !t.outputOf || !t.inputOf || !t.call) return undefined;
  if (!toolCallIds.every((id) => EMPTY.test(t.outputOf!(id) ?? ""))) return undefined;
  const found = new Map<string, CoverageGap>(); // by sourcetype and kind
  const standing: string[] = [];
  for (const id of toolCallIds) {
    const sts = searchedSourcetypes(t.inputOf(id)), win = windowOf(ctx, id);
    let stands = !sts.length;
    for (const st of sts) {
      const s = await records(st, win, e, ctx);
      if (!s || s.recording) { stands = true; continue; }
      const k = `${st}|${s.kind}`, prev = found.get(k);
      const silentFrom = [prev?.silentFrom, s.silentFrom === undefined ? undefined : iso(s.silentFrom)].filter(Boolean).sort().pop();
      found.set(k, { sourcetype: st, entities: e.values, kind: s.kind, ...(silentFrom ? { silentFrom } : {}), ...(prev?.until ? { until: prev.until } : s.until !== undefined ? { until: iso(s.until) } : {}) });
    }
    if (stands) standing.push(id);
  }
  if (!found.size) return undefined;
  const gaps = [...found.values()];
  let p = pending.get(t);
  if (!p) pending.set(t, p = []);
  p.push(...gaps);
  return { gaps, standing };
}

// The gaps found since the last call, for the turn's patch.
export function takeGaps(ctx: LoopContext): CoverageGap[] {
  const p = pending.get(ctx.tools) ?? [];
  pending.delete(ctx.tools);
  return p;
}

// The entity values of graph nodes or edges (an edge: both ends); a node not yet on the graph is passed whole.
export function entitiesOf(g: Graph, ...ids: (string | Pick<GraphNode, "id" | "artifacts">)[]): Entities {
  const nodes = ids.flatMap((id) => { if (typeof id !== "string") return [id]; const e = g.edges[id]; return e ? [g.nodes[e.source], g.nodes[e.target]] : [g.nodes[id]]; });
  const values = [...new Set(nodes.flatMap((n) => (n ? sweepValues(g, n) : [])))];
  const hosts = new Set(nodes.flatMap((n) => n?.artifacts.filter((a) => a.kind === "host").map((a) => a.value.trim().toLowerCase()) ?? []));
  return { values, hosts };
}

// What a gap means, in words, for the model's prompts, the trace and the report.
export function describeGap(x: CoverageGap): string {
  const on = x.entities.slice(0, 4).join(", ");
  if (x.kind === "never-recorded") return `${x.sourcetype} holds no events on ${on}`;
  return `${x.sourcetype} was not recording ${on} in the searched window (${x.silentFrom ? `silent from ${x.silentFrom}` : x.until ? `no events until ${x.until}` : "no events in the window"})`;
}

// One line for the model's next prompts: the sources found not to record an entity.
export function gapNote(g: Graph): string {
  if (!g.gaps?.length) return "";
  return `Coverage gaps (checked by code): ${g.gaps.map(describeGap).join("; ")}. An empty search there says nothing about whether the event happened; do not repeat it.`;
}

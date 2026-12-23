import type { FindingEmulation } from "../services/api";

/** A stored mark, or null when the value is not one (#6773). */
export function emulationOf(raw: unknown): FindingEmulation | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (typeof o.run_id !== "string" || !o.run_id) return null;
  const text = (v: unknown) => (typeof v === "string" ? v : "");
  const step = typeof o.step === "number" ? o.step : text(o.step);
  return {
    run_id: o.run_id,
    step,
    technique: text(o.technique),
    hostname: text(o.hostname) || null,
    marked_at: text(o.marked_at),
  };
}

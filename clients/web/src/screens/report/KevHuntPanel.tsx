import { useEffect, useState } from "react";
import { kevHuntsApi } from "../../services/api";
import type { Schema } from "../../services/apiTypes";
import { useAuth } from "../../contexts/AuthContext";
import { errorText } from "../../shared/errorText";
import { spanText } from "../../shared/duration";
import { NumberInput } from "../../shared/ui";
import { stepUpDetailOf } from "../../services/stepUp";
import { refusalOf } from "../../shared/decisionOffer";
import { reportStamp } from "./stamp";

type Panel = Schema<"KevHuntsPanel">;
type Pairs = Schema<"PanelPairs">;

// A larger whole number does not survive the browser's JSON: it is set through the API.
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/** Why the field would not be saved, or null when the server accepts it. */
function refusal(text: string): string | null {
  const t = text.trim();
  if (t === "") return "Enter a whole number, 0 or more.";
  if (t.startsWith("-"))
    return "A negative number is not accepted. Use 0 or more.";
  if (!/^\d+$/.test(t))
    return "Only a whole number is accepted: digits, no decimal point.";
  if (BigInt(t) > MAX_SAFE)
    return `The console saves up to ${MAX_SAFE}. A larger number is set through the API.`;
  return null;
}

const plural = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;
const money = (n: number) => `$${n.toFixed(2)}`;

function Due({ pairs, waiting }: { pairs: Pairs; waiting?: string | null }) {
  return (
    <>
      <p className="d1-sub">{waiting ? "Due once it runs" : "Due now"}</p>
      <p className="d1-facts">
        CVEs with a served host that no rule covers and no hunt holds, in the
        order the pass offers them. It offers the first only, one hunt per pass,
        and names at most 12 hosts. Place is that order.
      </p>
      {pairs.cves.length > 0 ? (
        <div className="d1-rows">
          {pairs.cves.map((c) => (
            <div className="d1-row" key={c.cve}>
              <p>
                <span className="d1-kev-id">
                  {c.place}. {c.cve}
                </span>{" "}
                {c.listed_by ? `· listed by ${c.listed_by} ` : ""}·{" "}
                {plural(c.host_count, "host", "hosts")}{" "}
                {waiting ? `· waiting: ${waiting}` : "due"}
              </p>
              <details className="d1-facts d1-kev-more">
                <summary>
                  Show{" "}
                  {c.hosts.length === 1
                    ? "the host"
                    : `the ${c.hosts.length} hosts`}
                </summary>
                <ul className="d1-kev-hosts">
                  {c.hosts.map((h) => (
                    <li key={h.host}>
                      <span className="d1-kev-id">{h.host}</span> ·{" "}
                      {h.sources.join(", ")}
                    </li>
                  ))}
                </ul>
                {c.host_count > c.hosts.length && (
                  <p className="d1-facts">
                    {c.host_count - c.hosts.length} more, not named in the hunt.
                  </p>
                )}
              </details>
            </div>
          ))}
        </div>
      ) : (
        <p className="d1-quiet">
          {pairs.none ??
            (pairs.covered === pairs.total
              ? "A rule covers every CVE with a served host."
              : "Nothing is due: each served pair is covered by a hunt or held.")}
        </p>
      )}
      {pairs.more > 0 && (
        <p className="d1-facts">
          {plural(pairs.more, "more CVE", "more CVEs")} behind these.
        </p>
      )}
      {pairs.covered > 0 && (
        <p className="d1-facts">
          {plural(pairs.covered, "CVE is", "CVEs are")} covered by a rule and
          not hunted.
        </p>
      )}
    </>
  );
}

/** The KEV hunts per day setting and what bears on it, beside the KEV card's list. */
export function KevHuntPanel() {
  const { can, refreshUser } = useAuth();
  const canWrite = can("put /api/kev-hunts/per-day");
  const [panel, setPanel] = useState<Panel | null>(null);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const load = () =>
    kevHuntsApi.panel().then(
      ({ data }) => {
        setPanel(data);
        setDraft(data.per_day_text);
      },
      (error: unknown) =>
        setProblem(
          refusalOf(error) === "permission"
            ? "The KEV hunts setting is not shown: your role can’t read it."
            : errorText(error, "The KEV hunts setting could not be read."),
        ),
    );

  useEffect(() => {
    void load();
  }, []);

  if (!panel) {
    return problem ? <p role="alert">{problem}</p> : null;
  }

  const why = refusal(draft);
  const unchanged = draft.trim() === panel.per_day_text;
  const editable = canWrite && BigInt(panel.per_day_text) <= MAX_SAFE;

  const save = async () => {
    if (why) return;
    setSaving(true);
    setProblem(null);
    try {
      await kevHuntsApi.setPerDay(Number(draft.trim()));
      await load();
    } catch (error) {
      // a refusal keeps the typed number and re-reads who this is, so the form goes
      if (refusalOf(error) === "permission") {
        void refreshUser();
        setProblem("Your role can no longer change KEV hunts per day.");
      } else if (!stepUpDetailOf(error))
        setProblem(errorText(error, "The KEV hunts setting was not saved."));
    } finally {
      setSaving(false);
    }
  };

  const { limits, pairs, last_pass: last } = panel;
  return (
    <div className="d1-kev">
      <p className="d1-sub">KEV hunts</p>
      {panel.unavailable ? (
        <p className="d1-facts">KEV hunts: {panel.unavailable}.</p>
      ) : (
        <>
          <p className="d1-facts">
            Each day Vigil may start this many hunts on a known-exploited CVE
            that a served host carries and no rule covers. 0 is off.
          </p>
          {editable ? (
            <form
              className="d1-every"
              onSubmit={(event) => {
                event.preventDefault();
                void save();
              }}
            >
              <label htmlFor="d1-kev-per-day">KEV hunts per day</label>
              <NumberInput
                id="d1-kev-per-day"
                type="text"
                inputMode="numeric"
                value={draft}
                aria-invalid={why !== null}
                aria-describedby="d1-kev-per-day-help"
                onChange={(event) => setDraft(event.target.value)}
              />
              <button
                type="submit"
                className="btn"
                disabled={saving || why !== null || unchanged}
              >
                {saving ? "Saving…" : "Save"}
              </button>
            </form>
          ) : (
            <p>
              KEV hunts per day: {panel.per_day_text}
              {panel.per_day_text === "0" ? " (off)" : ""}
            </p>
          )}
          <p className="d1-facts" id="d1-kev-per-day-help">
            {editable && why && !unchanged
              ? why
              : "A whole number, 0 or more, with no maximum."}
            {!canWrite &&
              " Changing it needs access to change platform settings."}
            {canWrite &&
              !editable &&
              ` The console saves up to ${MAX_SAFE}; this value is set through the API.`}
          </p>
          {problem && <p role="alert">{problem}</p>}
          <p className="d1-facts">
            {panel.set_at
              ? `Set by ${panel.set_by ?? "an unknown user"}, ${reportStamp(panel.set_at)}.`
              : "Never set: off."}{" "}
            {plural(panel.launched_last_day, "hunt", "hunts")} started in the
            last 24 hours.
          </p>
          <p className="d1-facts">
            Each hunt is limited to {limits.iterations} iterations,{" "}
            {money(limits.dollars)} and {spanText(limits.seconds)}, as the
            orchestrator is set.{" "}
            {panel.pricing === "exact"
              ? `Worst case at ${panel.per_day_text} a day: $${panel.worst_case_dollars} (${panel.per_day_text} × ${money(limits.dollars)}).`
              : panel.pricing === "zero"
                ? "Hunts are not billed: the investigation model is priced at $0, so there is no dollar figure."
                : panel.pricing === "unknown"
                  ? "The investigation model's price is unknown, so there is no dollar figure."
                  : "No investigation model is assigned, so there is no dollar figure."}
          </p>
          <p className="d1-facts">
            A hunt waits in the orchestrator's queue and starts only when no
            other scheduled run is in flight. The nightly hunt, the daily
            detection gaps run, the threat-intel hunts and these share that one
            slot, so one of them runs at a time. An alert's own investigation is
            not held by it. A run waiting on an approval holds the slot; a
            paused one does not. The orchestrator's limits on agents at once and
            hourly spend apply too.
          </p>
          {panel.waiting && (
            <p className="d1-facts" role="status">
              <strong>waiting: {panel.waiting}</strong>. No hunt is offered
              until it runs, so the last pass below may be out of date.
            </p>
          )}
          <p className="d1-facts">
            {last
              ? `Last pass ${reportStamp(last.at)}: ${
                  last.offered > 0
                    ? `offered ${plural(last.offered, "hunt", "hunts")}.`
                    : `offered nothing: ${last.block ?? "no reason recorded"}.`
                }`
              : "No pass has run yet."}
          </p>
          {pairs ? (
            <Due pairs={pairs} waiting={panel.waiting} />
          ) : (
            <p className="d1-withheld">
              The CVEs and hosts due now are not included. They need
              findings.read.
            </p>
          )}
        </>
      )}
    </div>
  );
}

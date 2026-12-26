import { Link } from "react-router-dom";
import type { Schema } from "../../services/apiTypes";
import { reportStamp } from "./stamp";

type KevList = Schema<"KevList">;
type Source = Schema<"KevSourceList">;
type Entry = Schema<"KevEntry">;
type Ranked = Schema<"KevRankedHost">;
type Follow = Schema<"KevFollow">;
type Technique = Schema<"KevTechnique">;

function hosts(n: number): string {
  return `${n} ${n === 1 ? "host" : "hosts"}`;
}

const entryId = (source: string, cve: string) => `kev-${source}-${cve}`;

// The link to an entry's host list opens it too: a closed <details> hides its target.
function openEntry(event: React.MouseEvent, id: string) {
  const el = document.getElementById(id);
  if (!el) return;
  event.preventDefault();
  el.querySelector("details")?.setAttribute("open", "");
  el.scrollIntoView({ block: "center" });
}

function TechniqueLine({ t }: { t: Technique }) {
  const d = t.draft;
  return (
    <li>
      <span className="d1-kev-id">{t.technique}</span>
      {t.exploitation ? " (exploitation)" : ""} ·{" "}
      {t.release ?? `${t.covered ? "covered" : "not covered"}: ${t.coverage}`}
      {d && (
        <>
          {" "}
          · draft: {d.link ? <Link to={d.link}>{d.state}</Link> : d.state}
          {d.cve && !t.exploitation ? ` (raised for ${d.cve})` : ""}
        </>
      )}
    </li>
  );
}

type Totals = Schema<"KevFollowTotals">;

function counted(rows: Record<string, number> | undefined): string {
  return Object.entries(rows ?? {})
    .map(([name, n]) => `${name}: ${n}`)
    .join(" · ");
}

/** The counts frozen with the report: numbers only, never a CVE or a host. */
export function KevFollowTotals({
  totals,
  at,
}: {
  totals: Totals;
  at: string;
}) {
  const heading = `Frozen with this report, ${reportStamp(at)}.`;
  if (totals.not_checked)
    return (
      <>
        <p className="d1-print-line">{totals.not_checked}</p>
        <p className="d1-quiet">{heading}</p>
      </>
    );
  const held = counted(totals.not_hunted);
  const drafts = counted(totals.drafts);
  return (
    <>
      <p className="d1-print-line">
        {totals.entries} KEV {totals.entries === 1 ? "entry" : "entries"}{" "}
        detected on a served host.
      </p>
      <p className="d1-print-line">
        Hunts:{" "}
        {totals.hunts_line ?? `${totals.hunted} hunted, ${totals.due} due`}
        {held ? ` · not hunted: ${held}` : ""}
      </p>
      <p className="d1-print-line">
        Drafts by stage: {totals.drafts_line ?? (drafts || "none")}
      </p>
      <p className="d1-quiet">{heading}</p>
    </>
  );
}

/** What became of an entry, read live; the same on each source's row for the CVE. */
function FollowThrough({
  follow,
  hunt,
}: {
  follow: Follow;
  hunt?: string | null;
}) {
  return (
    <>
      {follow.unmapped ? (
        <p className="d1-facts">{follow.unmapped}</p>
      ) : (
        <ul className="d1-kev-hosts">
          {(follow.techniques ?? []).map((t) => (
            <TechniqueLine key={t.technique} t={t} />
          ))}
        </ul>
      )}
      {follow.draft_needs && !follow.unmapped && (
        <p className="d1-facts">
          Draft stage and link: needs {follow.draft_needs}.
        </p>
      )}
      {hunt && <p className="d1-facts">Hunt: {hunt}</p>}
    </>
  );
}

function EntryRow({ entry, source }: { entry: Entry; source?: string }) {
  const count = entry.hosts.length;
  return (
    <div
      className="d1-row"
      id={source ? entryId(source, entry.cve) : undefined}
    >
      <p>
        <span className="d1-kev-id">{entry.cve}</span>
        {entry.listed_by
          ? ` · listed by ${entry.listed_by}${entry.ransomware_use ? ` · ransomware use: ${entry.ransomware_use}` : ""}`
          : entry.ransomware
            ? " · used in ransomware campaigns (Known)"
            : ""}{" "}
        · {hosts(count)}
        {entry.state !== "detected" ? ` · ${entry.state}` : ""}
      </p>
      {entry.follow && (
        <FollowThrough follow={entry.follow} hunt={entry.hunt} />
      )}
      <details className="d1-facts d1-kev-more">
        <summary>
          Show {count === 1 ? "the host" : `the ${count} hosts`}
        </summary>
        <ul className="d1-kev-hosts">
          {entry.hosts.map((host) => (
            <li key={host.host}>
              <span className="d1-kev-id">{host.host}</span> · short name{" "}
              {host.short_name} · {host.source}
              {host.hunt ? ` · hunt: ${host.hunt}` : ""}
              {host.result && (
                <>
                  {" "}
                  · result:{" "}
                  {host.case_link ? (
                    <Link to={host.case_link}>{host.result}</Link>
                  ) : (
                    host.result
                  )}
                </>
              )}
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function days(n: number): string {
  return `${n} ${n === 1 ? "day" : "days"}`;
}

function RankedHost({ host, source }: { host: Ranked; source: Source }) {
  const f = host.findings;
  const read = source.refreshed_at
    ? reportStamp(source.refreshed_at)
    : "its last complete read";
  const since = source.findings_since ? reportStamp(source.findings_since) : "";
  return (
    <div className="d1-row">
      <p>
        <span className="d1-kev-id">{host.host}</span>
        {host.crown_jewel ? ` · crown jewel: ${host.crown_jewel}` : ""}
      </p>
      <ul className="d1-kev-hosts">
        {host.entries.map((entry) => (
          <li key={entry.cve}>
            <a
              className="d1-kev-id"
              href={`#${entryId(source.source, entry.cve)}`}
              onClick={(e) => openEntry(e, entryId(source.source, entry.cve))}
            >
              {entry.cve}
            </a>{" "}
            {entry.listed_by
              ? `· ransomware use: ${entry.ransomware_use} · listed by ${entry.listed_by}`
              : `· ransomware use: ${entry.ransomware ? "Known" : "Unknown"} (CISA, release of ${source.release?.slice(0, 10) ?? ""})`}
          </li>
        ))}
        {(host.other ?? []).map((entry) => (
          <li key={`${entry.cve}-${entry.state}`}>
            <span className="d1-kev-id">{entry.cve}</span> · {entry.state}, not
            ranked{entry.listed_by ? ` · listed by ${entry.listed_by}` : ""}
          </li>
        ))}
      </ul>
      <p className="d1-facts">
        {host.entries.length} KEV{" "}
        {host.entries.length === 1 ? "entry" : "entries"} ({source.label}, read{" "}
        {read}) ·{" "}
        {f.count === 0
          ? `0 findings in the last ${days(source.findings_days ?? 0)}`
          : `${f.count} ${f.count === 1 ? "finding" : "findings"} in the last ${days(source.findings_days ?? 0)}, score ${host.score} (${f.critical} critical, ${f.high} high, ${f.medium} medium, ${f.low} low)`}{" "}
        (Vigil findings, since {since})
      </p>
    </div>
  );
}

function RankedHosts({ source }: { source: Source }) {
  const hosts = source.hosts ?? [];
  return (
    <>
      <p className="d1-sub">Hosts to look at first</p>
      <p className="d1-facts">
        Hosts carrying a detected entry now, in this order: a ransomware-Known
        entry, then the number of entries, then the findings score (critical
        ×10, high ×5, medium ×2, low ×1). A host patched earlier is not covered.
        A declared crown jewel shows beside a host and does not move it. The
        order closes and decides nothing.
      </p>
      {hosts.length > 0 ? (
        <div className="d1-rows">
          {hosts.map((host) => (
            <RankedHost key={host.host} host={host} source={source} />
          ))}
        </div>
      ) : (
        <p className="d1-quiet">No host carries a detected KEV entry.</p>
      )}
      {(source.hosts_more ?? 0) > 0 && (
        <p className="d1-facts">
          {hosts.length > 0 &&
            `${source.hosts_more} more ${source.hosts_more === 1 ? "host" : "hosts"}`}
        </p>
      )}
      {source.not_read && <p className="d1-facts">{source.not_read}</p>}
    </>
  );
}

function SourceList({ source }: { source: Source }) {
  const entries = source.entries ?? [];
  const other = source.other ?? [];
  return (
    <div className="d1-kev">
      <p className="d1-sub">{source.label}</p>
      {source.not_checked ? (
        // The not-checked reason already carries the unverified label.
        <p className="d1-facts">{source.not_checked}</p>
      ) : (
        <>
          {source.unverified && (
            <p className="d1-facts">
              {source.unverified[0].toUpperCase() + source.unverified.slice(1)}.
            </p>
          )}
          <p className="d1-facts">
            Current as of{" "}
            {source.refreshed_at
              ? reportStamp(source.refreshed_at)
              : "its last complete read"}
            . {source.copy_notes}
          </p>
          <p className="d1-facts">
            {hosts(source.covered ?? 0)} covered.{" "}
            {source.uncovered == null
              ? `Hosts not covered by ${source.label}'s sensor: not counted.`
              : `${hosts(source.uncovered)} not covered by ${source.label}'s sensor.`}
          </p>
          <RankedHosts source={source} />
          <p className="d1-facts">
            Frozen with the report: the KEV check's counts, when the read was
            taken and the KEV release. Read live each time you open it: the
            techniques, coverage, drafts and hunts below, and the hosts above.
          </p>
          {source.follow_off && (
            <p className="d1-facts">
              {source.follow_off[0].toUpperCase() + source.follow_off.slice(1)}:
              turn <span className="d1-kev-id">kev.follow_through</span> on to
              see each entry&apos;s techniques, coverage, drafts and hunts.
            </p>
          )}
          {source.follow_not_read && (
            <p className="d1-facts">{source.follow_not_read}.</p>
          )}
          {entries.length > 0 ? (
            <div className="d1-rows">
              {entries.map((entry) => (
                <EntryRow
                  key={entry.cve}
                  entry={entry}
                  source={source.source}
                />
              ))}
            </div>
          ) : (
            <p className="d1-quiet">No KEV entry detected.</p>
          )}
          {other.length > 0 && (
            <>
              <p className="d1-facts">
                Not counted as detected, as {source.label} labels them
                {other.some((e) => e.held)
                  ? " or as a catalog holds them (not confirmed)"
                  : ""}
                :
              </p>
              <div className="d1-rows">
                {other.map((entry) => (
                  <EntryRow key={`${entry.cve}-${entry.state}`} entry={entry} />
                ))}
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}

/** The KEV card's per-entry list and host names, read when viewed. Never on the record. */
export function KevListSection({ list }: { list: KevList | null | undefined }) {
  if (!list) return null;
  if (list.needs) {
    return (
      <p className="d1-withheld">
        The per-entry list and host names are not included. They need{" "}
        {list.needs}.
      </p>
    );
  }
  return (
    <>
      {(list.sources ?? []).map((source) => (
        <SourceList key={source.source} source={source} />
      ))}
    </>
  );
}

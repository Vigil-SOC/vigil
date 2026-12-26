import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "../../contexts/AuthContext";
import { kevApi, type KevPerCatalog } from "../../services/api";
import { readFailure } from "./access";
import { Icon } from "../../shared/icons";

const n = (v: number) => (
  <span className="font-mono">{v.toLocaleString("en-US")}</span>
);
const Line = ({ label, children }: { label: string; children: ReactNode }) => (
  <p className="text-xs text-tx-2 mt-0.5 break-words">
    <span className="text-tx-3">{label}</span> {children}
  </p>
);

/** What each catalog is worth at this site (GET /api/kev/per-catalog): counts only, read when shown.
 * ``reload`` changes when the card's catalogs or This site's list change, so the counts follow. */
export default function KevWorth({ reload }: { reload: unknown }) {
  const { can } = useAuth();
  const canRead = can("get /api/kev/per-catalog");
  const [data, setData] = useState<KevPerCatalog | null>(null);
  const [failed, setFailed] = useState<{
    text: string;
    refused: boolean;
  } | null>(null);

  useEffect(() => {
    if (!canRead) return;
    setFailed(null);
    kevApi
      .perCatalog()
      .then((res) => setData(res.data))
      .catch((e) =>
        setFailed(
          readFailure(
            e,
            "Your role can’t read what each catalog is worth.",
            "Could not count what each catalog is worth.",
          ),
        ),
      );
  }, [canRead, reload]);

  if (!canRead) return null;
  return (
    <div className="mt-5">
      <h4 className="text-sm font-semibold text-tx mb-1">
        What each catalog is worth here
      </h4>
      <p className="text-xs text-tx-3 mb-2">
        Counted when shown, never stored: no CVE or host. A hunt or rule counts
        under the catalogs that listed its CVE when it was made, so a removed
        catalog keeps its past ones.
      </p>
      {failed?.refused && <p className="text-xs text-tx-3">{failed.text}</p>}
      {failed && !failed.refused && (
        <div className="settings-banner err mb-2" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed.text}</span>
        </div>
      )}
      {!data && !failed && <p className="text-sm text-tx-3">Loading…</p>}
      {data?.catalogs.map((c) => (
        <div key={c.name} className="kev-cat">
          <div className="kev-cat-head">
            <span className="text-sm font-semibold text-tx [overflow-wrap:anywhere]">
              {c.name}
            </span>
            {!c.current && <span className="chip">Removed</span>}
          </div>
          <Line label="Entries">
            {n(c.entries)} · found on a host {n(c.on_hosts)}
          </Line>
          <Line label="Hunts">
            {c.hunts ? (
              <>
                proven {n(c.hunts.proven)} · disproven {n(c.hunts.disproven)} ·
                handed off {n(c.hunts.handed_off)} · inconclusive{" "}
                {n(c.hunts.inconclusive)}
              </>
            ) : (
              data.hunts_line
            )}
          </Line>
          <Line label="Rules">
            {c.rules ? (
              <>
                drafted {n(c.rules.drafted)} · live {n(c.rules.live)}
              </>
            ) : (
              data.rules_line
            )}
          </Line>
          {c.site && (
            <Line label="Changes">
              added by people {n(c.site.adds_by_people)} · added by runs{" "}
              {n(c.site.adds_by_agents)} · removals by a person{" "}
              {n(c.site.removals)}
            </Line>
          )}
        </div>
      ))}
    </div>
  );
}

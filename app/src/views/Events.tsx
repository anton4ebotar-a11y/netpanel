import { useState } from "react";
import type { Ctx } from "../App";
import { usePoll, useNow } from "../hooks";
import { Seg, Skeleton } from "../ui";
import { fmtAgo, fmtDateTime } from "../util";

const KINDS: [string, string][] = [["", "Все"], ["route", "Домены"], ["dns", "DNS"], ["zapret", "Zapret"], ["mode", "Режим"], ["device", "Устройства"], ["apply", "Применение"]];

export default function Events({ api }: Ctx) {
  const [kind, setKind] = useState("");
  const [ev, err] = usePoll(() => api.events(150, kind), 6000, [api, kind]);
  const now = useNow(5000);
  return (
    <>
      <div className="top"><h1>События</h1><div className="spacer" /><Seg value={kind} options={KINDS} onChange={setKind} /></div>
      <div className="card"><div className="rows">
        {ev?.map((e) => (
          <div key={e.id} className="row r-ev"><span className="mono faint">{fmtDateTime(e.ts)}</span><span><span className="tag">{e.kind}</span></span>
            <span title={fmtAgo(now, e.ts)}>{e.text}</span></div>
        ))}
        {ev && ev.length === 0 && <div className="dim" style={{ padding: 16 }}>Пока пусто</div>}
        {!ev && (err ? <div className="dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={160} />)}
      </div></div>
    </>
  );
}

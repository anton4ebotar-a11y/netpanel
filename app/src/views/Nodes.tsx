import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { Skeleton } from "../ui";

export default function Nodes({ api, toast }: Ctx) {
  const [nodes, err, reload] = usePoll(() => api.nodes(), 5000, [api]);
  const pick = async (g: string, n: string) => { try { await api.select(g, n); toast(`${g} → ${n}`); reload(); } catch (e) { toast(String((e as Error).message), true); } };
  return (
    <>
      <div className="top"><h1>VPN-узлы</h1></div>
      <div className="card"><div className="rows">
        <div className="row head r-node"><span /><span>Имя</span><span>Протокол</span><span>Сервер</span><span className="right">Пинг</span><span /></div>
        {nodes?.map((n) => (
          <div key={n.name} className="row r-node">
            <span className={`dot ${n.alive ? "ok" : "bad"}`} />
            <span className="ell mono">{n.name}</span><span className="dim">{n.protocol}</span><span className="dim ell mono">{n.server}</span>
            <span className="right mono">{n.latency_ms ? `${n.latency_ms} мс` : "—"}</span>
            <span className="right">{n.selected ? <span className="tag manual">активен</span> : <button className="btn sm" disabled={!n.alive} onClick={() => pick(n.group, n.name)}>Выбрать</button>}</span>
          </div>
        ))}
        {!nodes && (err ? <div className="dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={140} />)}
      </div></div>
    </>
  );
}

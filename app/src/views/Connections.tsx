import { useEffect, useRef, useState } from "react";
import type { Ctx } from "../App";
import type { Conn } from "../types";
import { fmtBytes } from "../util";

export default function Connections({ api }: Ctx) {
  const [rows, setRows] = useState<Conn[]>([]);
  const [live, setLive] = useState(false);
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;
  useEffect(() => api.connections((c) => { if (!pausedRef.current) setRows(c); }, setLive), [api]);
  const sorted = [...rows].sort((a, b) => b.down - a.down);
  return (
    <>
      <div className="top"><h1>Соединения</h1><span className="dim"><span className={`dot ${live ? "ok" : "bad"}`} /> {live ? "в реальном времени" : "переподключение…"}</span>
        <div className="spacer" /><button className="btn" onClick={() => setPaused(!paused)}>{paused ? "Продолжить" : "Пауза"}</button></div>
      <div className="card"><div className="rows">
        <div className="row head r-conn"><span>Хост</span><span>Устройство</span><span>Правило</span><span>Цепочка</span><span className="right">Вверх</span><span className="right">Вниз</span></div>
        {sorted.map((c) => (
          <div key={c.id} className="row r-conn">
            <span className="ell mono">{c.host}</span><span className="dim ell">{c.client}</span><span className="dim ell">{c.rule}</span><span className="dim ell">{c.chain}</span>
            <span className="right mono dim">{fmtBytes(c.up)}</span><span className="right mono">{fmtBytes(c.down)}</span>
          </div>
        ))}
        {sorted.length === 0 && <div className="dim" style={{ padding: 16 }}>Нет активных соединений</div>}
      </div></div>
    </>
  );
}

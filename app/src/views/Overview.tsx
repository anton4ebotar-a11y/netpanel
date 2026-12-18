import { useEffect, useState } from "react";
import type { Ctx } from "../App";
import { usePoll, useNow, useTween } from "../hooks";
import { Area, Gauge } from "../charts";
import { Icon, Skeleton, Spinner } from "../ui";
import { fmtAgo, fmtBytes, fmtDur, fmtRate, fmtTime, MODE_RU } from "../util";
import type { Mode } from "../types";
import ServicesCard from "./ServicesCard";

const COLORS: Record<Mode, string> = { direct: "var(--direct)", zapret: "var(--zapret)", vpn: "var(--vpn)", block: "var(--block)" };
const DURATIONS: [string, number | null][] = [["15 мин", 15], ["1 час", 60], ["4 часа", 240], ["Пока не верну", null]];

export default function Overview(ctx: Ctx) {
  const { api, toast, go, reloadMode, mode } = ctx;
  const [sys] = usePoll(() => api.system(), 2000, [api]);
  const [o, , reloadO] = usePoll(() => api.overview(), 6000, [api]);
  const [ev] = usePoll(() => api.events(5), 8000, [api]);
  const [busy, setBusy] = useState(false);
  const now = useNow();
  const [left, setLeft] = useState<number | null>(null);
  useEffect(() => { const m = mode ?? o?.mode; setLeft(m?.remaining_s ?? null); }, [mode?.remaining_s, mode?.mode, o?.mode.remaining_s, o?.mode.mode]);
  useEffect(() => { if (left === null) return; const t = setInterval(() => setLeft((x) => (x === null ? x : Math.max(0, x - 1))), 1000); return () => clearInterval(t); }, [left === null]);
  useEffect(() => { if (left === 0) reloadO(); }, [left, reloadO]);

  const setMode = async (mode: "smart" | "direct", min: number | null) => {
    setBusy(true);
    try { await api.setMode(mode, min); reloadO(); reloadMode(); toast(mode === "direct" ? "Чистая сеть включена — обход отключён" : "Умный режим включён"); }
    catch (e) { toast(String((e as Error).message), true); } finally { setBusy(false); }
  };
  const apply = async () => {
    setBusy(true);
    try { const r = await api.apply(); { toast(`Применено: ${r.written.length} файлов`); if (r.note) toast(r.note, true); } } catch (e) { toast(String((e as Error).message), true); } finally { setBusy(false); }
  };

  const rx = useTween(sys?.rx_bps ?? 0), tx = useTween(sys?.tx_bps ?? 0);
  if (!sys || !o) return <><div className="top"><h1>Обзор</h1></div><div className="grid g4"><Skeleton /><Skeleton /><Skeleton /><Skeleton /></div></>;

  const direct = (mode ?? o.mode).mode === "direct";
  const total = Math.max(o.routes_total, 1);
  const h = sys.history;
  const tc = sys.temp_c ?? 0;
  const tcol = tc > 70 ? "var(--bad)" : tc > 60 ? "var(--warn)" : "var(--accent)";
  const ramPct = (sys.ram.used / sys.ram.total) * 100;
  return (
    <>
      <div className="top"><h1>Обзор</h1><div className="spacer" />
        <button className="btn pri" onClick={apply} disabled={busy}>{busy ? <Spinner /> : <Icon n="check" s={16} />}Применить правила</button></div>

      <div className="card hero" style={{ ["--hc" as string]: direct ? "var(--warn)" : "var(--accent)" }}>
        <div className="hero-ic"><Icon n={direct ? "clean" : "smart"} s={26} /></div>
        <div style={{ flex: "1 1 240px" }}>
          <div className="big">{direct ? "Чистая сеть" : "Умный режим"}</div>
          <div className="sub">{direct
            ? <>Обход отключён: весь трафик идёт напрямую{left !== null ? <> · вернётся через <b className="mono">{fmtDur(left)}</b></> : " · пока вы не вернёте вручную"}</>
            : "Каждый домен идёт своим маршрутом: напрямую, через zapret или VPN"}</div>
        </div>
        {direct
          ? <button className="btn pri" disabled={busy} onClick={() => setMode("smart", null)}>Вернуть умный режим</button>
          : <div className="flex wrap"><span className="dim">Проверка без обхода:</span>
              {DURATIONS.map(([l, m]) => <button key={l} className="btn sm" disabled={busy} onClick={() => setMode("direct", m)}>{l}</button>)}</div>}
      </div>

      <ServicesCard {...ctx} />

      <div className="grid g4 mt">
        <div className="card lift"><h2>Интернет</h2><div className="big">{sys.wan.up ? "Онлайн" : "Нет связи"}</div>
          <div className="sub mono">{sys.wan.proto.toUpperCase()} · {sys.wan.ip}</div><div className="sub">MTU {sys.wan.mtu} · канал {sys.wan.link_mbps} Мбит/с</div></div>
        <div className="card lift"><h2>Скачивание</h2><div className="big mono" style={{ color: "var(--accent)" }}>{fmtRate(rx)}</div>
          <div className="meter mt"><i style={{ width: `${Math.min(100, (sys.rx_bps / (sys.wan.link_mbps * 1e6)) * 100)}%` }} /></div></div>
        <div className="card lift"><h2>Отдача</h2><div className="big mono" style={{ color: "var(--accent2)" }}>{fmtRate(tx)}</div>
          <div className="meter mt"><i style={{ width: `${Math.min(100, (sys.tx_bps / (sys.wan.link_mbps * 1e6)) * 100)}%`, background: "var(--accent2)" }} /></div></div>
        <div className="card lift"><h2>Аптайм</h2><div className="big">{fmtDur(sys.uptime_s)}</div><div className="sub">DNS-ошибок: <b style={{ color: o.dns_errors ? "var(--warn)" : "var(--ok)" }}>{o.dns_errors}</b> из {o.dns_total}</div></div>
      </div>

      <div className="card mt">
        <h2>Трафик канала <span className="legend" style={{ marginLeft: "auto", textTransform: "none", letterSpacing: 0 }}>
          <span><i style={{ background: "var(--accent)" }} />вход</span><span><i style={{ background: "var(--accent2)" }} />выход</span></span></h2>
        <Area height={170} fmt={fmtRate} series={[{ name: "вход", data: h.rx, color: "#5eead4" }, { name: "выход", data: h.tx, color: "#a78bfa" }]} />
      </div>

      <div className="grid g4 mt">
        <div className="card lift"><Gauge value={sys.cpu.total} label="CPU" text={(v) => `${Math.round(v)}%`} sub={`load ${sys.cpu.load[0]}`} />
          <Area mini height={46} max={100} series={[{ name: "CPU %", data: h.cpu, color: "#5eead4" }]} fmt={(v) => `${v}%`} /></div>
        <div className="card lift"><Gauge value={ramPct} label="ОЗУ" color="var(--accent2)" text={(v) => `${Math.round(v)}%`} sub={`${fmtBytes(sys.ram.used)} / ${fmtBytes(sys.ram.total)}`} />
          <Area mini height={46} max={100} series={[{ name: "ОЗУ %", data: h.ram, color: "#a78bfa" }]} fmt={(v) => `${v}%`} /></div>
        <div className="card lift"><Gauge value={tc} max={90} label="Темп." color={tcol} text={(v) => (sys.temp_c == null ? "—" : `${v.toFixed(0)}°`)} sub={sys.temp_c == null ? "нет датчика" : tc > 70 ? "горячо" : tc > 60 ? "тепло" : "норма"} />
          <Area mini height={46} max={90} series={[{ name: "°C", data: h.temp, color: tcol.startsWith("var") ? "#fbbf24" : tcol }]} fmt={(v) => `${v}°C`} /></div>
        <div className="card lift"><h2>Ядра CPU</h2>
          {sys.cpu.cores.map((c, i) => <div key={i} style={{ marginBottom: 10 }}><div className="flex sub"><span>ядро {i + 1}</span><span className="spacer" /><span className="mono">{c}%</span></div>
            <div className="meter"><i style={{ width: `${c}%` }} /></div></div>)}
          <div className="sub">Диск: {fmtBytes(sys.disk.used)} из {fmtBytes(sys.disk.total)}</div>
          <div className="meter" style={{ marginTop: 4 }}><i style={{ width: `${(sys.disk.used / sys.disk.total) * 100}%`, background: "var(--accent2)" }} /></div></div>
      </div>

      <div className="grid g2 mt">
        <div className="card"><h2>Как идёт трафик · {o.routes_total} доменов, вручную {o.manual}</h2>
          <div className="bar">{(Object.keys(o.by_mode) as Mode[]).map((m) => <i key={m} style={{ width: `${(o.by_mode[m] / total) * 100}%`, background: COLORS[m] }} />)}</div>
          <div className="flex wrap" style={{ marginTop: 12, gap: 16 }}>{(Object.keys(o.by_mode) as Mode[]).map((m) =>
            <span key={m} className="dim"><span className={`chip ${m}`}>{MODE_RU[m]}</span> <span className="mono">{o.by_mode[m]}</span></span>)}</div>
          <div className="sub" style={{ marginTop: 12 }}>VPN-узлов живых: <b>{o.nodes_alive}/{o.nodes_total}</b></div></div>
        <div className="card"><h2>Последние события <button className="btn sm" style={{ marginLeft: "auto" }} onClick={() => go("events")}>Все</button></h2>
          <div className="rows">{ev?.map((e) => <div key={e.id} className="row" style={{ gridTemplateColumns: "70px 1fr" }}>
            <span className="mono faint">{fmtTime(e.ts)}</span><span className="ell" title={fmtAgo(now, e.ts)}>{e.text}</span></div>)}</div></div>
      </div>
    </>
  );
}

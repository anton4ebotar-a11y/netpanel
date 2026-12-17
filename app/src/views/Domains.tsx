import { useEffect, useState } from "react";
import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { RouteChip } from "../Chip";
import type { AutotuneResult, Mode, Policy, Route } from "../types";
import { Seg } from "../ui";
import { MODE_RU } from "../util";

export default function Domains({ api, opts, toast }: Ctx) {
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  const [mode, setMode] = useState("");
  const [edit, setEdit] = useState<Route | null>(null);
  const [adding, setAdding] = useState(false);
  useEffect(() => { const t = setTimeout(() => setDq(q), 200); return () => clearTimeout(t); }, [q]);
  const [rows, err, reload] = usePoll(() => api.routes(dq.trim(), mode), 8000, [api, dq, mode]);

  return (
    <>
      <div className="top">
        <h1>Домены</h1><div className="spacer" />
        <button className="btn pri" onClick={() => setAdding(true)}>+ Добавить</button>
      </div>
      <div className="top" style={{ marginTop: -8 }}>
        <input className="in" style={{ flex: "1 1 220px" }} placeholder="Поиск по домену…" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="seg">
          {["", "direct", "zapret", "vpn", "block"].map((m) => (
            <button key={m} className={mode === m ? "on" : ""} onClick={() => setMode(m)}>{m ? MODE_RU[m] : "Все"}</button>
          ))}
        </div>
      </div>
      <div className="card">
        <div className="rows">
          <div className="row head r-dom"><span>Домен</span><span>Маршрут</span><span>DNS</span><span>Проверка</span><span className="right">Источник</span></div>
          {rows?.map((r) => (
            <div key={r.domain} className="row click r-dom" onClick={() => setEdit(r)}>
              <span className="ell mono">{r.domain}</span>
              <span><RouteChip r={r} /></span>
              <span className="dim ell">{r.dns ?? "по умолчанию"}</span>
              <span>{r.probe ? <><span className={`dot ${r.probe.ok ? "ok" : "bad"}`} /> <span className="mono dim">{r.probe.ok ? `${r.probe.ms} мс${r.probe.method === "tls+32k" ? " · 32 КБ ✓" : ""}` : (r.probe.detail || "не открывается")}</span></> : <span className="faint">—</span>}</span>
              <span className="right"><span className={`tag ${r.source}`}>{r.source === "manual" ? "вручную" : "авто"}</span></span>
            </div>
          ))}
          {rows && rows.length === 0 && <div className="dim" style={{ padding: 16 }}>Ничего не найдено</div>}
          {!rows && <div className="dim" style={{ padding: 16 }}>{err ?? "Загрузка…"}</div>}
        </div>
      </div>
      {(edit || adding) && opts && (
        <Editor api={api} opts={opts} route={edit} onClose={() => { setEdit(null); setAdding(false); }}
          onDone={(m) => { toast(m); setEdit(null); setAdding(false); reload(); }} onErr={(m) => toast(m, true)} />
      )}
    </>
  );
}

function Editor({ api, opts, route, onClose, onDone, onErr }: {
  api: Ctx["api"]; opts: NonNullable<Ctx["opts"]>; route: Route | null;
  onClose: () => void; onDone: (m: string) => void; onErr: (m: string) => void;
}) {
  const [domain, setDomain] = useState(route?.domain ?? "");
  const [mode, setMode] = useState<Mode>(route?.mode ?? "direct");
  const [target, setTarget] = useState<string | null>(route?.target ?? null);
  const [dns, setDns] = useState<string | null>(route?.dns ?? null);
  const [note, setNote] = useState(route?.note ?? "");
  const [policy, setPolicy] = useState<Policy>(route?.policy ?? "soft");
  const choices = mode === "zapret" ? opts.zapret_profiles : mode === "vpn" ? [...opts.vpn_groups, ...(opts.vpn_nodes ?? []).map((n) => `node:${n.id}`)] : [];
  const choiceLabel = (c: string) => c.startsWith("node:") ? `узел: ${opts.vpn_nodes?.find((n) => n.id === c.slice(5))?.name ?? c}` : c === "auto" ? "auto (все узлы, самый быстрый)" : c;
  const tgt = choices.includes(target ?? "") ? target : choices[0] ?? null;

  const save = async () => {
    try { await api.putRoute(domain.trim().toLowerCase(), { mode, target: tgt, dns, note, policy }); onDone("Сохранено — нажмите «Применить правила» на обзоре"); }
    catch (e) { onErr(String((e as Error).message)); }
  };
  const del = async () => { try { await api.delRoute(domain); onDone("Правило удалено"); } catch (e) { onErr(String((e as Error).message)); } };
  const probe = async () => { try { const r = await api.probe(domain); onDone(r.probe?.ok ? `Открывается, ${r.probe.ms} мс${r.probe.method === "tls+32k" ? ", 32 КБ скачано" : r.probe.detail ? ` (${r.probe.detail})` : ""}` : `Не открывается: ${r.probe?.detail || "нет ответа"}`); } catch (e) { onErr(String((e as Error).message)); } };

  const [tune, setTune] = useState<AutotuneResult | null>(null);
  const [tuning, setTuning] = useState(false);
  const autotune = async () => {
    setTuning(true); setTune(null);
    try { const r = await api.autotune(domain.trim().toLowerCase()); setTune(r); onDone(r.message); }
    catch (e) { onErr(String((e as Error).message)); }
    finally { setTuning(false); }
  };

  return (
    <div className="drawer-bg" onClick={onClose}>
      <div className="drawer" onClick={(e) => e.stopPropagation()}>
        <h1 style={{ fontSize: 18 }}>{route ? "Маршрут домена" : "Новое правило"}</h1>
        <div className="field"><label>Домен (включая поддомены)</label>
          <input className="in mono" value={domain} disabled={!!route} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" /></div>
        <div className="field"><label>Как отправлять трафик</label>
          <div className="seg">{opts.modes.map((m) => <button key={m} className={mode === m ? "on" : ""} onClick={() => setMode(m)}>{MODE_RU[m]}</button>)}</div></div>
        {choices.length > 0 && (
          <div className="field"><label>{mode === "zapret" ? "Профиль zapret" : "Группа VPN"}</label>
            <select className="in" value={tgt ?? ""} onChange={(e) => setTarget(e.target.value)}>{choices.map((c) => <option key={c} value={c}>{mode === "vpn" ? choiceLabel(c) : c}</option>)}</select></div>
        )}
        {mode === "vpn" && choices.length > 0 && (
          <div className="field"><label>Привязка к VPN</label>
            <Seg value={policy} options={[["soft", "Мягкая"], ["strict", "Строгая"]]} onChange={setPolicy} />
            <div className="dim" style={{ marginTop: 4 }}>{policy === "strict" ? "Только узлы выбранного пула. Если они недоступны — соединение блокируется, в другой VPN и напрямую не уходит." : "Сначала узлы выбранного пула; если они недоступны — любой другой рабочий VPN."}</div></div>
        )}
        <div className="field"><label>DNS-сервер для домена</label>
          <select className="in" value={dns ?? ""} onChange={(e) => setDns(e.target.value || null)}>
            <option value="">по умолчанию</option>{opts.dns_upstreams.map((c) => <option key={c}>{c}</option>)}</select></div>
        <div className="field"><label>Заметка</label><input className="in" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} /></div>
        {route?.probe && <div className="dim">Последняя проверка: {route.probe.ok ? `ок, ${route.probe.ms} мс${route.probe.detail ? ` · ${route.probe.detail}` : route.probe.method === "tls+32k" ? " · 32 КБ скачано" : ""}` : (route.probe.detail || "не открывается")}</div>}
        {tune && (
          <div className="dim" style={{ marginTop: 8 }}>
            {tune.trace.map((x, i) => <div key={i}>{x.ok ? "✓" : "✗"} {x.strategy === "direct" ? "без обхода" : x.strategy}{x.ok ? ` — ${x.ms} мс${x.kb ? `, ${x.kb} КБ` : ""}` : ` — ${x.detail || "не открылось"}`}</div>)}
          </div>
        )}
        <div className="spacer" />
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn pri" onClick={save} disabled={!domain}>Сохранить</button>
          <button className="btn" onClick={autotune} disabled={!domain || tuning} title="Перебирает способы обхода и проверяет, что сайт реально грузится (до 32 КБ)">{tuning ? "Подбираю…" : "Подобрать автоматически"}</button>
          {route && <button className="btn" onClick={probe}>Проверить</button>}
          {route && <button className="btn danger" onClick={del}>Удалить</button>}
          <button className="btn" onClick={onClose}>Закрыть</button>
        </div>
      </div>
    </div>
  );
}

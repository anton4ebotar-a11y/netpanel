import { useMemo, useRef, useState } from "react";
import type { Ctx } from "../App";
import { usePoll, useNow } from "../hooks";
import { Icon, Skeleton, Spinner } from "../ui";
import { fmtDur } from "../util";
import type { SelfCheckItem } from "../types";

const DURATIONS: [string, number | null][] = [["Постоянно", null], ["15 минут", 15], ["1 час", 60], ["6 часов", 360], ["24 часа", 1440]];
const AUTO = "__auto__";
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

function parseDomains(text: string): string[] {
  const out = new Set<string>();
  for (const raw of text.split(/[\s,;]+/)) {
    let d = raw.trim().toLowerCase();
    if (!d) continue;
    d = d.replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
    if (DOMAIN_RE.test(d)) out.add(d);
  }
  return [...out];
}

export default function Zapret({ api, opts, toast }: Ctx) {
  const [z, err, reload] = usePoll(() => api.zapret(), 5000, [api]);
  const [routes, , reloadRoutes] = usePoll(() => api.routes("", "zapret"), 5000, [api]);
  const [busy, setBusy] = useState("");
  const [checks, setChecks] = useState<SelfCheckItem[] | null>(null);
  const [text, setText] = useState("");
  const [strategy, setStrategy] = useState(AUTO);
  const [dur, setDur] = useState<number | null>(60);
  const [filter, setFilter] = useState("");
  const [log, setLog] = useState<string[]>([]);
  const [working, setWorking] = useState<string | null>(null);
  const prev = useRef<{ t: number; n: number } | null>(null);
  const now = useNow();
  const all = useMemo(() => routes ?? [], [routes]);
  const shown = all.filter((r) => r.domain.includes(filter.trim().toLowerCase()));
  const temp = all.filter((r) => r.expires_at).length;
  const profiles = opts?.zapret_profiles ?? [];

  const [calls, , reloadCalls] = usePoll(() => api.calls(), 8000, [api]);
  const [callSel, setCallSel] = useState<string | null>(null);
  const refresh = () => { reload(); reloadRoutes(); reloadCalls(); };
  const guard = async (k: string, f: () => Promise<void>) => {
    setBusy(k);
    try { await f(); } catch (e) { toast(String((e as Error).message), true); } finally { setBusy(""); refresh(); }
  };

  let pps: number | null = null;
  if (z?.queue_packets != null) {
    const p = prev.current;
    if (p && now > p.t && z.queue_packets >= p.n) pps = Math.round((z.queue_packets - p.n) / (now - p.t));
    if (!p || now - p.t >= 5) prev.current = { t: now, n: z.queue_packets };
  }

  const add = () => guard("add", async () => {
    const list = parseDomains(text);
    if (!list.length) { toast("Не нашёл ни одного домена. Пример: youtube.com discord.com", true); return; }
    setLog([]);
    for (const d of list) {
      setWorking(d);
      if (strategy === AUTO) {
        const r = await api.autotune(d, dur);
        setLog((l) => [...l, `${r.ok ? "✓" : "✗"} ${d}: ${r.message}`]);
      } else {
        await api.putRoute(d, { mode: "zapret", target: strategy, dns: null, note: "", minutes: dur });
        await api.apply();
        const pr = await api.probe(d);
        setLog((l) => [...l, `${pr.probe?.ok ? "✓" : "✗"} ${d}: ${strategy} — ${pr.probe?.ok ? `открывается, ${pr.probe.ms} мс` : pr.probe?.detail || "не открывается"}`]);
      }
    }
    setWorking(null);
    setText("");
  });

  const rowAct = (d: string, f: () => Promise<unknown>, ok?: string) => guard(d, async () => { await f(); if (ok) toast(ok); });
  const removeMany = (ds: string[]) => guard("rm", async () => { for (const d of ds) await api.delRoute(d); await api.apply(); toast(`Убрано доменов: ${ds.length}`); });

  if (!z) return <><div className="top"><h1>Zapret</h1></div>{err ? <div className="dim">{err}</div> : <Skeleton h={160} />}</>;
  if (!z.installed) return (
    <>
      <div className="top"><h1>Zapret</h1></div>
      <div className="card flex wrap"><Icon n="zapret" s={22} /><div style={{ flex: 1 }}><b>Zapret ещё не установлен на роутере</b>
        <div className="sub">На мини-ПК выполните: <span className="mono">sudo sh /opt/netpanel/current/deploy/install-zapret2.sh</span></div></div></div>
    </>
  );
  return (
    <>
      <div className="top"><h1>Zapret</h1><div className="spacer" />
        <button className="btn" disabled={!!busy} onClick={() => guard("check", async () => { setChecks((await api.zapretSelfcheck()).checks); })}>
          {busy === "check" ? <Spinner /> : <Icon n="refresh" s={16} />}Самопроверка</button>
        <button className="btn" disabled={!!busy} onClick={() => guard("restart", async () => { await api.zapretRestart(); toast("Служба перезапущена"); })}>
          {busy === "restart" ? <Spinner /> : <Icon n="refresh" s={16} />}Перезапустить</button></div>

      <div className="grid g4">
        <div className="card lift"><h2>Служба</h2><div className="big flex"><span className={`dot ${z.running ? "ok" : "bad"}`} />{z.running ? "Работает" : "Остановлена"}</div>
          <div className="sub">{z.running ? (z.since ? `работает ${fmtDur(now - z.since)}` : "запущена") : "nfqws2 не запущен"} · очередь {z.nfqws_queue}</div></div>
        <div className="card lift"><h2>Трафик через nfqws2</h2><div className="big mono">{z.queue_packets != null ? z.queue_packets.toLocaleString("ru-RU") : "—"}</div>
          <div className="sub">{pps != null ? `${pps} пакетов/с сейчас` : "пакетов всего (растёт, когда zapret видит трафик)"}</div></div>
        <div className="card lift"><h2>Домены в обходе</h2><div className="big">{all.length}</div><div className="sub">временных: {temp}</div></div>
        <div className="card lift"><h2>Версия</h2><div className="big" style={{ fontSize: 18 }}>{z.version ?? "—"}</div><div className="sub">стратегий: {z.profiles.length}</div></div>
      </div>

      {routes && all.length === 0 && (
        <div className="card mt warn" style={{ padding: 14 }}>
          <b>Сейчас через zapret не идёт ни один домен</b> — поэтому он ничего не делает. Zapret обрабатывает только домены из списка ниже: добавьте сайт, который у вас не открывается.
        </div>
      )}

      {checks && (
        <div className="card mt" style={{ padding: 14 }}>
          <div className="flex"><b>Самопроверка</b><span className="spacer" /><button className="btn sm" onClick={() => setChecks(null)}>Скрыть</button></div>
          {checks.map((c, i) => (
            <div key={i} className="flex" style={{ marginTop: 8, alignItems: "flex-start", gap: 10 }}>
              <span className={`dot ${c.ok === true ? "ok" : c.ok === false ? "bad" : "warn"}`} style={{ marginTop: 6 }} />
              <div><b>{c.title}</b><div className="sub">{c.detail}</div></div>
            </div>
          ))}
        </div>
      )}

      <h2 style={{ marginTop: 26 }}>Звонки (Telegram, WhatsApp, Discord)</h2>
      <div className="card" style={{ padding: 14 }}>
        <div className="flex wrap" style={{ gap: 10 }}>
          <span className={`dot ${calls?.active ? "ok" : "bad"}`} /><b>{calls?.active ? `включено: ${calls.active}` : "выключено"}</b><div className="spacer" />
          <select className="in" value={callSel ?? calls?.active ?? calls?.catalog[0]?.id ?? ""} onChange={(e) => setCallSel(e.target.value)} disabled={!calls}>
            {calls?.catalog.map((c) => <option key={c.id} value={c.id}>{c.id}: {c.title}</option>)}
          </select>
          <button className="btn pri" disabled={!!busy || !calls} onClick={() => guard("calls", async () => {
            const id = callSel ?? calls?.active ?? calls?.catalog[0]?.id ?? null; await api.setCalls(id); toast(`Звонки: ${id}. Позвоните и проверьте`); setCallSel(null);
          })}>{busy === "calls" ? <Spinner /> : calls?.active ? "Применить" : "Включить"}</button>
          {calls?.active && <button className="btn" disabled={!!busy} onClick={() => guard("calls", async () => { await api.setCalls(null); toast("Звонки через zapret выключены"); setCallSel(null); })}>Выключить</button>}
        </div>
        <div className="sub" style={{ marginTop: 8 }}>Звонки идут по UDP и не привязаны к домену, поэтому для них отдельный профиль: zapret подделывает пакеты STUN (начало звонка) на любом UDP-порту.
          Применение перезапускает zapret на пару секунд. Попробуйте стратегии по очереди: после каждой совершите тестовый звонок в Telegram. Если ни одна не помогла, значит ваш провайдер блокирует иначе, и остаётся VPN.
          Если после включения что-то перестало работать, нажмите «Выключить».</div>
      </div>

      <h2 style={{ marginTop: 26 }}>Домены через zapret</h2>
      <div className="card" style={{ padding: 14 }}>
        <div className="sub" style={{ marginBottom: 8 }}>Добавьте один или несколько сайтов (через пробел, запятую или с новой строки; можно вставлять ссылки). Только они пойдут через zapret — остальное идёт как обычно.</div>
        <textarea className="in" value={text} onChange={(e) => setText(e.target.value)} placeholder={"youtube.com\ndiscord.com"} style={{ minHeight: 64 }} />
        <div className="flex wrap" style={{ marginTop: 10, gap: 8 }}>
          <select className="in" value={strategy} onChange={(e) => setStrategy(e.target.value)}>
            <option value={AUTO}>Подобрать стратегию автоматически</option>
            {profiles.map((p) => <option key={p} value={p}>Стратегия {p}</option>)}
          </select>
          <select className="in" value={dur ?? ""} onChange={(e) => setDur(e.target.value ? Number(e.target.value) : null)}>
            {DURATIONS.map(([l, v]) => <option key={l} value={v ?? ""}>{l}</option>)}
          </select>
          <span className="spacer" />
          <button className="btn pri" disabled={!!busy || !text.trim()} onClick={add}>{busy === "add" ? <><Spinner />{working ? ` ${working}…` : ""}</> : "Добавить"}</button>
        </div>
        <div className="sub" style={{ marginTop: 6 }}>Временное правило само исчезнет через выбранное время, а прежний маршрут домена вернётся. Автоподбор по домену занимает до ~10 секунд на каждую стратегию.</div>
        {log.length > 0 && <div className="argbox mono" style={{ marginTop: 10, whiteSpace: "pre-wrap" }}>{log.join("\n")}</div>}
      </div>

      <div className="top" style={{ marginTop: 16 }}>
        <input className="in" style={{ flex: "1 1 220px" }} placeholder="Фильтр по домену…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        {temp > 0 && <button className="btn" disabled={!!busy} onClick={() => removeMany(all.filter((r) => r.expires_at).map((r) => r.domain))}>Убрать временные ({temp})</button>}
      </div>
      <div className="card"><div className="rows">
        <div className="row head r-zap"><span>Домен</span><span>Стратегия</span><span>Осталось</span><span>Проверка</span><span /></div>
        {shown.map((r) => (
          <div key={r.domain} className="row r-zap">
            <span className="ell mono">{r.domain}</span>
            <span><select className="in" value={r.target ?? ""} disabled={!!busy} onChange={(e) => rowAct(r.domain, async () => {
              await api.putRoute(r.domain, { mode: "zapret", target: e.target.value, dns: r.dns, note: r.note, minutes: r.expires_at ? Math.max(1, Math.ceil((r.expires_at - now) / 60)) : null });
              await api.apply(); await api.probe(r.domain);
            })}>{profiles.map((p) => <option key={p} value={p}>{p}</option>)}</select></span>
            <span className="dim mono">{r.expires_at ? fmtDur(Math.max(0, r.expires_at - now)) : "постоянно"}</span>
            <span>{r.probe ? <><span className={`dot ${r.probe.ok ? "ok" : "bad"}`} /> <span className="mono dim">{r.probe.ok ? `${r.probe.ms} мс${r.probe.method === "tls+32k" ? " · 32 КБ ✓" : ""}` : (r.probe.detail || "не открывается")}</span></> : <span className="faint">—</span>}</span>
            <span className="right flex" style={{ gap: 6, justifyContent: "flex-end" }}>
              <button className="btn sm" disabled={!!busy} title="Проверить сайт сейчас" onClick={() => rowAct(r.domain, async () => { const x = await api.probe(r.domain); toast(x.probe?.ok ? `${r.domain}: открывается (${x.probe.ms} мс)` : `${r.domain}: ${x.probe?.detail || "не открывается"}`, !x.probe?.ok); })}>{busy === r.domain ? <Spinner /> : "Проверить"}</button>
              <button className="btn sm" disabled={!!busy} title="Перебрать стратегии" onClick={() => rowAct(r.domain, async () => { const x = await api.autotune(r.domain, r.expires_at ? Math.max(1, Math.ceil((r.expires_at - now) / 60)) : null); toast(`${r.domain}: ${x.message}`, !x.ok); })}>Подобрать</button>
              <button className="btn sm danger" disabled={!!busy} title="Убрать из zapret" onClick={() => removeMany([r.domain])}>✕</button>
            </span>
          </div>
        ))}
        {routes && shown.length === 0 && <div className="dim" style={{ padding: 16 }}>{all.length ? "Ничего не найдено." : "Список пуст."}</div>}
      </div></div>

      <details style={{ marginTop: 22 }}>
        <summary className="dim" style={{ cursor: "pointer" }}>Стратегии nfqws2 ({z.profiles.length})</summary>
        <div className="grid g3" style={{ marginTop: 10 }}>
          {z.profiles.map((p) => (
            <div key={p.name} className="card devc">
              <div className="flex"><h3 className="mono">{p.name}</h3><span className="spacer" /><span className="tag">{p.domains} дом.</span></div>
              <div className="argbox mono">{p.args}</div>
            </div>
          ))}
        </div>
      </details>
    </>
  );
}

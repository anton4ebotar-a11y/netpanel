import { useEffect, useMemo, useState } from "react";
import type { Ctx } from "../App";
import { usePoll, useNow } from "../hooks";
import { RouteChip } from "../Chip";
import { Icon, Seg, Skeleton, Spinner, Switch } from "../ui";
import { DNS_MODE_RU, fmtTime, STATUS_RU } from "../util";
import type { DnsConfig, DnsMode, DnsTest } from "../types";

const PRESETS: [string, string][] = [
  ["google", "https://dns.google/dns-query"], ["adguard", "https://dns.adguard-dns.com/dns-query"],
  ["yandex-dot", "tls://common.dot.dns.yandex.net"], ["quad9-udp", "9.9.9.9"], ["cloudflare-udp", "1.1.1.1"],
];
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
type Sub = "servers" | "log" | "errors" | "domains";

export default function Dns(ctx: Ctx) {
  const { api } = ctx;
  const [sub, setSub] = useState<Sub>("servers");
  const [st] = usePoll(() => api.dnsStats(), 6000, [api]);
  const errN = st ? (st.by_status.servfail ?? 0) + (st.by_status.timeout ?? 0) + (st.by_status.nxdomain ?? 0) : 0;
  return (
    <>
      <div className="top"><h1>DNS</h1><div className="spacer" />
        <Seg<Sub> value={sub} onChange={setSub} options={[["servers", "Серверы"], ["log", "Журнал"], ["errors", "Ошибки"], ["domains", "По доменам"]]} /></div>
      {st?.note && <div className="card sub" style={{ marginBottom: 14, color: "var(--warn)" }}>{st.note}</div>}
      <div className="grid g4" style={{ marginBottom: 14 }}>
        <div className="card lift kpi"><h2>Запросов</h2><div className="big mono">{st?.total ?? "—"}</div><div className="sub">в журнале</div></div>
        <div className="card lift kpi"><h2>Из кэша</h2><div className="big mono">{st && st.total ? Math.round((st.cached / st.total) * 100) : 0}%</div><div className="sub">{st?.cached ?? 0} запросов</div></div>
        <div className="card lift kpi"><h2>Ошибки</h2><div className="big mono" style={{ color: errN ? "var(--warn)" : "var(--ok)" }}>{errN}</div>
          <div className="sub">{st && st.total ? ((errN / st.total) * 100).toFixed(1) : 0}% от запросов</div></div>
        <div className="card lift kpi"><h2>Заблокировано</h2><div className="big mono">{st?.by_status.blocked ?? 0}</div><div className="sub">рекламные и трекеры</div></div>
      </div>
      <div key={sub} className="page" style={{ animationDuration: ".35s" }}>
        {sub === "servers" && <Servers {...ctx} stats={st} />}
        {sub === "log" && <Log {...ctx} />}
        {sub === "errors" && <Errors {...ctx} stats={st} />}
        {sub === "domains" && <PerDomain {...ctx} />}
      </div>
    </>
  );
}

function Servers({ api, toast, reloadOpts, stats }: Ctx & { stats: import("../types").DnsStats | null }) {
  const [orig, setOrig] = useState<DnsConfig | null>(null);
  const [cfg, setCfg] = useState<DnsConfig | null>(null);
  const [tests, setTests] = useState<Record<string, DnsTest>>({});
  const [busy, setBusy] = useState("");
  useEffect(() => { api.dnsConfig().then((c) => { setOrig(c); setCfg(structuredClone(c)); }).catch((e) => toast(String(e.message), true)); }, [api, toast]);
  const dirty = useMemo(() => JSON.stringify(cfg) !== JSON.stringify(orig), [cfg, orig]);
  if (!cfg) return <Skeleton h={260} />;

  const upd = (p: Partial<DnsConfig>) => setCfg({ ...cfg, ...p });
  const setU = (i: number, p: Partial<DnsConfig["upstreams"][0]>) => upd({ upstreams: cfg.upstreams.map((u, j) => (j === i ? { ...u, ...p } : u)) });
  const names = cfg.upstreams.map((u) => u.name);
  const bad = names.some((n, i) => !NAME_RE.test(n) || names.indexOf(n) !== i) || !cfg.upstreams.every((u) => u.address.trim()) || !cfg.upstreams.some((u) => u.enabled);
  const add = (name = "", address = "") => {
    let n = name, k = 2;
    while (n && names.includes(n)) n = `${name}-${k++}`;
    upd({ upstreams: [...cfg.upstreams, { name: n, address, enabled: true }] });
  };
  const save = async () => {
    setBusy("save");
    try { const c = await api.putDnsConfig(cfg); setOrig(c); setCfg(structuredClone(c)); reloadOpts(); toast("DNS-настройки сохранены — примените правила на обзоре"); }
    catch (e) { toast(String((e as Error).message), true); } finally { setBusy(""); }
  };
  const test = async () => {
    setBusy("test");
    try { const r = await api.dnsTest(); setTests(Object.fromEntries(r.map((t) => [t.name, t]))); }
    catch (e) { toast(String((e as Error).message), true); } finally { setBusy(""); }
  };
  const stat = (n: string) => stats?.upstreams.find((u) => u.name === n);

  return (
    <>
      <div className="card">
        <h2>Как выбирать ответ</h2>
        <div className="grid g3">
          {(Object.keys(DNS_MODE_RU) as DnsMode[]).map((m) => (
            <button key={m} className="card lift" onClick={() => upd({ mode: m })} style={{ textAlign: "left", cursor: "pointer", borderColor: cfg.mode === m ? "var(--accent)" : undefined, background: cfg.mode === m ? "rgba(94,234,212,.07)" : undefined }}>
              <div className="flex"><b>{DNS_MODE_RU[m][0]}</b><span className="spacer" />{cfg.mode === m && <span style={{ color: "var(--accent)" }}><Icon n="check" s={16} /></span>}</div>
              <div className="sub">{DNS_MODE_RU[m][1]}</div>
            </button>
          ))}
        </div>
      </div>

      <div className="card mt">
        <h2>Серверы <span className="spacer" />
          <button className="btn sm" disabled={!!busy} onClick={test}>{busy === "test" ? <Spinner /> : <Icon n="refresh" s={14} />}Тест скорости</button>
          <button className="btn sm" onClick={() => add()}><Icon n="plus" s={14} />Добавить</button></h2>
        {cfg.upstreams.map((u, i) => {
          const t = tests[u.name], s = stat(u.name);
          const orig_ = orig?.upstreams.some((o) => o.name === u.name);
          return (
            <div key={i} className="cfgrow" style={{ opacity: u.enabled ? 1 : .55, transition: "opacity .3s" }}>
              <Switch on={u.enabled} onChange={(v) => setU(i, { enabled: v })} />
              <input className="in sm mono" value={u.name} readOnly={orig_} placeholder="имя" style={{ borderColor: NAME_RE.test(u.name) && names.indexOf(u.name) === i ? undefined : "var(--bad)" }}
                onChange={(e) => setU(i, { name: e.target.value.toLowerCase() })} />
              <input className="in sm mono" value={u.address} placeholder="1.1.1.1 · tls://… · https://…" onChange={(e) => setU(i, { address: e.target.value })} />
              <div className="mono right" style={{ fontSize: 12, whiteSpace: "nowrap" }}>
                {t ? (t.ok ? <span style={{ color: "var(--ok)" }}>{t.ms} мс</span> : <span style={{ color: "var(--bad)" }}>не отвечает</span>)
                  : s ? <span className="dim">{s.avg_ms ?? "—"} мс{s.errors ? <span style={{ color: "var(--warn)" }}> · {s.errors}⚠</span> : null}</span> : <span className="faint">—</span>}
              </div>
              <button className="btn sm danger" title="Удалить" onClick={() => upd({ upstreams: cfg.upstreams.filter((_, j) => j !== i) })}><Icon n="trash" s={14} /></button>
            </div>
          );
        })}
        <div className="flex wrap" style={{ marginTop: 12 }}><span className="sub">Быстро добавить:</span>
          {PRESETS.filter(([n]) => !names.includes(n)).map(([n, a]) => <button key={n} className="btn sm" onClick={() => add(n, a)}>+ {n}</button>)}</div>
        <div className="sub" style={{ marginTop: 10 }}>«dhcp» — DNS провайдера, полученный по PPPoE. Отключённый сервер не участвует в ответах и в привязках доменов.</div>
      </div>

      <div className="card mt">
        <h2>Дополнительно</h2>
        <div className="grid g3">
          <div className="field"><label>Размер кэша, МБ (0 — выключен)</label>
            <input className="in mono" type="number" min={0} max={1024} value={cfg.cache_mb} onChange={(e) => upd({ cache_mb: Math.max(0, Math.min(1024, Number(e.target.value) || 0)) })} /></div>
          <div className="field"><label>Bootstrap-серверы (через запятую)</label>
            <input className="in mono" value={cfg.bootstrap.join(", ")} onChange={(e) => upd({ bootstrap: e.target.value.split(",").map((x) => x.trim()).filter(Boolean) })} /></div>
          <div className="field"><label>Блокировать рекламу и трекеры</label><div style={{ paddingTop: 6 }}><Switch on={cfg.block_ads} onChange={(v) => upd({ block_ads: v })} /></div></div>
        </div>
      </div>
      <div className="flex mt"><button className="btn pri" disabled={!dirty || bad || busy === "save"} onClick={save}>{busy === "save" ? <Spinner /> : null}Сохранить</button>
        <button className="btn" disabled={!dirty} onClick={() => setCfg(structuredClone(orig))}>Сбросить</button>
        {bad && dirty && <span style={{ color: "var(--bad)" }} className="sub">Проверьте имена (a-z, 0-9, - _), адреса и что включён хотя бы один сервер</span>}</div>
    </>
  );
}

function Log({ api }: Ctx) {
  const [q, setQ] = useState(""), [dq, setDq] = useState("");
  const [status, setStatus] = useState("");
  const [paused, setPaused] = useState(false);
  useEffect(() => { const t = setTimeout(() => setDq(q), 250); return () => clearTimeout(t); }, [q]);
  const [rows, err] = usePoll(() => api.dnsQueries({ q: dq.trim().toLowerCase(), status: status === "errors" ? "" : status, errors: status === "errors", limit: 80 }), paused ? 0 : 3000, [api, dq, status, paused]);
  return (
    <>
      <div className="top"><input className="in" style={{ flex: "1 1 220px" }} placeholder="Поиск по домену…" value={q} onChange={(e) => setQ(e.target.value)} />
        <Seg value={status} onChange={setStatus} options={[["", "Все"], ["ok", "Успешные"], ["errors", "Ошибки"], ["blocked", "Блок"]]} />
        <button className="btn" onClick={() => setPaused(!paused)}>{paused ? "Продолжить" : "Пауза"}</button></div>
      <div className="card"><div className="rows">
        <div className="row head r-q"><span>Время</span><span>Домен</span><span>Устройство</span><span>Тип</span><span>Сервер</span><span>Ответ</span><span className="right">мс</span><span className="right">Статус</span></div>
        {rows?.map((x, i) => (
          <div key={`${x.time}-${x.domain}-${i}`} className="row r-q">
            <span className="mono faint">{fmtTime(x.time)}</span><span className="ell mono">{x.domain}</span>
            <span className="ell dim" title={x.client}>{x.client_name || x.client}</span><span className="tag" style={{ justifySelf: "start" }}>{x.qtype}</span>
            <span className="ell dim">{x.upstream}</span><span className="ell mono dim">{x.answer || "—"}</span>
            <span className="mono right dim">{x.ms ?? "—"}</span><span className="right"><span className={`chip ${x.status}`}>{STATUS_RU[x.status]}</span></span>
          </div>
        ))}
        {rows && rows.length === 0 && <div className="dim" style={{ padding: 16 }}>Запросов нет</div>}
        {!rows && (err ? <div className="dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={200} />)}
      </div></div>
    </>
  );
}

function Errors({ api, stats }: Ctx & { stats: import("../types").DnsStats | null }) {
  const [rows] = usePoll(() => api.dnsQueries({ errors: true, limit: 60 }), 5000, [api]);
  const now = useNow(5000);
  if (!stats) return <Skeleton h={200} />;
  const kinds = ["servfail", "timeout", "nxdomain"] as const;
  return (
    <>
      <div className="grid g2">
        <div className="card"><h2>По типам</h2>
          {kinds.map((k) => { const n = stats.by_status[k] ?? 0; return (
            <div key={k} style={{ marginBottom: 12 }}><div className="flex"><span className={`chip ${k}`}>{STATUS_RU[k]}</span><span className="spacer" /><b className="mono">{n}</b></div>
              <div className="meter" style={{ marginTop: 6 }}><i style={{ width: `${(n / Math.max(1, stats.total)) * 100 * 8}%`, background: "var(--bad)" }} /></div></div>); })}
          <div className="sub">«нет домена» — адреса не существует (опечатка, мёртвый сайт); «сбой сервера» и «таймаут» — проблема DNS-сервера или канала.</div></div>
        <div className="card"><h2>По серверам</h2>
          {stats.upstreams.filter((u) => u.name !== "cache").map((u) => (
            <div key={u.name} style={{ marginBottom: 12 }}><div className="flex"><span className="mono">{u.name}</span><span className="spacer" />
              <span className="sub">{u.queries} запр. · ср. {u.avg_ms ?? "—"} мс · ошибок <b style={{ color: u.errors ? "var(--warn)" : "var(--ok)" }}>{u.errors}</b></span></div>
              <div className="meter" style={{ marginTop: 6 }}><i style={{ width: `${(u.errors / Math.max(1, u.queries)) * 100 * 6}%`, background: "var(--warn)" }} /></div></div>))}
        </div>
      </div>
      <div className="grid g2 mt">
        <div className="card"><h2>Чаще всего не резолвятся</h2>
          {stats.top_errors.length === 0 && <div className="dim">Ошибок нет</div>}
          {stats.top_errors.map((e) => <div key={e.domain} className="flex" style={{ padding: "6px 0" }}><span className="mono ell">{e.domain}</span><span className="spacer" /><span className="tag">{e.count}×</span></div>)}</div>
        <div className="card"><h2>Какие устройства спрашивают больше всего</h2>
          {stats.top_clients.map((c) => <div key={c.client} className="flex" style={{ padding: "6px 0" }}><span>{c.client}</span><span className="spacer" /><span className="mono dim">{c.queries}</span></div>)}</div>
      </div>
      <div className="card mt"><h2>Последние ошибки</h2><div className="rows">
        {rows?.map((x, i) => <div key={i} className="row" style={{ gridTemplateColumns: "70px minmax(120px, 2fr) minmax(90px, 1fr) minmax(80px, 1fr) 110px" }}>
          <span className="mono faint" title={`${Math.round(now - x.time)} с назад`}>{fmtTime(x.time)}</span><span className="mono ell">{x.domain}</span><span className="dim ell">{x.client_name || x.client}</span>
          <span className="dim ell">{x.upstream}</span><span className="right"><span className={`chip ${x.status}`}>{STATUS_RU[x.status]}</span></span></div>)}
        {rows && rows.length === 0 && <div className="dim" style={{ padding: 12 }}>Ошибок нет — всё хорошо</div>}
      </div></div>
    </>
  );
}

function PerDomain({ api, opts, toast }: Ctx) {
  const [q, setQ] = useState("");
  const [nd, setNd] = useState("");
  const [rows, err, reload] = usePoll(() => api.routes(q.trim().toLowerCase()), 8000, [api, q]);
  const set = async (d: string, dns: string | null) => {
    try { await api.putRouteDns(d, dns); toast(`${d}: DNS → ${dns ?? "по умолчанию"}`); reload(); } catch (e) { toast(String((e as Error).message), true); }
  };
  const names = opts?.dns_upstreams ?? [];
  return (
    <>
      <div className="top"><input className="in" style={{ flex: "1 1 220px" }} placeholder="Поиск домена…" value={q} onChange={(e) => setQ(e.target.value)} />
        <input className="in mono" placeholder="добавить домен: example.com" value={nd} onChange={(e) => setNd(e.target.value)} />
        <button className="btn pri" disabled={!nd.trim() || !names.length} onClick={async () => { await set(nd.trim().toLowerCase(), names[0]); setNd(""); }}><Icon n="plus" s={16} />Добавить</button></div>
      <div className="card"><div className="rows">
        <div className="row head r-dd"><span>Домен</span><span>Маршрут</span><span>DNS-сервер</span></div>
        {rows?.map((r) => (
          <div key={r.domain} className="row r-dd"><span className="mono ell">{r.domain}</span><span><RouteChip r={r} /></span>
            <select className="in sm" value={r.dns && names.includes(r.dns) ? r.dns : ""} onChange={(e) => set(r.domain, e.target.value || null)}>
              <option value="">по умолчанию</option>{names.map((n) => <option key={n}>{n}</option>)}</select></div>
        ))}
        {!rows && (err ? <div className="dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={200} />)}
      </div></div>
      <div className="sub" style={{ marginTop: 12 }}>Выбранный сервер используется только для этого домена и его поддоменов. Новый домен добавляется как «напрямую» — маршрут можно поменять на вкладке «Домены».</div>
    </>
  );
}

import { useState } from "react";
import type { Ctx } from "../App";
import type { Node, Pool, Sub, VpnState } from "../types";
import { NODE_STATE_RU } from "../util";
import { Seg } from "../ui";

type P = { api: Ctx["api"]; toast: Ctx["toast"]; st: VpnState | null; reload: () => void };

const fmtGb = (n?: number) => (n == null ? "" : `${(n / 2 ** 30).toFixed(1)} ГБ`);
const ago = (t: number) => { if (!t) return "ещё не обновлялась"; const m = Math.round((Date.now() / 1000 - t) / 60); return m < 1 ? "только что" : m < 90 ? `${m} мин назад` : `${Math.round(m / 60)} ч назад`; };

function useRun(toast: Ctx["toast"], reload: () => void) {
  return async (f: () => Promise<unknown>, ok?: string) => { try { await f(); if (ok) toast(ok); reload(); } catch (e) { toast(String((e as Error).message), true); } };
}

export function SubsCard({ api, toast, st, reload }: P) {
  const run = useRun(toast, reload);
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  const [hours, setHours] = useState(12);
  const [excl, setExcl] = useState("");
  const [busy, setBusy] = useState("");
  const add = async () => {
    setBusy("add");
    await run(async () => { const r = await api.addSub({ url: url.trim(), name: name.trim(), interval_h: hours, exclude: excl.trim() }); setUrl(""); setName(""); setExcl(""); toast(`Подписка добавлена: +${r.added} узлов${r.skipped ? `, пропущено ${r.skipped}` : ""}`); });
    setBusy("");
  };
  const refresh = async (s: Sub) => {
    setBusy(s.id);
    await run(async () => { const r = await api.refreshSub(s.id); if (!r.ok) throw new Error(r.error || "не удалось обновить"); toast(`«${s.name}»: +${r.added} −${r.removed}, без изменений ${r.kept}`); });
    setBusy("");
  };
  return (
    <div className="card" style={{ marginTop: 16, padding: 16 }}>
      <h3 style={{ margin: 0 }}>Подписки</h3>
      <div className="sub" style={{ margin: "4px 0 10px" }}>Ссылка на подписку другого VPN-сервиса или вашего сервера (список ссылок vless / vmess / trojan / ss / hysteria2, обычный или base64).
        Узлы подтягиваются сами, раз в заданное число часов. Если провайдер недоступен — старые узлы остаются. Формат Clash (YAML) и sing-box JSON не поддерживается: выберите в панели провайдера вариант «universal / v2ray / base64».</div>
      {st?.subs.map((s) => (
        <div key={s.id} className="flex wrap" style={{ gap: 8, padding: "8px 0", borderTop: "1px solid var(--line)", opacity: s.enabled ? 1 : 0.55 }}>
          <span className={`dot ${s.error ? "bad" : "ok"}`} />
          <b>{s.name}</b><span className="dim">{s.count} узлов · {ago(s.updated_at)} · раз в {s.interval_h} ч</span>
          {s.userinfo?.total ? <span className="dim">трафик {fmtGb((s.userinfo.upload ?? 0) + (s.userinfo.download ?? 0))} из {fmtGb(s.userinfo.total)}</span> : null}
          {s.userinfo?.expire ? <span className="dim">до {new Date(s.userinfo.expire * 1000).toLocaleDateString("ru-RU")}</span> : null}
          {s.skipped ? <span className="dim" title={(s.skipped_why ?? []).join("\n")}>пропущено {s.skipped}</span> : null}
          <div className="spacer" />
          <button className="btn sm" disabled={!!busy} onClick={() => refresh(s)}>{busy === s.id ? "Обновляю…" : "Обновить"}</button>
          <button className="btn sm" onClick={() => run(() => api.patchSub(s.id, { enabled: !s.enabled }))}>{s.enabled ? "Выкл" : "Вкл"}</button>
          <button className="btn sm danger" onClick={() => { if (confirm(`Удалить подписку «${s.name}» вместе с её ${s.count} узлами?`)) run(() => api.delSub(s.id), "Подписка удалена"); }}>✕</button>
          {s.error && <div className="dim" style={{ flexBasis: "100%", color: "var(--bad, #e5484d)" }}>Ошибка обновления: {s.error}</div>}
        </div>
      ))}
      <div className="flex wrap" style={{ gap: 8, marginTop: 10 }}>
        <input className="in" style={{ flex: "2 1 280px" }} placeholder="https://… ссылка подписки" value={url} onChange={(e) => setUrl(e.target.value)} />
        <input className="in" style={{ width: 140 }} placeholder="Название" maxLength={40} value={name} onChange={(e) => setName(e.target.value)} />
        <input className="in" style={{ width: 150 }} placeholder="Исключить (regex)" value={excl} onChange={(e) => setExcl(e.target.value)} title="Узлы, в названии которых есть совпадение, не добавляются. Например: Реклама|Info" />
        <label className="dim">раз в</label><input className="in" type="number" min={1} max={168} style={{ width: 70 }} value={hours} onChange={(e) => setHours(Math.max(1, Math.min(168, Number(e.target.value) || 12)))} /><span className="dim">ч</span>
        <button className="btn pri" disabled={!url.trim() || !!busy} onClick={add}>{busy === "add" ? "Загружаю…" : "Добавить"}</button>
      </div>
    </div>
  );
}

export function NodesCard({ api, toast, st, reload }: P) {
  const run = useRun(toast, reload);
  const [busy, setBusy] = useState("");
  const [filter, setFilter] = useState("");
  const nodes = st?.nodes ?? [];
  const subName = (id: string) => st?.subs.find((s) => s.id === id)?.name ?? "";
  const shown = nodes.filter((n) => !filter || `${n.name} ${n.server} ${n.group} ${subName(n.sub)}`.toLowerCase().includes(filter.toLowerCase()));
  const test = async (ids?: string[]) => {
    setBusy(ids ? ids[0] : "all");
    await run(async () => { const r = await api.vpnTest(ids); toast(ids ? "Узел проверен" : `Проверено узлов: ${r.tested}`); });
    setBusy("");
  };
  const speed = async (ids?: string[]) => {
    try { const r = await api.vpnSpeed(ids); toast(`Замер скорости запущен: ${r.started} узл.`); } catch (e) { toast(String((e as Error).message), true); }
    reload();
  };
  const running = !!st?.speed?.running;
  const fmtSpeed = (n: Node) => n.speed_mbps != null ? `${n.speed_mbps} Мбит/с` : n.speed_at ? "—" : "";
  const counts = nodes.reduce<Record<string, number>>((a, n) => { if (n.enabled) a[n.state] = (a[n.state] ?? 0) + 1; return a; }, {});
  const active = new Set((st?.groups ?? []).map((g) => g.active).filter(Boolean));
  return (
    <div className="card" style={{ marginTop: 16, padding: 16 }}>
      <div className="flex wrap" style={{ gap: 10 }}>
        <h3 style={{ margin: 0 }}>Узлы</h3>
        <span className="dim">{["ok", "ip_blocked", "cut", "down", "unknown"].filter((k) => counts[k]).map((k) => `${NODE_STATE_RU[k][0]}: ${counts[k]}`).join(" · ")}</span>
        <div className="spacer" />
        <input className="in" style={{ width: 160 }} placeholder="Фильтр…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <button className="btn" disabled={running || !nodes.length} onClick={() => speed()} title="Скачивает до ~30 МБ через каждый рабочий узел (до 8 с на узел)">{running ? `Замер ${st?.speed.done ?? 0}/${st?.speed.total ?? 0}…` : "Замерить скорость"}</button>
        <button className="btn pri" disabled={!!busy || !nodes.length} onClick={() => test()}>{busy === "all" ? "Проверяю…" : "Проверить все"}</button>
      </div>
      <div className="sub" style={{ marginTop: 6 }}>Проверка делает два шага: (1) достучаться до адреса узла с роутера — так видно <b>блокировку по IP</b>; (2) провести через узел загрузку ≥ 32 КБ по TLS — так видно <b>обрыв на 16–32 КБ</b>. Нужен запущенный sing-box (кнопка «Применить правила»). Автопроверка идёт раз в {st?.interval_min ?? 20} мин.</div>
      <div className="rows" style={{ marginTop: 8 }}>
        <div className="row head r-node"><span /><span>Имя</span><span>Протокол</span><span>Состояние</span><span className="right">Пинг</span><span className="right">Скорость</span><span /></div>
        {shown.map((n: Node) => {
          const [lbl, cls] = NODE_STATE_RU[n.state] ?? NODE_STATE_RU.unknown;
          return (
            <div key={n.id} className="row r-node" style={n.enabled ? undefined : { opacity: 0.5 }}>
              <span className={`dot ${cls}`} />
              <span className="ell" title={n.server}><span className="mono">{n.name}</span> <span className="dim">· {n.sub ? subName(n.sub) : n.group}</span></span>
              <span className="dim">{n.protocol} · {n.transport}</span>
              <span className="ell" title={n.detail}>{lbl}{n.detail && n.state !== "ok" ? <span className="dim"> · {n.detail}</span> : null}</span>
              <span className="right mono">{n.latency_ms ? `${n.latency_ms} мс` : "—"}</span>
              <span className="right mono" title={n.speed_detail || (n.speed_at ? `замер ${new Date(n.speed_at * 1000).toLocaleTimeString("ru-RU")}` : "")}>{fmtSpeed(n) || "—"}</span>
              <span className="right" style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
                {active.has(n.name) && <span className="tag manual">в работе</span>}
                <button className="btn sm" disabled={!!busy || !n.enabled} onClick={() => test([n.id])}>{busy === n.id ? "…" : "Проверить"}</button>
                <button className="btn sm" disabled={running || !n.enabled} title="Замерить скорость этого узла" onClick={() => speed([n.id])}>⚡</button>
                <button className="btn sm" onClick={() => run(() => api.patchNode(n.id, { enabled: !n.enabled }))}>{n.enabled ? "Выкл" : "Вкл"}</button>
                <button className="btn sm danger" onClick={() => { if (confirm(`Удалить узел ${n.name}?`)) run(() => api.delNode(n.id), "Узел удалён"); }}>✕</button>
              </span>
            </div>
          );
        })}
        {st && shown.length === 0 && <div className="dim" style={{ padding: 16 }}>{nodes.length ? "Ничего не найдено" : "Узлов пока нет. Добавьте подписку или ссылку."}</div>}
      </div>
    </div>
  );
}

const memberLabel = (m: string, st: VpnState) =>
  m === "all" ? "все узлы" : m.startsWith("sub:") ? `подписка «${st.subs.find((s) => s.id === m.slice(4))?.name ?? "?"}»` :
  m.startsWith("node:") ? `узел ${st.nodes.find((n) => n.id === m.slice(5))?.name ?? "?"}` : `метка ${m.slice(6)}`;

export function PoolsCard({ api, toast, st, reload }: P) {
  const run = useRun(toast, reload);
  const [name, setName] = useState("");
  const [edit, setEdit] = useState<string | null>(null);
  const [members, setMembers] = useState<string[]>([]);
  const [order, setOrder] = useState<"fastest" | "ordered">("fastest");
  const options = st ? [
    ...st.subs.map((s) => `sub:${s.id}`),
    ...st.nodes.map((n) => `node:${n.id}`),
    ...[...new Set(st.nodes.map((n) => n.group))].map((g) => `group:${g}`),
  ] : [];
  const open = (p: Pool | null) => { setEdit(p ? p.name : "__new"); setName(p?.name ?? ""); setMembers(p?.members ?? []); setOrder(p?.order ?? "fastest"); };
  const save = () => run(async () => { await api.putPool(name.trim(), members, order); setEdit(null); }, "Пул сохранён");
  const pins = new Map((st?.groups ?? []).map((g) => [g.tag, g.pinned]));
  return (
    <div className="card" style={{ marginTop: 16, padding: 16 }}>
      <div className="flex wrap" style={{ gap: 10 }}>
        <h3 style={{ margin: 0 }}>Пулы VPN</h3><div className="spacer" />
        <button className="btn" onClick={() => open(null)}>+ Новый пул</button>
      </div>
      <div className="sub" style={{ margin: "6px 0 8px" }}>Пул — набор узлов под определённые сайты (например «стриминг» — одна подписка, «работа» — свой сервер). В правиле домена выбирается пул и режим привязки:
        <b> строго</b> — домен ходит только через узлы этого пула, при их недоступности соединение блокируется, а не уходит в другой VPN;
        <b> мягко</b> — при недоступности пула переключается на любой рабочий узел. Выбор узла делает панель по результатам проверок.</div>
      {st?.pools.map((p) => (
        <div key={p.name} className="flex wrap" style={{ gap: 8, padding: "8px 0", borderTop: "1px solid var(--line)" }}>
          <b className="mono">{p.name}</b>
          <span className="dim">{p.implicit ? "метка узлов" : p.members.map((m) => memberLabel(m, st)).join(", ") || "пусто"} · {p.count} узл. · {p.order === "ordered" ? "по порядку" : "самый быстрый"}</span>
          <div className="spacer" />
          {Object.entries(p.active).filter(([, v]) => v).map(([pol, v]) => <span key={pol} className="tag manual" title={pol === "strict" ? "строгая привязка" : "мягкая привязка"}>{pol === "strict" ? "строго" : "мягко"}: {v}</span>)}
          {[...pins].filter(([t, v]) => v && (t === p.name || t === `${p.name}!strict`)).map(([t, v]) => (
            <button key={t} className="btn sm" title="Снять закрепление узла" onClick={() => run(() => api.unpin(t), "Закрепление снято")}>📌 {v} ✕</button>
          ))}
          {!p.implicit && <button className="btn sm" onClick={() => open(p)}>Изменить</button>}
          {!p.implicit && <button className="btn sm danger" onClick={() => { if (confirm(`Удалить пул ${p.name}?`)) run(() => api.delPool(p.name), "Пул удалён"); }}>✕</button>}
        </div>
      ))}
      {edit && st && (
        <div className="argbox" style={{ marginTop: 10, padding: 12 }}>
          <div className="flex wrap" style={{ gap: 8 }}>
            <input className="in" style={{ width: 160 }} placeholder="имя пула" maxLength={24} value={name} disabled={edit !== "__new"} onChange={(e) => setName(e.target.value)} />
            <Seg value={order} options={[["fastest", "Самый быстрый"], ["ordered", "По порядку"]]} onChange={setOrder} />
          </div>
          <div className="dim" style={{ margin: "8px 0 4px" }}>Участники (порядок важен для режима «по порядку»):</div>
          <div className="flex wrap" style={{ gap: 6 }}>
            <button className={`btn sm ${members.includes("all") ? "pri" : ""}`} onClick={() => setMembers(members.includes("all") ? members.filter((m) => m !== "all") : [...members, "all"])}>все узлы</button>
            {options.map((m) => <button key={m} className={`btn sm ${members.includes(m) ? "pri" : ""}`} onClick={() => setMembers(members.includes(m) ? members.filter((x) => x !== m) : [...members, m])}>{memberLabel(m, st)}</button>)}
          </div>
          <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
            <button className="btn pri" disabled={!name.trim() || !members.length} onClick={save}>Сохранить</button>
            <button className="btn" onClick={() => setEdit(null)}>Отмена</button>
          </div>
        </div>
      )}
    </div>
  );
}

export function AddNodeCard({ api, toast, reload }: Omit<P, "st">) {
  const run = useRun(toast, reload);
  const [text, setText] = useState("");
  const [group, setGroup] = useState("main");
  const [busy, setBusy] = useState(false);
  const add = async () => {
    setBusy(true);
    await run(async () => { const r = await api.importNodes(text, group.trim() || "main"); setText(""); toast(`Добавлено: ${r.added.join(", ")}${r.note ? ` · ${r.note}` : ""}`); });
    setBusy(false);
  };
  return (
    <div className="card" style={{ marginTop: 16, padding: 16 }}>
      <h3>Добавить узел вручную</h3>
      <div className="sub" style={{ margin: "4px 0 10px" }}>Ссылка <b>vless:// vmess:// trojan:// ss:// hy2://</b> (VLESS с транспортом <b>xhttp</b> идёт через Xray: один раз выполните на мини-ПК <span className="mono">sudo sh /opt/netpanel/current/deploy/install-xray.sh</span>), <b>http(s)://</b> или <b>socks5://</b> прокси, либо текст WireGuard-конфига (.conf). По одной ссылке в строке.
        Ключи хранятся только на мини-ПК и в интерфейсе не показываются.</div>
      <textarea className="in" value={text} onChange={(e) => setText(e.target.value)} placeholder={"vless://uuid@server:443?type=ws&security=tls&…#имя\nили [Interface] … [Peer] …"} />
      <div style={{ display: "flex", gap: 8, marginTop: 10, alignItems: "center", flexWrap: "wrap" }}>
        <label className="dim">Метка</label><input className="in" style={{ width: 140 }} value={group} maxLength={24} onChange={(e) => setGroup(e.target.value)} />
        <div className="spacer" /><button className="btn pri" disabled={busy || !text.trim()} onClick={add}>Добавить</button>
      </div>
    </div>
  );
}

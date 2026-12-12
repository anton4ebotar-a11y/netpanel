import { useState } from "react";
import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { Skeleton } from "../ui";

export default function Nodes({ api, toast }: Ctx) {
  const [nodes, err, reload] = usePoll(() => api.nodes(), 5000, [api]);
  const [text, setText] = useState("");
  const [group, setGroup] = useState("main");
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<unknown>, ok?: string) => { try { await f(); if (ok) toast(ok); reload(); } catch (e) { toast(String((e as Error).message), true); } };
  const add = async () => {
    setBusy(true);
    await run(async () => { const r = await api.importNodes(text, group.trim() || "main"); setText(""); toast(`Добавлено: ${r.added.join(", ")}${r.note ? ` · ${r.note}` : ""}`); });
    setBusy(false);
  };
  const [tgs, , reloadTg] = usePoll(() => api.telegram(), 5000, [api]);
  const [tgGroup, setTgGroup] = useState<string | null>(null);
  const tg = async (en: boolean) => { try { const r = await api.setTelegram(en, tgGroup ?? tgs?.group ?? "auto"); toast(en ? "Telegram направлен через VPN" : "Telegram больше не идёт через VPN"); if (r.note) toast(r.note); reloadTg(); } catch (e) { toast(String((e as Error).message), true); } };
  const [tw, , reloadTw] = usePoll(() => api.tgws(), 5000, [api]);
  const [twMode, setTwMode] = useState<"ws" | "cf" | null>(null);
  const [twIf, setTwIf] = useState<string | null>(null);
  const [twBusy, setTwBusy] = useState("");
  const [twOut, setTwOut] = useState<{ ok: boolean; output: string } | null>(null);
  const twRun = async (k: string, f: () => Promise<void>) => { setTwBusy(k); try { await f(); } catch (e) { toast(String((e as Error).message), true); } setTwBusy(""); reloadTw(); reloadTg(); };
  const twSet = (en: boolean) => twRun("set", async () => { const r = await api.setTgws(en, twMode ?? tw?.mode ?? "ws", twIf ?? tw?.interfaces ?? ""); toast(en ? "tg-ws-proxy включён" : "tg-ws-proxy выключен"); if (r.note) toast(r.note); });
  const twCheck = () => twRun("check", async () => { setTwOut(null); setTwOut(await api.tgwsCheck()); });
  const test = async () => { setBusy(true); await run(() => api.testNodes(), "Задержки обновлены"); setBusy(false); };
  return (
    <>
      <div className="top"><h1>VPN-узлы</h1><div className="spacer" /><button className="btn" disabled={busy || !nodes?.length} onClick={test}>Проверить задержки</button></div>
      <div className="card"><div className="rows">
        <div className="row head r-node"><span /><span>Имя / группа</span><span>Протокол</span><span>Сервер</span><span className="right">Пинг</span><span /></div>
        {nodes?.map((n) => (
          <div key={n.id} className="row r-node" style={n.enabled ? undefined : { opacity: 0.5 }}>
            <span className={`dot ${n.alive ? "ok" : "bad"}`} />
            <span className="ell"><span className="mono">{n.name}</span> <span className="dim">· {n.group}</span></span>
            <span className="dim">{n.protocol} · {n.transport}</span><span className="dim ell mono">{n.server}</span>
            <span className="right mono">{n.latency_ms ? `${n.latency_ms} мс` : "—"}</span>
            <span className="right" style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
              {n.selected ? <span className="tag manual">активен</span> : <button className="btn sm" disabled={!n.alive} onClick={() => run(() => api.select(n.group, n.name), `${n.group} → ${n.name}`)}>Выбрать</button>}
              <button className="btn sm" onClick={() => run(() => api.patchNode(n.id, { enabled: !n.enabled }))}>{n.enabled ? "Выкл" : "Вкл"}</button>
              <button className="btn sm danger" onClick={() => { if (confirm(`Удалить узел ${n.name}?`)) run(() => api.delNode(n.id), "Узел удалён"); }}>✕</button>
            </span>
          </div>
        ))}
        {nodes && nodes.length === 0 && <div className="dim" style={{ padding: 16 }}>Узлов пока нет. Добавьте ссылку или конфиг ниже.</div>}
        {!nodes && (err ? <div className="dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={140} />)}
      </div></div>
      <div className="card" style={{ marginTop: 16, padding: 16 }}>
        <div className="flex wrap" style={{ gap: 10 }}>
          <h3 style={{ margin: 0 }}>Telegram через tg-ws-proxy</h3><span className={`dot ${tw?.running ? "ok" : "bad"}`} />
          <span className="dim">{!tw ? "…" : !tw.installed ? "не установлен" : tw.running ? "работает" : "выключен"}</span><div className="spacer" />
          <select className="in" value={twMode ?? tw?.mode ?? "ws"} onChange={(e) => setTwMode(e.target.value as "ws" | "cf")}>
            <option value="ws">через серверы Telegram (WebSocket)</option>
            <option value="cf">через Cloudflare (если адреса Telegram заблокированы)</option>
          </select>
          <button className="btn" disabled={!tw?.installed || !!twBusy} onClick={twCheck}>{twBusy === "check" ? "Проверяю…" : "Проверить"}</button>
          <button className={`btn ${tw?.enabled ? "" : "pri"}`} disabled={!tw?.installed || !!twBusy} onClick={() => twSet(!tw?.enabled)}>{tw?.enabled ? "Выключить" : "Включить"}</button>
        </div>
        <div className="sub" style={{ marginTop: 8 }}>Прозрачный режим: роутер сам перехватывает соединения Telegram с устройств и проводит их через WebSocket. Прокси в приложении настраивать не нужно, работает для всех устройств за роутером. Только сообщения и медиа — звонки (UDP) идут как обычно.
          {tw && !tw.installed && <> Сначала установите на мини-ПК: <span className="mono">sudo sh /opt/netpanel/current/deploy/install-tgws.sh</span></>}</div>
        <div className="flex wrap" style={{ marginTop: 8, gap: 8 }}>
          <label className="dim">Интерфейсы</label>
          <input className="in" style={{ width: 200 }} placeholder={tw?.detected.join(",") || "br-lan"} value={twIf ?? tw?.interfaces ?? ""} onChange={(e) => setTwIf(e.target.value)} />
          <span className="dim">пусто — определить автоматически{tw?.detected.length ? ` (${tw.detected.join(", ")})` : ""}</span>
        </div>
        {twOut && <div className="argbox mono" style={{ marginTop: 10, whiteSpace: "pre-wrap" }}>{twOut.ok ? "✓ Маршрут до Telegram найден\n" : "✗ Проверка не прошла\n"}{twOut.output}</div>}
        {tw?.log ? <details style={{ marginTop: 10 }}><summary className="dim" style={{ cursor: "pointer" }}>Журнал службы</summary><div className="argbox mono" style={{ whiteSpace: "pre-wrap", marginTop: 6 }}>{tw.log}</div></details> : null}
      </div>
      <div className="card" style={{ marginTop: 16, padding: 16 }}>
        <div className="flex wrap" style={{ gap: 10 }}>
          <h3 style={{ margin: 0 }}>Telegram через VPN</h3><span className={`dot ${tgs?.active ? "ok" : "bad"}`} />
          <span className="dim">{tgs?.active ? "включено" : "выключено"}</span><div className="spacer" />
          <select className="in" value={tgGroup ?? tgs?.group ?? "auto"} onChange={(e) => setTgGroup(e.target.value)}>
            {(tgs?.groups?.length ? tgs.groups : ["auto"]).map((g) => <option key={g} value={g}>{g === "auto" ? "auto (самый быстрый)" : g}</option>)}
          </select>
          <button className={`btn ${tgs?.enabled ? "" : "pri"}`} disabled={!tgs || (!tgs.enabled && !tgs.groups.length)} onClick={() => tg(!tgs?.enabled)}>{tgs?.enabled ? "Выключить" : "Включить"}</button>
        </div>
        <div className="sub" style={{ marginTop: 8 }}>Приложение Telegram подключается к серверам по IP, а не по домену, поэтому правила для доменов ему не помогают. Здесь через выбранный VPN-узел идут официальные подсети Telegram ({tgs?.cidrs.length ?? 9} шт.) и сайты t.me, telegram.org и др.
          Работает для всех устройств за роутером и для подключённых по WireGuard. Нужен хотя бы один рабочий узел. После обновления один раз выполните на мини-ПК <span className="mono">sudo sh /opt/netpanel/current/deploy/install-singbox.sh</span>.</div>
      </div>
      <div className="card" style={{ marginTop: 16, padding: 16 }}>
        <h3>Добавить узел</h3>
        <div className="sub" style={{ margin: "4px 0 10px" }}>Вставьте ссылку <b>vless://…</b> (tcp / ws / grpc / httpupgrade, TLS или Reality), <b>http(s)://</b> или <b>socks5://</b> прокси,
          либо весь текст WireGuard-конфига (.conf). По одной ссылке в строке. Ключи хранятся только на мини-ПК и в интерфейсе не показываются.</div>
        <textarea className="in" value={text} onChange={(e) => setText(e.target.value)} placeholder={"vless://uuid@server:443?type=ws&security=tls&…#имя\nили [Interface] … [Peer] …"} />
        <div style={{ display: "flex", gap: 8, marginTop: 10, alignItems: "center", flexWrap: "wrap" }}>
          <label className="dim">Группа</label><input className="in" style={{ width: 140 }} value={group} maxLength={24} onChange={(e) => setGroup(e.target.value)} />
          <div className="spacer" /><button className="btn pri" disabled={busy || !text.trim()} onClick={add}>Добавить</button>
        </div>
      </div>
    </>
  );
}

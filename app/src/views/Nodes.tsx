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

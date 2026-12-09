import { useState } from "react";
import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import type { RemoteNewPeer } from "../types";
import { Skeleton } from "../ui";
import { fmtAgo, fmtBytes } from "../util";

export default function Remote({ api, toast }: Ctx) {
  const [st, err, reload] = usePoll(() => api.remote(), 4000, [api]);
  const [name, setName] = useState("");
  const [mode, setMode] = useState<"full" | "lan">("full");
  const [endpoint, setEndpoint] = useState<string | null>(null);
  const [port, setPort] = useState<string | null>(null);
  const [fresh, setFresh] = useState<RemoteNewPeer | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<unknown>, ok?: string) => {
    setBusy(true);
    try { await f(); if (ok) toast(ok); reload(); } catch (e) { toast(String((e as Error).message), true); }
    setBusy(false);
  };
  const now = Date.now() / 1000;
  const epVal = endpoint ?? st?.endpoint ?? "";
  const portVal = port ?? String(st?.port ?? 51820);
  const dirty = !!st && (epVal !== st.endpoint || portVal !== String(st.port));
  return (
    <>
      <div className="top"><h1>Удалённый доступ</h1><div className="spacer" />
        {st?.installed && <button className={`btn ${st.active ? "" : "pri"}`} disabled={busy} onClick={() => run(() => api.remotePower(!st.active), st.active ? "Выключено" : "Включено")}>{st.active ? "Выключить" : "Включить"}</button>}
      </div>
      {!st && (err ? <div className="card dim" style={{ padding: 16 }}>{err}</div> : <Skeleton h={140} />)}
      {st && !st.installed && <div className="card" style={{ padding: 16 }}>WireGuard-сервер не установлен. На мини-ПК выполните: <span className="mono">sudo sh /opt/netpanel/current/deploy/install-wg-server.sh</span></div>}
      {st?.installed && (
        <>
          <div className="card" style={{ padding: 16 }}>
            <div className="sub" style={{ marginBottom: 10 }}>
              С телефона или ноутбука из любой сети вы подключаетесь к мини-ПК, и весь трафик проходит через те же правила, что и дома: zapret, прокси и VPN по доменам.
              Чтобы клиент заходил на сайты через ваши обходы, в его конфиге DNS указывает на мини-ПК автоматически.
            </div>
            {st.public_ip === false && <div className="warn" style={{ marginBottom: 10 }}>⚠ Адрес мини-ПК в интернете ({st.wan_ip}) серый: снаружи к нему не подключиться. Нужен белый IP у провайдера.</div>}
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <label className="dim">Адрес снаружи</label>
              <input className="in" style={{ width: 240 }} value={epVal} placeholder={st.wan_ip || "домен или IP"} onChange={(e) => setEndpoint(e.target.value)} />
              <label className="dim">Порт UDP</label>
              <input className="in" style={{ width: 90 }} value={portVal} onChange={(e) => setPort(e.target.value)} />
              <button className="btn" disabled={!dirty || busy} onClick={() => run(async () => { await api.remoteConfig({ endpoint: epVal, port: Number(portVal) }); setEndpoint(null); setPort(null); }, "Сохранено")}>Сохранить</button>
            </div>
            <div className="dim" style={{ marginTop: 6 }}>Если адрес у провайдера меняется, укажите доменное имя с динамическим DNS. Пусто — берётся текущий адрес ({st.wan_ip || "неизвестен"}).</div>
          </div>
          <div className="card" style={{ marginTop: 16 }}><div className="rows">
            <div className="row head r-node"><span /><span>Клиент</span><span>Режим</span><span>Адрес / откуда</span><span className="right">Трафик</span><span /></div>
            {st.peers.map((p) => (
              <div key={p.id} className="row r-node" style={p.enabled ? undefined : { opacity: 0.5 }}>
                <span className={`dot ${p.online ? "ok" : "bad"}`} />
                <span className="ell mono">{p.name}</span>
                <span className="dim">{p.mode === "full" ? "весь трафик" : "только дом"}</span>
                <span className="dim ell mono">{p.ip}{p.endpoint ? ` · ${p.endpoint}` : ""}{p.handshake ? ` · ${fmtAgo(now, p.handshake)}` : ""}</span>
                <span className="right mono">↓{fmtBytes(p.down)} ↑{fmtBytes(p.up)}</span>
                <span className="right" style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
                  <button className="btn sm" onClick={() => run(() => api.remotePatchPeer(p.id, { enabled: !p.enabled }))}>{p.enabled ? "Выкл" : "Вкл"}</button>
                  <button className="btn sm danger" onClick={() => { if (confirm(`Удалить клиента ${p.name}? Его конфиг перестанет работать.`)) run(() => api.remoteDelPeer(p.id), "Клиент удалён"); }}>✕</button>
                </span>
              </div>
            ))}
            {st.peers.length === 0 && <div className="dim" style={{ padding: 16 }}>Клиентов пока нет.</div>}
          </div></div>
          <div className="card" style={{ marginTop: 16, padding: 16 }}>
            <h3>Добавить клиента</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginTop: 8 }}>
              <input className="in" style={{ width: 200 }} placeholder="Например, Телефон" maxLength={40} value={name} onChange={(e) => setName(e.target.value)} />
              <select className="in" value={mode} onChange={(e) => setMode(e.target.value as "full" | "lan")}>
                <option value="full">Весь трафик через мини-ПК</option>
                <option value="lan">Только доступ к домашней сети</option>
              </select>
              <button className="btn pri" disabled={busy || !name.trim()} onClick={() => run(async () => { setFresh(await api.remoteAddPeer(name.trim(), mode)); setName(""); })}>Создать</button>
            </div>
          </div>
        </>
      )}
      {fresh && (
        <div className="drawer-bg" onClick={() => setFresh(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 460 }}>
            <h3>Клиент «{fresh.name}»</h3>
            <div className="sub" style={{ margin: "6px 0 10px" }}>В приложении WireGuard на телефоне: «+» → «Сканировать QR-код». На компьютере сохраните текст как файл .conf и импортируйте.
              <b> Ключ показывается один раз</b> — потом его не посмотреть; потеряли — удалите клиента и создайте заново.</div>
            <img src={fresh.qr} alt="QR" style={{ width: 260, height: 260, background: "#fff", borderRadius: 8, display: "block", margin: "0 auto 10px" }} />
            <textarea className="in" readOnly value={fresh.config} style={{ minHeight: 190 }} onFocus={(e) => e.currentTarget.select()} />
            <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
              <button className="btn" onClick={() => { navigator.clipboard?.writeText(fresh.config); toast("Скопировано"); }}>Копировать</button>
              <div className="spacer" /><button className="btn pri" onClick={() => setFresh(null)}>Готово</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

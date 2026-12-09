import { useEffect, useMemo, useState, useCallback } from "react";
import { Api, loadAuto, loadConf, saveAuto, saveConf, type Conf } from "./api";
import type { ModeState, Options } from "./types";
import BypassSwitch from "./BypassSwitch";
import { Icon } from "./ui";
import Overview from "./views/Overview";
import Domains from "./views/Domains";
import Dns from "./views/Dns";
import Zapret from "./views/Zapret";
import Devices from "./views/Devices";
import Connections from "./views/Connections";
import Nodes from "./views/Nodes";
import Remote from "./views/Remote";
import Events from "./views/Events";
import Settings from "./views/Settings";

const TABS = [
  ["overview", "Обзор"], ["domains", "Домены"], ["dns", "DNS"], ["zapret", "Zapret"], ["devices", "Устройства"],
  ["conns", "Соединения"], ["nodes", "VPN"], ["remote", "Доступ"], ["events", "События"], ["settings", "Настройки"],
] as const;
type Tab = (typeof TABS)[number][0];

export interface Ctx { api: Api; opts: Options | null; toast: (m: string, err?: boolean) => void; reloadOpts: () => void; go: (t: string) => void;
  mode: ModeState | null; reloadMode: () => void; autoMin: number; setAutoMin: (n: number) => void }

export default function App() {
  const [conf, setConf] = useState<Conf>(loadConf);
  const [tab, setTab] = useState<Tab>("overview");
  const [opts, setOpts] = useState<Options | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);
  const [msg, setMsg] = useState<{ m: string; err: boolean; k: number } | null>(null);
  const [optKey, setOptKey] = useState(0);
  const [mode, setModeSt] = useState<ModeState | null>(null);
  const [modeKey, setModeKey] = useState(0);
  const [autoMin, setAuto] = useState(loadAuto);
  const [version, setVersion] = useState("");
  const api = useMemo(() => new Api(conf), [conf]);

  const toast = useCallback((m: string, err = false) => {
    const k = Date.now();
    setMsg({ m, err, k });
    setTimeout(() => setMsg((x) => (x && x.k === k ? null : x)), err ? 5000 : 2600);
  }, []);
  const reloadOpts = useCallback(() => setOptKey((x) => x + 1), []);

  useEffect(() => {
    let alive = true;
    api.options().then((o) => { if (alive) { setOpts(o); setOnline(true); } }).catch(() => alive && setOnline(false));
    return () => { alive = false; };
  }, [api, optKey]);
  useEffect(() => {
    let alive = true;
    const ping = () => api.health().then((h) => { if (alive) { setOnline(true); setVersion(h.version); } }).catch(() => alive && setOnline(false));
    ping();
    const t = setInterval(ping, 8000);
    return () => { alive = false; clearInterval(t); };
  }, [api]);
  useEffect(() => {
    let alive = true;
    const run = () => api.getMode().then((m) => alive && setModeSt(m)).catch(() => alive && setModeSt(null));
    run();
    const t = setInterval(run, 4000);
    return () => { alive = false; clearInterval(t); };
  }, [api, modeKey]);
  const reloadMode = useCallback(() => setModeKey((x) => x + 1), []);
  const setAutoMin = useCallback((n: number) => { saveAuto(n); setAuto(n); }, []);

  const idx = TABS.findIndex(([k]) => k === tab);
  const ctx: Ctx = { api, opts, toast, reloadOpts, go: (t) => setTab(t as Tab), mode, reloadMode, autoMin, setAutoMin };
  return (
    <>
      <div className="aurora"><i /><i /></div>
      <div className="shell">
        <nav className="side">
          <div className="brand"><i />NetPanel</div>
          <div className="navwrap">
            <div className="indicator" style={{ transform: `translateY(${idx * 44}px)` }} />
            {TABS.map(([k, l]) => (
              <button key={k} className={`nav ${tab === k ? "on" : ""}`} onClick={() => setTab(k)}><Icon n={k} />{l}</button>
            ))}
          </div>
          <div className="spacer" />
          <div className="conn-state">
            <span className={`dot ${online === null ? "" : online ? "ok" : "bad"}`} />
            {online === null ? "подключение…" : online ? "роутер на связи" : "нет связи"}
          </div>
        </nav>
        <main className="main">
          <div className="topbar">
            <BypassSwitch api={api} mode={mode} autoMin={autoMin} reload={reloadMode} toast={toast} online={online} />
            <div className="spacer" />
            {version && <span className="ver mono">v{version}</span>}
          </div>
          <div className="page" key={tab}>
            {online === false && tab !== "settings" && (
              <div className="card" style={{ marginBottom: 16, borderColor: "var(--bad)" }}>Нет связи с {conf.url}. Проверьте адрес и токен в «Настройках».</div>
            )}
            {tab === "overview" && <Overview {...ctx} />}
            {tab === "domains" && <Domains {...ctx} />}
            {tab === "dns" && <Dns {...ctx} />}
            {tab === "zapret" && <Zapret {...ctx} />}
            {tab === "devices" && <Devices {...ctx} />}
            {tab === "conns" && <Connections {...ctx} />}
            {tab === "nodes" && <Nodes {...ctx} />}
            {tab === "remote" && <Remote {...ctx} />}
            {tab === "events" && <Events {...ctx} />}
            {tab === "settings" && <Settings {...ctx} conf={conf} onSave={(c) => { saveConf(c); setConf(c); toast("Сохранено"); }} />}
          </div>
        </main>
        {msg && <div key={msg.k} className={`toast ${msg.err ? "err" : ""}`}>{msg.m}</div>}
      </div>
    </>
  );
}

import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { Icon, Seg, Skeleton } from "../ui";
import { fmtRate } from "../util";

export default function Devices({ api, toast }: Ctx) {
  const [devs, err, reload] = usePoll(() => api.devices(), 4000, [api]);
  const set = async (mac: string, p: "smart" | "direct") => {
    try { await api.setPolicy(mac, p); toast(p === "direct" ? "Обход выключен — нажмите «Применить правила»" : "Умный режим для устройства"); reload(); }
    catch (e) { toast(String((e as Error).message), true); }
  };
  if (!devs) return <><div className="top"><h1>Устройства</h1></div>{err ? <div className="dim">{err}</div> : <div className="grid g3"><Skeleton /><Skeleton /><Skeleton /></div>}</>;
  const online = devs.filter((d) => d.online).length;
  return (
    <>
      <div className="top"><h1>Устройства</h1><span className="dim">{online} из {devs.length} в сети</span></div>
      <div className="sub" style={{ marginTop: -12, marginBottom: 16 }}>«Без обхода» — устройство ходит напрямую, мимо zapret и VPN: удобно для рабочего ноутбука и проверок.</div>
      <div className="grid g3">
        {devs.map((d) => (
          <div key={d.mac} className={`card lift devc ${d.online ? "" : "off"}`}>
            <div className="flex"><div className="dev-ic"><Icon n={d.kind === "phone" ? "phone" : d.kind === "tv" ? "tv" : d.kind === "ap" ? "ap" : "pc"} s={20} /></div>
              <div style={{ minWidth: 0, flex: 1 }}><h3 className="ell">{d.name}</h3><div className="sub mono">{d.ip} · {d.mac}</div></div>
              <span className={`dot ${d.online ? "ok" : ""}`} title={d.online ? "в сети" : "не в сети"} /></div>
            <div className="flex sub"><span>↓ <b className="mono" style={{ color: "var(--text)" }}>{fmtRate(d.rx_bps)}</b></span><span>↑ <b className="mono" style={{ color: "var(--text)" }}>{fmtRate(d.tx_bps)}</b></span>
              <span className="spacer" /><span>DNS: <b className="mono" style={{ color: "var(--text)" }}>{d.dns_queries}</b></span></div>
            <Seg value={d.policy} options={[["smart", "Умный"], ["direct", "Без обхода"]]} onChange={(p) => set(d.mac, p)} />
          </div>
        ))}
      </div>
    </>
  );
}

import { useState } from "react";
import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { Icon, Spinner, Switch } from "../ui";
import type { Service } from "../types";

function status(s: Service, master: boolean): [string, string] {
  if (!s.installed) return ["не установлен", "faint"];
  if (!s.enabled) return ["выключен", "dim"];
  if (!master) return ["ждёт: обход выключен кнопкой сверху", "warn"];
  return s.active ? ["работает", "ok"] : ["включён, но не запущен", "bad"];
}

/** Раздельные выключатели служб обхода (zapret и VPN). Работают независимо от кнопки «Обход» сверху. */
export default function ServicesCard({ api, toast, mode }: Ctx) {
  const [d, , reload] = usePoll(() => api.services(), 5000, [api, mode?.mode]);
  const [busy, setBusy] = useState("");
  const toggle = async (s: Service, v: boolean) => {
    setBusy(s.id);
    try { await api.setService(s.id, v); toast(`${s.title}: ${v ? "включён" : "выключен"}`); reload(); }
    catch (e) { toast(String((e as Error).message), true); } finally { setBusy(""); }
  };
  return (
    <div className="card mt">
      <h2>Службы обхода</h2>
      {(d?.items ?? []).map((s) => {
        const [txt, cls] = status(s, d?.master_on ?? true);
        return (
          <div key={s.id} className="flex" style={{ padding: "9px 0", borderTop: "1px solid var(--line)" }}>
            <Icon n={s.id === "vpn" ? "nodes" : "zapret"} s={18} />
            <div style={{ flex: 1, minWidth: 0 }}><b>{s.title}</b>
              <div className="sub" style={{ color: cls === "ok" ? "var(--ok)" : cls === "bad" ? "var(--bad)" : cls === "warn" ? "var(--warn)" : undefined }}>{txt}</div></div>
            {busy === s.id ? <Spinner /> : null}
            <Switch on={s.enabled} disabled={!s.installed || busy === s.id} onChange={(v) => toggle(s, v)} />
          </div>);
      })}
      <div className="sub" style={{ marginTop: 8 }}>На самом мини-ПК то же делает команда <span className="mono">netctl zapret off</span>, <span className="mono">netctl vpn off</span>, <span className="mono">netctl status</span>.</div>
    </div>
  );
}

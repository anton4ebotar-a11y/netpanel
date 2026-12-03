import { useEffect, useState } from "react";
import type { ModeState } from "./types";
import type { Api } from "./api";
import { Switch, Spinner } from "./ui";
import { fmtDur } from "./util";

interface Props { api: Api; mode: ModeState | null; autoMin: number; reload: () => void; toast: (m: string, err?: boolean) => void; online: boolean | null }

/** Одна кнопка «обход вкл/выкл» — на любой странице. Выкл = чистая сеть: службы обхода останавливаются. */
export default function BypassSwitch({ api, mode, autoMin, reload, toast, online }: Props) {
  const [busy, setBusy] = useState(false);
  const [left, setLeft] = useState<number | null>(null);
  useEffect(() => { setLeft(mode?.remaining_s ?? null); }, [mode?.remaining_s, mode?.mode]);
  useEffect(() => {
    if (left === null) return;
    const t = setInterval(() => setLeft((x) => (x === null ? x : Math.max(0, x - 1))), 1000);
    return () => clearInterval(t);
  }, [left === null]);
  useEffect(() => { if (left === 0) { const t = setTimeout(reload, 1500); return () => clearTimeout(t); } }, [left, reload]);

  const on = mode ? mode.bypass_on : true;
  const toggle = async (next: boolean) => {
    setBusy(true);
    try {
      const m = await (next ? api.setMode("smart", null) : api.setMode("direct", autoMin > 0 ? autoMin : null));
      reload();
      const sv = Object.values(m.bypass?.services ?? {});
      if (m.bypass?.error || sv.some((x) => x.startsWith("ошибка"))) toast("Режим переключён, но служба не ответила — смотрите «События»", true);
      else if (!next && sv.length > 0 && sv.every((x) => x === "не установлена")) toast("Обход выключен. Служб обхода на роутере ещё нет — трафик и так идёт напрямую");
      else toast(next ? "Обход включён" : autoMin > 0 ? `Обход выключен на ${autoMin} мин` : "Обход выключен до ручного включения");
    } catch (e) { toast(String((e as Error).message), true); } finally { setBusy(false); }
  };
  const warn = mode?.bypass?.error || Object.values(mode?.bypass?.services ?? {}).some((x) => x.startsWith("ошибка"));
  return (
    <div className={`bypass ${on ? "on" : "off"}`}>
      <div className="bypass-txt">
        <b>{on ? "Обход включён" : "Обход выключен"}</b>
        <span className="sub">
          {!mode ? (online === false ? "нет связи" : "…")
            : warn ? "служба не ответила"
            : on ? "умный режим"
            : left !== null ? <>вернётся через <span className="mono">{fmtDur(left)}</span></> : "до ручного включения"}
        </span>
      </div>
      {busy ? <Spinner /> : null}
      <Switch on={on} disabled={busy || !mode} onChange={toggle} />
    </div>
  );
}

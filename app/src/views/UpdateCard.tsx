import { useEffect, useRef, useState } from "react";
import type { Ctx } from "../App";
import { usePoll } from "../hooks";
import { Icon, Skeleton, Spinner } from "../ui";
import type { UpdateCheck } from "../types";

type Phase = "idle" | "checking" | "installing" | "restarting" | "rolling";

/** Обновление программы одной кнопкой: проверить → обновить → дождаться перезапуска. */
export default function UpdateCard({ api, toast }: Ctx) {
  const [st, err, reload] = usePoll(() => api.updateStatus(), 0, [api]);
  const [res, setRes] = useState<UpdateCheck | null>(null);
  const [phase, setPhase] = useState<Phase>("idle");
  const [confirm, setConfirm] = useState<"" | "apply" | "rollback">("");
  const timer = useRef<number>();
  useEffect(() => () => clearInterval(timer.current), []);

  const check = async () => {
    setPhase("checking");
    try {
      const r = await api.updateCheck();
      setRes(r);
      toast(r.available ? `Доступна версия ${r.latest}` : "Установлена актуальная версия");
    } catch (e) { toast(String((e as Error).message), true); } finally { setPhase("idle"); }
  };

  /** После команды сервер перезапускается: ждём, пока /api/health снова ответит нужной версией. */
  const waitRestart = (want: string) => {
    setPhase("restarting");
    const t0 = Date.now();
    clearInterval(timer.current);
    timer.current = window.setInterval(async () => {
      try {
        const h = await api.health();
        if (h.version === want) {
          clearInterval(timer.current);
          toast(`Готово: работает версия ${h.version}`);
          setPhase("idle"); setRes(null); reload();
          // интерфейс, открытый с самого мини-ПК, обновляется вместе с сервером
          if (window.location.origin === new URL(api.baseUrl).origin) setTimeout(() => window.location.reload(), 700);
        }
      } catch { /* сервер перезапускается */ }
      if (Date.now() - t0 > 120000) {
        clearInterval(timer.current); setPhase("idle");
        toast("Сервер не вернулся за 2 минуты. Если версия не поднимется, он сам откатится на прошлую.", true);
      }
    }, 1500);
  };

  const apply = async () => {
    setConfirm(""); setPhase("installing");
    try { const r = await api.updateApply(); waitRestart(r.version); }
    catch (e) { setPhase("idle"); toast(String((e as Error).message), true); }
  };
  const rollback = async () => {
    setConfirm(""); setPhase("rolling");
    try { const r = await api.updateRollback(); waitRestart(r.version); }
    catch (e) { setPhase("idle"); toast(String((e as Error).message), true); }
  };

  if (!st) return err ? <div className="card dim">{err}</div> : <Skeleton h={120} />;
  const info = res ?? st.last;
  const busy = phase !== "idle";
  return (
    <div className="card" style={{ maxWidth: 520, display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="flex"><Icon n="refresh" s={18} /><b>Обновление программы</b><div className="spacer" />
        <span className="chip direct mono">v{st.current}</span></div>

      {!st.configured && <div className="sub">{st.reason}</div>}
      {st.configured && !info && <div className="sub">Нажмите «Проверить», чтобы узнать, вышла ли новая версия.</div>}
      {st.configured && info && (info.available
        ? <div><span style={{ color: "var(--warn)" }}>Доступна версия <b className="mono">{info.latest}</b></span>
            {info.notes && <div className="upd-notes">{info.notes}</div>}
            <div className="sub">{st.signed ? "Подпись релиза будет проверена." : "Проверка подписи не настроена (проверяется только контрольная сумма)."}</div></div>
        : <div className="sub" style={{ color: "var(--ok)" }}>У вас последняя версия.</div>)}

      {phase === "installing" && <div className="sub flex"><Spinner />Скачиваю и проверяю обновление…</div>}
      {phase === "restarting" && <div className="sub flex"><Spinner />Панель перезапускается, это займёт несколько секунд…</div>}
      {phase === "rolling" && <div className="sub flex"><Spinner />Возвращаю прошлую версию…</div>}
      {st.pending && phase === "idle" && <div className="sub">Новая версия ещё проходит проверку запуска; если она не стартует, сервер сам вернётся на прошлую.</div>}

      {confirm === "apply" && info && (
        <div className="flex wrap"><span className="sub">Обновить до {info.latest}? Панель перезапустится на несколько секунд. Интернет не прерывается.</span>
          <button className="btn pri sm" onClick={apply}>Да, обновить</button><button className="btn sm" onClick={() => setConfirm("")}>Отмена</button></div>)}
      {confirm === "rollback" && (
        <div className="flex wrap"><span className="sub">Вернуться на версию {st.previous}?</span>
          <button className="btn pri sm" onClick={rollback}>Да, откатить</button><button className="btn sm" onClick={() => setConfirm("")}>Отмена</button></div>)}

      {!confirm && (
        <div className="flex wrap">
          <button className="btn" disabled={busy || !st.configured} onClick={check}>{phase === "checking" ? <Spinner /> : <Icon n="refresh" s={16} />}Проверить</button>
          {info?.available && <button className="btn pri" disabled={busy} onClick={() => setConfirm("apply")}>Обновить до {info.latest}</button>}
          {st.previous && <button className="btn" disabled={busy} onClick={() => setConfirm("rollback")}>Откатить на {st.previous}</button>}
        </div>)}
    </div>
  );
}

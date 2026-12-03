import { useState } from "react";
import type { Ctx } from "../App";
import { usePoll, useNow } from "../hooks";
import { Icon, Skeleton, Spinner } from "../ui";
import { fmtAgo, fmtDur } from "../util";
import type { Zapret as ZapretT } from "../types";

export default function Zapret({ api, toast }: Ctx) {
  const [z, err, reload] = usePoll(() => api.zapret(), 10000, [api]);
  const [busy, setBusy] = useState("");
  const now = useNow();
  const run = async (k: string, f: () => Promise<ZapretT>, ok: (r: ZapretT) => string) => {
    setBusy(k);
    try { const r = await f(); toast(ok(r)); reload(); } catch (e) { toast(String((e as Error).message), true); } finally { setBusy(""); }
  };
  if (!z) return <><div className="top"><h1>Zapret</h1></div>{err ? <div className="dim">{err}</div> : <Skeleton h={160} />}</>;
  if (!z.installed) return (
    <>
      <div className="top"><h1>Zapret</h1></div>
      <div className="card flex wrap"><Icon n="zapret" s={22} /><div style={{ flex: 1 }}><b>Zapret ещё не установлен на роутере</b>
        <div className="sub">Раздел заработает после установки zapret (следующий этап). Правила доменов можно настраивать уже сейчас — они применятся после установки.</div></div></div>
    </>
  );
  return (
    <>
      <div className="top"><h1>Zapret</h1><div className="spacer" />
        <button className="btn" disabled={!!busy} onClick={() => run("check", api.zapretCheck, (r) => r.update_available ? `Доступна версия ${r.latest}` : "Установлена актуальная версия")}>
          {busy === "check" ? <Spinner /> : <Icon n="refresh" s={16} />}Проверить обновления</button>
        <button className="btn" disabled={!!busy} onClick={() => run("restart", api.zapretRestart, () => "Служба перезапущена")}>
          {busy === "restart" ? <Spinner /> : <Icon n="refresh" s={16} />}Перезапустить</button></div>

      <div className="grid g4">
        <div className="card lift"><h2>Служба</h2><div className="big flex"><span className={`dot ${z.running ? "ok" : "bad"}`} />{z.running ? "Работает" : "Остановлена"}</div>
          <div className="sub">{z.running ? `аптайм ${fmtDur(now - (z.since ?? now))}` : "nfqws не запущен"} · очередь NFQUEUE {z.nfqws_queue}</div></div>
        <div className="card lift"><h2>Версия</h2><div className="big mono">v{z.version}</div>
          <div className="sub">{z.update_available ? <span style={{ color: "var(--warn)" }}>доступна v{z.latest}</span> : "последняя версия"}</div></div>
        <div className="card lift"><h2>Проверка</h2><div className="big" style={{ fontSize: 20 }}>{z.checked ? fmtAgo(now, z.checked) : "не выполнялась"}</div>
          <div className="sub">{z.updated ? `обновлён ${fmtAgo(now, z.updated)}` : "обновлений через панель не было"}</div></div>
        <div className="card lift"><h2>Профили</h2><div className="big">{z.profiles.length}</div><div className="sub">доменов в обходе: {z.profiles.reduce((a, p) => a + p.domains, 0)}</div></div>
      </div>

      {z.update_available && (
        <div className="card mt flex wrap" style={{ borderColor: "color-mix(in srgb, var(--warn) 45%, transparent)" }}>
          <Icon n="zapret" s={22} /><div style={{ flex: 1 }}><b>Вышла версия v{z.latest}</b><div className="sub">Сейчас v{z.version}. Перед обновлением панель сохранит текущие профили; службу придётся перезапустить на пару секунд.</div></div>
          <button className="btn pri" disabled={!!busy} onClick={() => run("upd", api.zapretUpdate, (r) => `Обновлено до v${r.version}`)}>{busy === "upd" ? <Spinner /> : null}Обновить до v{z.latest}</button>
        </div>
      )}

      <h2 className="mt" style={{ marginTop: 26 }}>Профили nfqws</h2>
      <div className="grid g3">
        {z.profiles.map((p) => (
          <div key={p.name} className="card lift devc">
            <div className="flex"><h3 className="mono">{p.name}</h3><span className="spacer" /><span className="tag">{p.domains} дом.</span></div>
            <div className="argbox mono">{p.args}</div>
            <div className="flex sub"><span>срабатываний</span><span className="spacer" /><b className="mono" style={{ color: "var(--text)" }}>{p.hits}</b></div>
          </div>
        ))}
      </div>
      <div className="sub" style={{ marginTop: 14 }}>Редактирование параметров профилей появится вместе с реальным адаптером: пока здесь показывается то, что реально запущено.</div>
    </>
  );
}

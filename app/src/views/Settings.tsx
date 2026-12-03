import { useState } from "react";
import type { Ctx } from "../App";
import { Api, type Conf } from "../api";
import UpdateCard from "./UpdateCard";

export default function Settings(p: Ctx & { conf: Conf; onSave: (c: Conf) => void }) {
  const { conf, onSave, toast, autoMin, setAutoMin } = p;
  const [url, setUrl] = useState(conf.url);
  const [token, setToken] = useState(conf.token);
  const test = async () => {
    try { const h = await new Api({ url, token }).health(); toast(`Подключено, версия API ${h.version}`); }
    catch (e) { toast(String((e as Error).message), true); }
  };
  return (
    <>
      <div className="top"><h1>Настройки</h1></div>
      <div className="card" style={{ maxWidth: 520, display: "flex", flexDirection: "column", gap: 16 }}>
        <div className="field"><label>Адрес API мини-ПК</label><input className="in mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://192.168.1.1:8787" /></div>
        <div className="field"><label>Токен</label><input className="in mono" type="password" value={token} onChange={(e) => setToken(e.target.value)} /></div>
        <div style={{ display: "flex", gap: 8 }}><button className="btn pri" onClick={() => onSave({ url, token })}>Сохранить</button><button className="btn" onClick={test}>Проверить</button></div>
        <div className="sub">API должен быть доступен только из локальной сети или через VPN. Токен задаётся переменной PANEL_TOKEN на мини-ПК.</div>
      </div>

      <h2 style={{ margin: "26px 0 10px" }}>Кнопка «Обход» вверху экрана</h2>
      <div className="card" style={{ maxWidth: 520, display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="field"><label>Когда выключаю обход, вернуть его автоматически через</label>
          <select className="in" value={autoMin} onChange={(e) => setAutoMin(Number(e.target.value))}>
            {[[15, "15 минут"], [30, "30 минут"], [60, "1 час"], [240, "4 часа"], [720, "12 часов"], [0, "никогда (только вручную)"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select></div>
        <div className="sub">Выключенный обход останавливает zapret и VPN-маршрутизацию на роутере: весь трафик идёт напрямую. Настройка хранится в этом приложении.</div>
      </div>

      <h2 style={{ margin: "26px 0 10px" }}>Обновление</h2>
      <UpdateCard {...p} />
    </>
  );
}

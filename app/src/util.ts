export const fmtBytes = (n: number) => {
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
};
export const fmtRate = (bps: number) => {
  const u = ["бит/с", "Кбит/с", "Мбит/с", "Гбит/с"]; let i = 0, n = bps;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
};
export const fmtDur = (s: number) => {
  s = Math.max(0, Math.floor(s));
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
  return d ? `${d}д ${h}ч` : h ? `${h}ч ${m}м` : m ? `${m}м ${String(x).padStart(2, "0")}с` : `${x}с`;
};
export const fmtTime = (t: number) => new Date(t * 1000).toLocaleTimeString("ru-RU");
export const fmtDateTime = (t: number) => new Date(t * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
export const fmtAgo = (now: number, t: number) => { const d = now - t; return d < 5 ? "только что" : `${fmtDur(d)} назад`; };
export const MODE_RU: Record<string, string> = { direct: "Напрямую", zapret: "zapret", vpn: "VPN", block: "Блок" };
export const STATUS_RU: Record<string, string> = { ok: "ок", nxdomain: "нет домена", servfail: "сбой сервера", timeout: "таймаут", blocked: "заблокирован" };
export const DNS_MODE_RU: Record<string, [string, string]> = {
  load_balance: ["По очереди", "запросы распределяются между серверами"],
  parallel: ["Самый быстрый ответ", "спрашиваем все серверы сразу, берём первый ответ"],
  fastest_addr: ["Самый быстрый IP", "из ответов берём адрес с лучшим пингом"],
};
export const cls = (...a: (string | false | null | undefined)[]) => a.filter(Boolean).join(" ");

export const NODE_STATE_RU: Record<string, [string, string]> = {
  ok: ["работает", "ok"],
  ip_blocked: ["адрес заблокирован", "bad"],
  cut: ["обрыв 16–32 КБ", "bad"],
  down: ["не отвечает", "bad"],
  unknown: ["не проверен", ""],
};

import type {
  Service, ServicesState, UpdateCheck, UpdateStatus, Conn, Device, DnsConfig, DnsQuery, DnsStats, DnsTest, EventT, Mode, ModeState, Node, Options, Overview, Route, System, Zapret, AutotuneResult, SelfCheckItem, TelegramState, TgwsState, CallsState, RemoteState, RemoteNewPeer, Policy, Sub, VpnState,
} from "./types";

export interface Conf { url: string; token: string }
const KEY = "netpanel.conf";

export function loadConf(): Conf {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) || "");
    if (v?.url) return v;
  } catch { /* ignore */ }
  return { url: defaultUrl(), token: "dev-token" };
}
/** Если интерфейс открыт с самого мини-ПК (по http), API находится по тому же адресу. */
function defaultUrl(): string {
  const l = window.location;
  const dev = ["5173", "4173", "1420"].includes(l.port) || l.hostname === "tauri.localhost";
  return l.protocol.startsWith("http") && !dev ? l.origin : "http://127.0.0.1:8787";
}
const AUTO_KEY = "netpanel.autoReturn";
/** На сколько минут отключать обход кнопкой (0 = пока не верну). */
export function loadAuto(): number {
  try { const n = Number(localStorage.getItem(AUTO_KEY)); if (Number.isFinite(n) && n >= 0 && n <= 720) return localStorage.getItem(AUTO_KEY) === null ? 60 : n; } catch { /* ignore */ }
  return 60;
}
export function saveAuto(n: number) { try { localStorage.setItem(AUTO_KEY, String(n)); } catch { /* ignore */ } }
export function saveConf(c: Conf) {
  try { localStorage.setItem(KEY, JSON.stringify(c)); } catch { /* ignore */ }
}

export class Api {
  constructor(private c: Conf) {}
  get baseUrl() { return this.c.url; }
  private async req<T>(path: string, init: RequestInit = {}): Promise<T> {
    const r = await fetch(this.c.url.replace(/\/$/, "") + path, {
      ...init,
      headers: { Authorization: `Bearer ${this.c.token}`, "Content-Type": "application/json", ...(init.headers || {}) },
    });
    if (!r.ok) {
      let d = r.statusText;
      try { const j = await r.json(); d = j.detail ?? d; } catch { /* ignore */ }
      if (r.status === 401) d = "неверный токен (см. «Настройки»)";
      throw new Error(`${r.status}: ${typeof d === "string" ? d : JSON.stringify(d)}`);
    }
    return r.json();
  }
  private post = <T,>(p: string, body?: unknown) => this.req<T>(p, body === undefined ? { method: "POST" } : { method: "POST", body: JSON.stringify(body) });
  health = () => this.req<{ ok: boolean; mode: string; version: string }>("/api/health");
  options = () => this.req<Options>("/api/options");
  overview = () => this.req<Overview>("/api/overview");
  system = () => this.req<System>("/api/system");
  getMode = () => this.req<ModeState>("/api/mode");
  setMode = (mode: "smart" | "direct", minutes: number | null) =>
    this.req<ModeState>("/api/mode", { method: "PUT", body: JSON.stringify({ mode, minutes }) });

  services = () => this.req<ServicesState>("/api/services");
  setService = (id: string, enabled: boolean) => this.req<Service>(`/api/services/${id}`, { method: "PUT", body: JSON.stringify({ enabled }) });
  updateStatus = () => this.req<UpdateStatus>("/api/update/status");
  updateCheck = () => this.post<UpdateCheck>("/api/update/check");
  updateApply = () => this.post<{ ok: boolean; version: string; restarting: boolean }>("/api/update/apply");
  updateRollback = () => this.post<{ ok: boolean; version: string; restarting: boolean }>("/api/update/rollback");

  routes = (q = "", mode = "") => this.req<Route[]>(`/api/routes?q=${encodeURIComponent(q)}${mode ? `&mode=${mode}` : ""}`);
  putRoute = (domain: string, body: { mode: Mode; target: string | null; dns: string | null; note: string; minutes?: number | null; policy?: Policy }) =>
    this.req<Route>(`/api/routes/${encodeURIComponent(domain)}`, { method: "PUT", body: JSON.stringify(body) });
  putRouteDns = (domain: string, dns: string | null) =>
    this.req<Route>(`/api/routes/${encodeURIComponent(domain)}/dns`, { method: "PUT", body: JSON.stringify({ dns }) });
  delRoute = (d: string) => this.req(`/api/routes/${encodeURIComponent(d)}`, { method: "DELETE" });
  autotune = (d: string, minutes?: number | null) => this.post<AutotuneResult>(`/api/routes/${encodeURIComponent(d)}/autotune`, minutes ? { minutes } : undefined);
  calls = () => this.req<CallsState>("/api/zapret/calls");
  setCalls = (strategy: string | null) => this.req<CallsState>("/api/zapret/calls", { method: "PUT", body: JSON.stringify({ strategy }) });
  tgws = () => this.req<TgwsState>("/api/tgws");
  setTgws = (enabled: boolean, mode: "ws" | "cf", interfaces: string) => this.req<TgwsState>("/api/tgws", { method: "PUT", body: JSON.stringify({ enabled, mode, interfaces }) });
  tgwsCheck = () => this.post<{ ok: boolean; output: string }>("/api/tgws/check");
  telegram = () => this.req<TelegramState>("/api/telegram");
  setTelegram = (enabled: boolean, group: string) => this.req<TelegramState>("/api/telegram", { method: "PUT", body: JSON.stringify({ enabled, group }) });
  zapretSelfcheck = () => this.post<{ checks: SelfCheckItem[] }>("/api/zapret/selfcheck");
  probe = (d: string) => this.post<Route>(`/api/routes/${encodeURIComponent(d)}/probe`);

  nodes = () => this.req<Node[]>("/api/nodes");
  remote = () => this.req<RemoteState>("/api/remote");
  remoteConfig = (body: { endpoint?: string; port?: number }) => this.req<RemoteState>("/api/remote", { method: "PUT", body: JSON.stringify(body) });
  remotePower = (enabled: boolean) => this.req<RemoteState>("/api/remote/power", { method: "PUT", body: JSON.stringify({ enabled }) });
  remoteAddPeer = (name: string, mode: "full" | "lan") => this.post<RemoteNewPeer>("/api/remote/peers", { name, mode });
  remotePatchPeer = (id: string, body: { name?: string; enabled?: boolean }) =>
    this.req<RemoteState>(`/api/remote/peers/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) });
  remoteDelPeer = (id: string) => this.req<RemoteState>(`/api/remote/peers/${encodeURIComponent(id)}`, { method: "DELETE" });
  testNodes = () => this.post<Node[]>("/api/nodes/test");
  importNodes = (text: string, group: string) => this.post<{ added: string[]; note: string }>("/api/nodes/import", { text, group });
  patchNode = (id: string, body: { name?: string; group?: string; enabled?: boolean }) =>
    this.req(`/api/nodes/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) });
  delNode = (id: string) => this.req(`/api/nodes/${encodeURIComponent(id)}`, { method: "DELETE" });
  select = (g: string, n: string) => this.post(`/api/nodes/${encodeURIComponent(g)}/${encodeURIComponent(n)}/select`);
  vpn = () => this.req<VpnState>("/api/vpn");
  vpnTest = (ids?: string[]) => this.post<VpnState & { tested: number }>("/api/vpn/test", { ids: ids ?? null });
  vpnSpeed = (ids?: string[]) => this.post<{ started: number }>("/api/vpn/speed", { ids: ids ?? null });
  vpnSettings = (check_interval_min: number) => this.req("/api/vpn/settings", { method: "PUT", body: JSON.stringify({ check_interval_min }) });
  unpin = (g: string) => this.req(`/api/vpn/pins/${encodeURIComponent(g)}`, { method: "DELETE" });
  addSub = (body: { url: string; name: string; interval_h: number; exclude: string }) => this.post<{ added: number; removed: number; kept: number; skipped: number }>("/api/subs", body);
  patchSub = (id: string, body: Partial<Pick<Sub, "name" | "url" | "interval_h" | "exclude" | "enabled">>) =>
    this.req(`/api/subs/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  refreshSub = (id: string) => this.post<{ ok: boolean; error?: string; added?: number; removed?: number; kept?: number; skipped?: number }>(`/api/subs/${id}/refresh`);
  delSub = (id: string) => this.req(`/api/subs/${id}`, { method: "DELETE" });
  putPool = (name: string, members: string[], order: "fastest" | "ordered") => this.req(`/api/pools/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify({ members, order }) });
  delPool = (name: string) => this.req(`/api/pools/${encodeURIComponent(name)}`, { method: "DELETE" });

  dnsConfig = () => this.req<DnsConfig>("/api/dns/config");
  putDnsConfig = (c: DnsConfig) => this.req<DnsConfig>("/api/dns/config", { method: "PUT", body: JSON.stringify(c) });
  dnsTest = () => this.post<DnsTest[]>("/api/dns/test");
  dnsStats = () => this.req<DnsStats>("/api/dns/stats");
  dnsQueries = (p: { q?: string; status?: string; errors?: boolean; limit?: number }) => {
    const u = new URLSearchParams();
    if (p.q) u.set("q", p.q);
    if (p.status) u.set("status", p.status);
    if (p.errors) u.set("errors", "true");
    u.set("limit", String(p.limit ?? 100));
    return this.req<DnsQuery[]>(`/api/dns/queries?${u}`);
  };

  zapret = () => this.req<Zapret>("/api/zapret");
  zapretCheck = () => this.post<Zapret>("/api/zapret/check");
  zapretUpdate = () => this.post<Zapret>("/api/zapret/update");
  zapretRestart = () => this.post<Zapret>("/api/zapret/restart");

  devices = () => this.req<Device[]>("/api/devices");
  setName = (mac: string, name: string) =>
    this.req(`/api/devices/${encodeURIComponent(mac)}/name`, { method: "PUT", body: JSON.stringify({ name }) });
  setPolicy = (mac: string, policy: "smart" | "direct") =>
    this.req(`/api/devices/${encodeURIComponent(mac)}/policy`, { method: "PUT", body: JSON.stringify({ policy }) });
  events = (limit = 100, kind = "") => this.req<EventT[]>(`/api/events?limit=${limit}${kind ? `&kind=${kind}` : ""}`);
  apply = () => this.post<{ written: string[]; reloaded: string[]; note?: string }>("/api/apply");

  connections(onData: (c: Conn[]) => void, onState: (ok: boolean) => void): () => void {
    let ws: WebSocket | null = null, stop = false, timer: number | undefined;
    const open = () => {
      const u = this.c.url.replace(/^http/, "ws").replace(/\/$/, "") + `/api/connections?token=${encodeURIComponent(this.c.token)}`;
      ws = new WebSocket(u);
      ws.onopen = () => onState(true);
      ws.onmessage = (e) => onData(JSON.parse(e.data));
      ws.onclose = () => { onState(false); if (!stop) timer = window.setTimeout(open, 2000); };
    };
    open();
    return () => { stop = true; clearTimeout(timer); ws?.close(); };
  }
}

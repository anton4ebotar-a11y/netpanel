export type Mode = "direct" | "zapret" | "vpn" | "block";
export interface Probe { ok: boolean; ms: number | null; method: string; at: number; kb?: number | null; detail?: string }
export interface Service { id: "zapret" | "vpn"; title: string; unit: string; installed: boolean; enabled: boolean; active: boolean }
export interface ServicesState { master_on: boolean; items: Service[] }
export type Policy = "soft" | "strict";
export interface Route {
  domain: string; mode: Mode; target: string | null; dns: string | null;
  source: "auto" | "manual"; note: string; probe: Probe | null; updated_at: number;
  expires_at?: number | null; prev?: { mode: Mode; target: string | null; policy?: Policy } | null; policy?: Policy;
}
export interface Node { id: string; name: string; protocol: string; transport: string; server: string; group: string; alive: boolean; latency_ms: number | null; selected: boolean; enabled: boolean;
  sub: string; state: NodeState; ip_ok: boolean | null; kb: number; detail: string; tested_at: number | null; speed_mbps: number | null; speed_at: number | null; speed_detail: string }
export type NodeState = "ok" | "ip_blocked" | "cut" | "down" | "unknown";
export interface Sub { id: string; name: string; url: string; interval_h: number; exclude: string; enabled: boolean; updated_at: number; count: number; error: string; skipped: number; skipped_why?: string[]; userinfo?: { upload?: number; download?: number; total?: number; expire?: number } }
export interface Pool { name: string; members: string[]; order: "fastest" | "ordered"; implicit: boolean; count: number; active: Record<string, string | null> }
export interface VpnGroup { tag: string; target: string; policy: Policy; active: string | null; pinned: string | null; members: string[]; pref: string[] }
export interface VpnState { speed: { running: boolean; done: number; total: number }; running: boolean; interval_min: number; nodes: Node[]; subs: Sub[]; pools: Pool[]; groups: VpnGroup[] }
export interface Conn { id: string; host: string; rule: string; chain: string; up: number; down: number; started: number; client: string }
export interface Options { zapret_profiles: string[]; vpn_groups: string[]; vpn_nodes?: { id: string; name: string }[]; dns_upstreams: string[]; modes: Mode[] }

export interface System {
  uptime_s: number;
  wan: { up: boolean; proto: string; ip: string; mtu: number; link_mbps: number };
  rx_bps: number; tx_bps: number; auto_name?: string; renamed?: boolean;
  cpu: { total: number; cores: number[]; load: number[] };
  ram: { used: number; total: number }; disk: { used: number; total: number };
  temp_c: number | null;
  history: { t: number[]; rx: number[]; tx: number[]; cpu: number[]; ram: number[]; temp: number[] };
}
export interface BypassResult { enabled: boolean; services?: Record<string, string>; error?: string; mock?: boolean }
export interface ModeState {
  mode: "smart" | "direct"; until: number | null; remaining_s: number | null;
  bypass_on: boolean; applied: boolean | null; bypass: BypassResult | null;
}
export interface UpdateStatus {
  current: string; previous: string | null; configured: boolean; reason: string | null; signed: boolean; pending: boolean;
  last: UpdateCheck | null;
}
export interface UpdateCheck { current: string; latest: string; available: boolean; notes: string; signed: boolean }
export interface Overview {
  routes_total: number; by_mode: Record<Mode, number>; manual: number; nodes_alive: number; nodes_total: number;
  dns_errors: number; dns_total: number; mode: ModeState;
}

export interface DnsUpstream { name: string; address: string; enabled: boolean }
export type DnsMode = "load_balance" | "parallel" | "fastest_addr";
export interface DnsConfig { upstreams: DnsUpstream[]; mode: DnsMode; bootstrap: string[]; cache_mb: number; block_ads: boolean }
export type DnsStatus = "ok" | "nxdomain" | "servfail" | "timeout" | "blocked";
export interface DnsQuery {
  time: number; client: string; client_name: string; domain: string; qtype: string; upstream: string;
  answer: string; ms: number | null; status: DnsStatus; cached: boolean;
}
export interface DnsStats {
  total: number; by_status: Record<string, number>; cached: number;
  upstreams: { name: string; queries: number; errors: number; avg_ms: number | null }[];
  top_clients: { client: string; queries: number }[]; top_errors: { domain: string; count: number }[]; note?: string | null;
}
export interface DnsTest { name: string; ok: boolean; ms: number | null }

export interface Zapret {
  installed: boolean; version: string | null; latest: string | null; update_available: boolean; running: boolean;
  since: number | null; checked: number | null; updated: number | null; nfqws_queue: number | null; queue_packets?: number | null;
  profiles: { name: string; args: string; hits: number; domains: number }[];
}
export interface Device {
  mac: string; name: string; ip: string; kind: string; online: boolean; rx_bps: number; tx_bps: number;
  dns_queries: number; policy: "smart" | "direct"; auto_name?: string; renamed?: boolean;
}
export interface EventT { id: number; ts: number; kind: string; text: string }

export interface AutotuneResult { ok: boolean; mode: Mode | null; strategy: string | null; message: string; trace: { strategy: string; ok: boolean; ms: number | null; kb: number | null; detail: string }[] }

export interface RemotePeer { id: string; name: string; ip: string; mode: "full" | "lan"; enabled: boolean; online: boolean; handshake: number | null; endpoint: string; down: number; up: number }
export interface RemoteState { installed: boolean; active: boolean; port: number; endpoint: string; wan_ip: string; public_ip: boolean | null; peers: RemotePeer[] }
export interface RemoteNewPeer { id: string; name: string; config: string; qr: string }

export interface SelfCheckItem { ok: boolean | null; title: string; detail: string }

export interface TelegramState { enabled: boolean; group: string; groups: string[]; active: boolean; cidrs: string[]; domains: string[]; note?: string }

export interface TgwsState { enabled: boolean; mode: "ws" | "cf"; interfaces: string; installed: boolean; running: boolean; detected: string[]; log: string; note: string }

export interface CallsState { active: string | null; catalog: { id: string; title: string }[] }

from typing import Literal, Optional
from pydantic import BaseModel, Field

Mode = Literal["direct", "zapret", "vpn", "block"]


class Probe(BaseModel):
    ok: bool
    ms: Optional[int] = None
    method: str = "https"
    at: float
    kb: Optional[int] = None  # сколько КБ реально скачали при проверке
    detail: str = ""


class Route(BaseModel):
    domain: str
    mode: Mode = "direct"
    target: Optional[str] = None  # zapret profile or vpn group
    dns: Optional[str] = None  # имя DNS-сервера из настроек
    source: Literal["auto", "manual"] = "auto"
    note: str = ""
    probe: Optional[Probe] = None
    updated_at: float = 0
    expires_at: Optional[float] = None  # временное правило: по истечении возвращается прежнее (prev) или удаляется
    prev: Optional[dict] = None  # {"mode","target"} — что было до временного правила
    policy: Literal["soft", "strict"] = "soft"  # для VPN: strict — только узлы пула, soft — при отказе пула любой рабочий узел


class RouteIn(BaseModel):
    mode: Mode
    target: Optional[str] = None
    dns: Optional[str] = None
    note: str = Field(default="", max_length=200)
    minutes: Optional[int] = Field(default=None, ge=1, le=10080)  # временное правило на N минут
    policy: Literal["soft", "strict"] = "soft"


class DnsIn(BaseModel):
    dns: Optional[str] = None


class Node(BaseModel):
    id: str = ""
    name: str
    protocol: str
    transport: str = ""
    server: str
    group: str
    alive: bool
    latency_ms: Optional[int] = None
    selected: bool = False
    enabled: bool = True
    sub: str = ""  # id подписки ("" — добавлен вручную)
    state: str = "unknown"  # ok | ip_blocked | cut | down | unknown
    ip_ok: Optional[bool] = None
    kb: int = 0
    detail: str = ""
    tested_at: Optional[float] = None
    speed_mbps: Optional[float] = None
    speed_at: Optional[float] = None
    speed_detail: str = ""


class NodeImport(BaseModel):
    text: str = Field(max_length=20000)
    group: str = "main"
    name: str = ""  # пусто — имя из ссылки


class NodePatch(BaseModel):
    name: Optional[str] = Field(default=None, max_length=40)
    group: Optional[str] = None
    enabled: Optional[bool] = None


class Connection(BaseModel):
    id: str
    host: str
    rule: str
    chain: str
    up: int
    down: int
    started: float
    client: str = ""


class DnsQuery(BaseModel):
    time: float
    client: str  # IP
    client_name: str = ""
    domain: str
    qtype: str = "A"
    upstream: str
    answer: str = ""
    ms: int | None = None  # None: источник не измеряет задержку (журнал dnsmasq)
    status: Literal["ok", "nxdomain", "servfail", "timeout", "blocked"] = "ok"
    cached: bool = False


class DnsUpstream(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    address: str = Field(min_length=1, max_length=200)  # 1.1.1.1 | tls://... | https://...
    enabled: bool = True


class DnsConfig(BaseModel):
    upstreams: list[DnsUpstream]
    # load_balance — по очереди, parallel — берём самый быстрый ответ, fastest_addr — самый быстрый IP
    mode: Literal["load_balance", "parallel", "fastest_addr"] = "parallel"
    bootstrap: list[str] = ["77.88.8.8", "1.1.1.1"]
    cache_mb: int = Field(default=64, ge=0, le=1024)
    block_ads: bool = False


def default_dns() -> DnsConfig:
    return DnsConfig(upstreams=[
        DnsUpstream(name="provider", address="dhcp"),
        DnsUpstream(name="doh-cloudflare", address="https://cloudflare-dns.com/dns-query"),
        DnsUpstream(name="doh-quad9", address="https://dns.quad9.net/dns-query"),
        DnsUpstream(name="dot-yandex", address="tls://common.dot.dns.yandex.net", enabled=False),
    ])


class Device(BaseModel):
    mac: str
    name: str
    ip: str
    kind: str = "pc"
    online: bool = True
    rx_bps: int = 0
    tx_bps: int = 0
    dns_queries: int = 0
    policy: Literal["smart", "direct"] = "smart"
    auto_name: str = ""  # имя до переименования (из DHCP)
    renamed: bool = False


class NameIn(BaseModel):
    name: str = Field("", max_length=40)  # пустое имя = вернуть автоматическое


class PolicyIn(BaseModel):
    policy: Literal["smart", "direct"]


class ServiceIn(BaseModel):
    enabled: bool


class ModeIn(BaseModel):
    mode: Literal["smart", "direct"]
    minutes: Optional[int] = Field(default=None, ge=1, le=720)


class Event(BaseModel):
    id: int
    ts: float
    kind: str
    text: str


class RemoteConfigIn(BaseModel):
    endpoint: Optional[str] = Field(default=None, max_length=253)
    port: Optional[int] = None


class RemotePowerIn(BaseModel):
    enabled: bool


class RemotePeerIn(BaseModel):
    name: str = Field(max_length=40)
    mode: Literal["full", "lan"] = "full"


class RemotePeerPatch(BaseModel):
    name: Optional[str] = Field(default=None, max_length=40)
    enabled: Optional[bool] = None


class AutotuneIn(BaseModel):
    minutes: Optional[int] = Field(default=None, ge=1, le=10080)


class TelegramIn(BaseModel):
    enabled: bool
    group: str = Field("auto", max_length=24)


class TgwsIn(BaseModel):
    enabled: bool
    mode: Literal["ws", "cf"] = "ws"  # ws — WebSocket к серверам Telegram; cf — через Cloudflare-домены (если IP Telegram заблокированы)
    interfaces: str = Field("", max_length=120)  # через запятую; пусто = определить автоматически


class CallsIn(BaseModel):
    strategy: Optional[str] = Field(None, max_length=8)  # None — выключить


class SubIn(BaseModel):
    url: str = Field(max_length=2000)
    name: str = Field(default="", max_length=40)
    interval_h: int = Field(default=12, ge=1, le=168)
    exclude: str = Field(default="", max_length=200)


class SubPatch(BaseModel):
    name: Optional[str] = Field(default=None, max_length=40)
    url: Optional[str] = Field(default=None, max_length=2000)
    interval_h: Optional[int] = Field(default=None, ge=1, le=168)
    exclude: Optional[str] = Field(default=None, max_length=200)
    enabled: Optional[bool] = None


class PoolIn(BaseModel):
    members: list[str] = Field(max_length=500)  # all | node:<id> | sub:<id> | group:<метка>
    order: Literal["fastest", "ordered"] = "fastest"


class TestIn(BaseModel):
    ids: Optional[list[str]] = None  # None — все включённые узлы


class VpnSettingsIn(BaseModel):
    check_interval_min: int = Field(ge=2, le=1440)

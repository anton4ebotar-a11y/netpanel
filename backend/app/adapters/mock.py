import asyncio
import random
import time
import uuid
from collections import deque
from typing import AsyncIterator

from ..models import Connection, Device, DnsConfig, DnsQuery, Node, Probe
from .base import Backend

DOMAINS = ["youtube.com", "googlevideo.com", "discord.com", "github.com", "telegram.org", "ya.ru", "vk.com",
           "twitch.tv", "steamcommunity.com", "openai.com", "rutracker.org", "mcuniverse.ru", "gosuslugi.ru",
           "cdn.discordapp.com", "api.github.com", "i.ytimg.com", "t.me", "mail.ru", "wikipedia.org"]
BLOCKED = ["ads.doubleclick.net", "telemetry.example.com", "tracker.adnetwork.io"]
DEAD = ["old-site.invalid.ru", "nonexistent-host.example", "typo-gogle.com"]

DEVICES = [
    ("a4:83:e7:11:22:01", "Demonyashka-PC", "192.168.1.20", "pc"),
    ("f0:18:98:33:44:02", "Pixel-8", "192.168.1.21", "phone"),
    ("3c:22:fb:55:66:03", "MacBook-Air", "192.168.1.22", "pc"),
    ("d8:3a:dd:77:88:04", "Smart-TV", "192.168.1.30", "tv"),
    ("00:e0:4c:99:aa:05", "Work-Laptop", "192.168.1.40", "pc"),
    ("b8:27:eb:bb:cc:06", "Cudy-AP", "192.168.1.2", "ap"),
]


class MockBackend(Backend):
    zapret_profiles = ["tls-fake", "quic-drop", "yt-split"]

    def __init__(self):
        self._sel = {"auto": "fi-vless-reality", "finland": "fi-vless-reality"}
        self._t0 = time.time()
        self.applied: list[dict] = []
        self._up_names = ["provider", "doh-cloudflare", "doh-quad9"]
        self._up_base = {"provider": 12, "doh-cloudflare": 24, "doh-quad9": 38, "dot-yandex": 18}
        self._dns: deque[DnsQuery] = deque(maxlen=3000)
        self._dns_last = time.time()
        for i in range(400):
            self._dns.append(self._mk_query(time.time() - (400 - i) * 4.5))
        # система
        self._cpu, self._ram, self._temp, self._rx, self._tx = 8.0, 31.0, 47.0, 20e6, 2e6
        self._hist: dict[str, deque] = {k: deque(maxlen=90) for k in ("t", "rx", "tx", "cpu", "ram", "temp")}
        self._hist_last = 0.0
        for i in range(90):
            self._step(time.time() - (90 - i) * 2)
        # zapret
        self._z = {"version": "72.4", "latest": "72.4", "running": True, "since": time.time() - 3 * 86400,
                   "checked": None, "updated": None}

    # ---- DNS ----
    def set_dns(self, cfg: DnsConfig) -> None:
        names = [u.name for u in cfg.upstreams if u.enabled]
        self._up_names = names or ["provider"]
        for n in self._up_names:
            self._up_base.setdefault(n, random.randint(15, 60))

    def _mk_query(self, ts: float) -> DnsQuery:
        dev = random.choice(DEVICES[:5])
        r = random.random()
        up = random.choice(self._up_names)
        status, domain, ans, ms = "ok", random.choice(DOMAINS), "", 0
        cached = random.random() < 0.35
        if r < 0.03:
            status, domain = "blocked", random.choice(BLOCKED)
        elif r < 0.06:
            status, domain = "nxdomain", random.choice(DEAD)
        elif r < 0.075:
            status = "servfail"
        elif r < 0.09:
            status = "timeout"
        if status == "ok":
            ans = f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        ms = 0 if cached and status == "ok" else (
            2000 if status == "timeout" else max(1, int(self._up_base.get(up, 30) * random.uniform(.6, 1.9))))
        return DnsQuery(time=ts, client=dev[2], client_name=dev[1], domain=domain,
                        qtype=random.choice(["A", "A", "A", "AAAA", "HTTPS"]), upstream="cache" if cached and status == "ok" else up,
                        answer=ans, ms=ms, status=status, cached=cached and status == "ok")

    async def dns_log(self, limit: int = 100) -> list[DnsQuery]:
        now = time.time()
        for i in range(min(40, int((now - self._dns_last) * 2))):
            self._dns.append(self._mk_query(now - i * .3))
        self._dns_last = now
        return list(reversed(self._dns))[:limit]

    async def dns_test(self, cfg: DnsConfig) -> list[dict]:
        await asyncio.sleep(.4)
        out = []
        for u in cfg.upstreams:
            ok = random.random() > .08
            out.append({"name": u.name, "ok": ok, "ms": int(self._up_base.get(u.name, 30) * random.uniform(.7, 1.5)) if ok else None})
        return out

    # ---- VPN ----
    async def nodes(self, specs: list[dict]) -> list[Node]:
        from ..vpn import transport_label
        res = []
        for i, sp in enumerate(specs):
            alive = sp.get("enabled", True) and i % 4 != 3
            res.append(Node(id=sp["id"], name=sp["name"], protocol=sp["protocol"], transport=transport_label(sp),
                            server=f"{sp['server']}:{sp['port']}", group=sp["group"], alive=alive,
                            latency_ms=(30 + 7 * i + random.randint(0, 9)) if alive else None, enabled=sp.get("enabled", True)))
        return res

    _wg = {"active": False, "conf": ""}

    async def wg_state(self) -> dict:
        dump = ""
        if self._wg["active"]:
            import re as _re
            keys = _re.findall(r"PublicKey = (\S+)", self._wg["conf"])
            now = int(time.time())
            dump = "srv\tpub\t51820\toff\n" + "".join(f"{k}\t(none)\t203.0.113.7:4000{i}\t10.66.0.{i + 2}/32\t{now - 20 * i}\t{1000 * (i + 1)}\t{5000 * (i + 1)}\toff\n" for i, k in enumerate(keys))
        return {"installed": True, "active": self._wg["active"], "dump": dump}

    async def wg_write(self, conf: str) -> None:
        self._wg["conf"] = conf

    async def wg_power(self, on: bool) -> None:
        self._wg["active"] = on

    async def wan_ip(self) -> str:
        return "95.24.10.20"

    _chosen: dict = None  # тег группы → узел

    async def vpn_status(self) -> dict:
        return {"running": getattr(self, "_vpn_running", True), "chosen": dict(self._chosen or {})}

    async def select_node(self, group: str, name: str) -> bool:
        self._chosen = {**(self._chosen or {}), group: name}
        return True

    async def node_speed(self, specs: list[dict]) -> dict[str, dict]:
        out = {}
        for s in specs:
            n = s["name"].lower()
            if "slow" in n:
                out[s["id"]] = {"mbps": 3.2, "mb": 2.0, "detail": ""}
            elif any(k in n for k in ("dead", "down", "cut")):
                out[s["id"]] = {"mbps": None, "mb": 0.0, "detail": "узел не отвечает"}
            else:
                out[s["id"]] = {"mbps": float(40 + sum(map(ord, s["name"])) % 160), "mb": 30.0, "detail": ""}
        return out

    async def node_health(self, specs: list[dict], targets: list | None = None) -> dict[str, dict]:
        """Имитация: по имени узла — «dead» → адрес заблокирован, «cut» → обрыв на 16–32 КБ, «down» → не отвечает."""
        out = {}
        for s in specs:
            n = s["name"].lower()
            ms = 30 + sum(map(ord, s["name"])) % 120
            if "dead" in n:
                out[s["id"]] = {"state": "ip_blocked", "ip_ok": False, "ip_ms": None, "ms": None, "kb": 0, "detail": "адрес узла недоступен: таймаут"}
            elif "cut" in n:
                out[s["id"]] = {"state": "cut", "ip_ok": True, "ip_ms": 20, "ms": ms, "kb": 16, "detail": "поток оборвался на 16 КБ (блок 16–32 КБ)"}
            elif "down" in n:
                out[s["id"]] = {"state": "down", "ip_ok": True, "ip_ms": 20, "ms": None, "kb": 0, "detail": "узел не отвечает"}
            else:
                out[s["id"]] = {"state": "ok", "ip_ok": None if s["protocol"] in ("wireguard", "hysteria2") else True, "ip_ms": 20, "ms": ms, "kb": 32, "detail": ""}
        return out

    sub_bodies: dict = {}  # url → тело (для тестов)

    async def http_get(self, url: str, via_vpn: bool = False, timeout: float = 20) -> tuple[int, dict, bytes]:
        if url in self.sub_bodies:
            body = self.sub_bodies[url]
            if isinstance(body, Exception):
                raise body
            return 200, {"subscription-userinfo": "upload=1; download=2; total=100; expire=2000000000"}, body
        raise OSError("нет такой подписки в тестовом режиме")

    async def zapret_calls(self) -> str | None:
        return getattr(self, "_calls", None)

    async def zapret_set_calls(self, strategy: str | None) -> None:
        self._calls = strategy

    async def tgws_state(self) -> dict:
        s = getattr(self, "_tgws", {"running": False, "env": {}})
        return {"installed": True, "running": s["running"], "ifaces": ["br-lan", "wg0"],
                "log": "mock: tg-ws-proxy запущен" if s["running"] else ""}

    async def tgws_apply(self, enabled: bool, env: dict[str, str]) -> None:
        self._tgws = {"running": enabled, "env": env}

    async def tgws_check(self, env: dict[str, str]) -> dict:
        return {"ok": True, "output": "mock: DC2 ws ok 41 ms\nmock: DC4 ws ok 55 ms"}

    async def connections(self) -> AsyncIterator[list[Connection]]:
        pool: list[Connection] = []
        while True:
            if len(pool) < 12 and random.random() < 0.7:
                h = random.choice(DOMAINS)
                pool.append(Connection(id=uuid.uuid4().hex[:8], host=h, client=random.choice(DEVICES[:5])[1],
                                       rule=random.choice(["direct", "zapret:tls-fake", "vpn:finland"]),
                                       chain=random.choice(["direct", "zapret", "fi-vless-reality"]),
                                       up=0, down=0, started=time.time()))
            if pool and random.random() < 0.3:
                pool.pop(random.randrange(len(pool)))
            for c in pool:
                c.up += random.randint(0, 20_000)
                c.down += random.randint(0, 400_000)
            yield [c.model_copy() for c in pool]
            await asyncio.sleep(1)

    async def devices(self) -> list[Device]:
        out = []
        for i, (mac, name, ip, kind) in enumerate(DEVICES):
            online = i != 3 or int(time.time() / 60) % 2 == 0
            out.append(Device(mac=mac, name=name, ip=ip, kind=kind, online=online,
                              rx_bps=int(random.uniform(1e5, 9e6)) if online and kind != "ap" else 0,
                              tx_bps=int(random.uniform(1e4, 9e5)) if online and kind != "ap" else 0,
                              dns_queries=sum(1 for q in self._dns if q.client == ip)))
        return out

    async def probe(self, domain: str) -> Probe:
        ok = random.random() > 0.2
        kb = random.randint(34, 90) if ok else random.randint(14, 17)
        return Probe(ok=ok, ms=random.randint(30, 400) if ok else None, at=time.time(), method="tls+32k" if ok else "tls+data",
                     kb=kb, detail="" if ok else f"данные застряли на {kb} КБ")

    bypass = True
    _svc = {"zapret": {"installed": True, "enabled": True}, "vpn": {"installed": True, "enabled": True}}
    _svc_title = {"zapret": "Zapret (обход DPI)", "vpn": "VPN (sing-box)"}

    async def set_bypass(self, enabled: bool) -> dict:
        self.bypass = enabled
        return {"enabled": enabled, "services": {"zapret2": "ok", "sing-box": "ok"}, "mock": True}

    async def services(self) -> list[dict]:
        return [{"id": k, "title": self._svc_title[k], "unit": k, **v, "active": v["installed"] and v["enabled"] and self.bypass}
                for k, v in self._svc.items()]

    async def set_service(self, sid: str, enabled: bool, run: bool) -> dict:
        self._svc[sid]["enabled"] = enabled
        return next(x for x in await self.services() if x["id"] == sid)

    async def apply(self, files: dict[str, str]) -> dict:
        self.applied.append(files)
        return {"written": sorted(files), "reloaded": ["sing-box", "zapret", "adguard"], "mock": True}

    # ---- система ----
    def _step(self, ts: float) -> None:
        w = lambda v, lo, hi, s: min(hi, max(lo, v + random.uniform(-s, s)))
        self._cpu, self._ram, self._temp = w(self._cpu, 2, 70, 6), w(self._ram, 25, 60, .6), w(self._temp, 40, 66, 1.2)
        self._rx, self._tx = w(self._rx, 1e5, 70e6, 9e6), w(self._tx, 5e4, 8e6, 1e6)
        for k, v in (("t", ts), ("rx", self._rx), ("tx", self._tx), ("cpu", self._cpu), ("ram", self._ram), ("temp", self._temp)):
            self._hist[k].append(round(v, 1))

    async def system(self) -> dict:
        now = time.time()
        if now - self._hist_last >= 1.5:
            self._step(now)
            self._hist_last = now
        total = 8 * 1024 ** 3
        return {
            "uptime_s": int(now - self._t0) + 86400 * 3,
            "wan": {"up": True, "proto": "pppoe", "ip": "203.0.113.7", "mtu": 1492, "link_mbps": 600},
            "rx_bps": int(self._rx), "tx_bps": int(self._tx),
            "cpu": {"total": round(self._cpu, 1), "cores": [round(max(0, min(100, self._cpu + random.uniform(-6, 6))), 1) for _ in range(4)],
                    "load": [round(self._cpu / 40, 2), 0.18, 0.12]},
            "ram": {"used": int(total * self._ram / 100), "total": total},
            "disk": {"used": 9 * 1024 ** 3, "total": 58 * 1024 ** 3},
            "temp_c": round(self._temp, 1),
            "history": {k: list(v) for k, v in self._hist.items()},
        }

    # ---- zapret ----
    async def zapret_info(self) -> dict:
        z = self._z
        return {
            "installed": True, "version": z["version"], "latest": z["latest"],
            "update_available": z["latest"] != z["version"], "running": z["running"],
            "since": z["since"], "checked": z["checked"], "updated": z["updated"], "nfqws_queue": 200,
            "profiles": [
                {"name": "tls-fake", "args": "--filter-tcp=443 --dpi-desync=fake,multidisorder --dpi-desync-fooling=md5sig", "hits": random.randint(100, 900)},
                {"name": "quic-drop", "args": "--filter-udp=443 --dpi-desync=fake --dpi-desync-repeats=6", "hits": random.randint(10, 90)},
                {"name": "yt-split", "args": "--filter-tcp=443 --dpi-desync=multisplit --dpi-desync-split-pos=1,midsld", "hits": random.randint(300, 2000)},
            ],
        }

    async def zapret_selfcheck(self, expected: dict[str, int]) -> list[dict]:
        n = sum(expected.values())
        return [{"ok": True, "title": "Служба zapret2", "detail": "запущена"},
                {"ok": True, "title": "Правила nftables", "detail": "очередь 200 на ppp0"},
                {"ok": True, "title": "Конфиг", "detail": "профили NetPanel на месте"},
                {"ok": n > 0, "title": "Домены в обходе", "detail": f"{n}" if n else "нет ни одного домена: zapret трогает только домены из списков"},
                {"ok": True, "title": "Живой трафик", "detail": "счётчик очереди растёт"}]

    async def zapret_check(self) -> dict:
        await asyncio.sleep(.5)
        self._z["checked"] = time.time()
        self._z["latest"] = "72.5"  # в моке «вышла новая версия»
        return await self.zapret_info()

    async def zapret_update(self) -> dict:
        await asyncio.sleep(.8)
        self._z.update(version=self._z["latest"], updated=time.time(), since=time.time())
        return await self.zapret_info()

    async def zapret_restart(self) -> dict:
        await asyncio.sleep(.4)
        self._z.update(running=True, since=time.time())
        return await self.zapret_info()

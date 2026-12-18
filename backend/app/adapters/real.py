"""Реальный адаптер для мини-ПК.

Уже работает: метрики системы (/proc, /sys), WAN, устройства (ip neigh + аренды dnsmasq),
проверка доступности домена (TLS), тест DNS, отключение/включение обхода (systemctl).
Пока не подключено (вернёт 501 / пустой список): sing-box, AdGuard, zapret.
"""
from __future__ import annotations

import asyncio
import json
from collections import Counter
import os
import re
import shutil
import socket
import ssl
import time
from pathlib import Path
from typing import AsyncIterator

from urllib.parse import quote

from ..vpn import CLASH_ADDR, TEST_URL, transport_label
from ..conntrack import parse as conntrack_parse
from ..dnslog import parse
from ..zapret2 import PLACEHOLDER, calls_state, load_catalog, write_lists
from ..probe import deep_probe, smart_probe
from ..models import Connection, Device, DnsConfig, DnsQuery, Node, Probe
from .base import Backend, NotAvailable

LAN_IFACES = ("enp2s0", "enp3s0", "enp4s0")
LEASES = "/var/lib/misc/dnsmasq.leases"
HIST_LEN = 60


async def _run(*cmd: str, timeout: float = 10) -> tuple[int, str]:
    try:
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    except OSError as e:  # нет такой программы (например, на машине разработчика)
        return 127, str(e)
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        return 124, "timeout"
    return p.returncode or 0, out.decode(errors="replace")


def _atomic(path: Path, content: str, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class RealBackend(Backend):

    @property
    def zapret_profiles(self) -> list[str]:  # порядок = порядок перебора при автоподборе
        try:
            return [s["id"] for s in load_catalog()]
        except (OSError, ValueError):
            return []

    def __init__(self, settings):
        self.s = settings
        self._cpu_prev: tuple[int, int] | None = None
        self._net_prev: tuple[float, int, int] | None = None
        self._rx = self._tx = 0.0
        self._hist: dict[str, list[float]] = {k: [] for k in ("rx", "tx", "cpu", "ram", "temp")}
        self._hist_last = 0.0
        self._dev_prev: dict[str, tuple[float, int, int]] = {}

    # ---- обход и раздельные службы ----
    SERVICES = {"zapret": ("zapret2", "Zapret (обход DPI)"), "vpn": ("sing-box", "VPN (sing-box)")}

    async def _unit(self, sid: str) -> dict:
        unit, title = self.SERVICES[sid]
        rc, _ = await _run("systemctl", "cat", f"{unit}.service")
        if rc != 0:
            return {"id": sid, "title": title, "unit": unit, "installed": False, "enabled": False, "active": False}
        en, _ = await _run("systemctl", "is-enabled", f"{unit}.service")
        ac, _ = await _run("systemctl", "is-active", f"{unit}.service")
        return {"id": sid, "title": title, "unit": unit, "installed": True, "enabled": en == 0, "active": ac == 0}

    async def services(self) -> list[dict]:
        return [await self._unit(s) for s in self.SERVICES]

    async def set_service(self, sid: str, enabled: bool, run: bool) -> dict:
        st = await self._unit(sid)
        if not st["installed"]:
            raise NotAvailable(f"{st['title']}: служба ещё не установлена на роутере")
        cmd = ["enable", "--now"] if enabled and run else ["enable"] if enabled else ["disable", "--now"]
        rc, out = await _run("sudo", "-n", "systemctl", *cmd, f"{st['unit']}.service", timeout=30)
        if rc != 0:
            raise RuntimeError(f"systemctl {' '.join(cmd)}: {out.strip()[-160:]}")
        return await self._unit(sid)

    async def set_bypass(self, enabled: bool) -> dict:
        """Мастер-кнопка: останавливает все службы / запускает те, что включены (enabled)."""
        res: dict[str, str] = {}
        for unit in [x.strip() for x in self.s.bypass_services.split(",") if x.strip()]:
            rc, _ = await _run("systemctl", "cat", f"{unit}.service")
            if rc != 0:
                res[unit] = "не установлена"
                continue
            if enabled:
                en, _ = await _run("systemctl", "is-enabled", f"{unit}.service")
                if en != 0:
                    res[unit] = "выключена отдельно"
                    continue
            rc, out = await _run("sudo", "-n", "systemctl", "start" if enabled else "stop", f"{unit}.service", timeout=30)
            res[unit] = "ok" if rc == 0 else f"ошибка: {out.strip()[-120:]}"
        return {"enabled": enabled, "services": res}

    # ---- система ----
    @staticmethod
    def _read(path: str) -> str:
        try:
            return Path(path).read_text()
        except OSError:
            return ""

    def _cpu(self) -> tuple[float, list[float]]:
        vals = []
        for ln in self._read("/proc/stat").splitlines():
            if ln.startswith("cpu"):
                f = [int(x) for x in ln.split()[1:]]
                vals.append((ln.split()[0], sum(f), f[3] + (f[4] if len(f) > 4 else 0)))
        cur = {n: (t, i) for n, t, i in vals}
        prev = getattr(self, "_cpu_all", {})
        self._cpu_all = cur
        pct = {}
        for n, (t, i) in cur.items():
            pt, pi = prev.get(n, (t, i))
            dt = t - pt
            pct[n] = round(100 * (1 - (i - pi) / dt), 1) if dt > 0 else 0.0
        cores = [v for k, v in sorted(pct.items()) if k != "cpu"]
        return pct.get("cpu", 0.0), cores

    def _mem(self) -> tuple[int, int]:
        m = {}
        for ln in self._read("/proc/meminfo").splitlines():
            k, _, v = ln.partition(":")
            m[k] = int(v.split()[0]) * 1024 if v.strip() else 0
        total = m.get("MemTotal", 0)
        return total - m.get("MemAvailable", 0), total

    def _temp(self) -> float | None:
        best = None
        for p in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
            try:
                v = int(p.read_text()) / 1000
                best = v if best is None else max(best, v)
            except (OSError, ValueError):
                pass
        return best

    @staticmethod
    def _iface_bytes(name: str) -> tuple[int, int] | None:
        for ln in Path("/proc/net/dev").read_text().splitlines()[2:]:
            n, _, rest = ln.partition(":")
            if n.strip() == name:
                f = rest.split()
                return int(f[0]), int(f[8])
        return None

    # ---- WireGuard-сервер ----
    async def wg_state(self) -> dict:
        rc, _ = await _run("systemctl", "cat", "netpanel-wg.service")
        if rc != 0:
            return {"installed": False, "active": False, "dump": ""}
        active = (await _run("systemctl", "is-active", "netpanel-wg.service"))[0] == 0
        dump = ""
        if active:
            rc, out = await _run("sudo", "-n", "wg", "show", "wg0", "dump", timeout=5)
            dump = out if rc == 0 else ""
        return {"installed": True, "active": active, "dump": dump}

    async def wg_write(self, conf: str) -> None:
        d = Path(self.s.wg_dir)
        try:
            d.mkdir(parents=True, exist_ok=True)
            _atomic(d / "wg0.conf", conf, 0o600)
        except OSError as e:
            raise NotAvailable(f"Не удалось записать конфиг WireGuard: {e}")
        if (await _run("systemctl", "is-active", "netpanel-wg.service"))[0] == 0:
            rc, out = await _run("sudo", "-n", "systemctl", "reload", "netpanel-wg.service", timeout=20)
            if rc != 0:
                raise NotAvailable(f"WireGuard не принял конфиг: {out.strip()[-200:]}")

    async def wg_power(self, on: bool) -> None:
        if (await _run("systemctl", "cat", "netpanel-wg.service"))[0] != 0:
            raise NotAvailable("Сервер WireGuard не установлен: sudo sh /opt/netpanel/current/deploy/install-wg-server.sh")
        rc, out = await _run("sudo", "-n", "systemctl", *(("enable", "--now") if on else ("disable", "--now")), "netpanel-wg.service", timeout=30)
        if rc != 0:
            raise NotAvailable(f"Не удалось {'включить' if on else 'выключить'} WireGuard: {out.strip()[-200:]}")

    async def wan_ip(self) -> str:
        ip = (await self._wan()).get("ip", "")
        return "" if ip in ("—", None) else ip

    # ---- VPN: состояние и проверки ----
    _probe_lock: asyncio.Lock | None = None

    async def vpn_status(self) -> dict:
        running = (await _run("systemctl", "is-active", "sing-box.service"))[0] == 0
        chosen: dict[str, str] = {}
        if running:
            try:
                for name, pr in (await self._clash("GET", "/proxies")).json().get("proxies", {}).items():
                    if pr.get("type") == "Selector" and name != "probe":
                        chosen[name] = pr.get("now", "")
            except Exception:
                pass
        return {"running": running, "chosen": chosen}

    async def node_health(self, specs: list[dict], targets: list | None = None) -> dict[str, dict]:
        from ..probe import tcp_check, tunnel_check
        from ..vpn import PROBE_PORT, UDP_PROTOCOLS, is_xhttp
        out: dict[str, dict] = {}

        async def ip_check(sp: dict):
            if sp["protocol"] in UDP_PROTOCOLS:
                return sp["id"], (None, None, "")
            return sp["id"], await asyncio.to_thread(tcp_check, sp["server"], sp["port"])
        ipres = dict(await asyncio.gather(*(ip_check(sp) for sp in specs)))
        todo = []
        for sp in specs:
            ok, ms, why = ipres[sp["id"]]
            base = {"ip_ok": ok, "ip_ms": ms}
            if ok is False:
                out[sp["id"]] = {**base, "state": "ip_blocked", "ms": None, "kb": 0, "detail": f"адрес узла недоступен: {why}"}
            else:
                todo.append((sp, base))
        if not todo:
            return out
        running = (await _run("systemctl", "is-active", "sing-box.service"))[0] == 0
        if any(is_xhttp(sp) for sp, _ in todo) and (await _run("systemctl", "is-active", "xray.service"))[0] != 0:
            rest = []
            for sp, base in todo:
                if is_xhttp(sp):
                    out[sp["id"]] = {**base, "state": "unknown", "ms": None, "kb": 0,
                                     "detail": "Xray-мост для xhttp не запущен: sudo sh /opt/netpanel/current/deploy/install-xray.sh, затем «Применить правила»"}
                else:
                    rest.append((sp, base))
            todo = rest
            if not todo:
                return out

        def probe_port_open() -> bool:
            try:
                socket.create_connection(("127.0.0.1", PROBE_PORT), timeout=1).close()
                return True
            except OSError:
                return False
        reason = ""
        if not running:
            reason = "sing-box не запущен: проверка через туннель невозможна"
        elif not await asyncio.to_thread(probe_port_open):
            reason = "у sing-box нет проверочного входа: нажмите «Применить» или перезапустите sing-box"
        if reason:
            for sp, base in todo:
                out[sp["id"]] = {**base, "state": "unknown", "ms": None, "kb": 0, "detail": reason}
            return out
        if self._probe_lock is None:
            self._probe_lock = asyncio.Lock()
        async with self._probe_lock:  # selector «probe» один: узлы проверяем по очереди
            for sp, base in todo:
                if not await self.select_node("probe", sp["name"]):
                    out[sp["id"]] = {**base, "state": "unknown", "ms": None, "kb": 0, "detail": "узла нет в конфиге sing-box: нажмите «Применить»"}
                    continue
                r = await asyncio.to_thread(tunnel_check, ("127.0.0.1", PROBE_PORT), [tuple(x) for x in targets] if targets else None)
                out[sp["id"]] = {**base, **r}
        return out

    async def node_speed(self, specs: list[dict]) -> dict[str, dict]:
        from ..probe import speed_check
        from ..vpn import PROBE_PORT
        out: dict[str, dict] = {}
        if (await _run("systemctl", "is-active", "sing-box.service"))[0] != 0:
            return {sp["id"]: {"mbps": None, "mb": 0.0, "detail": "sing-box не запущен"} for sp in specs}
        if self._probe_lock is None:
            self._probe_lock = asyncio.Lock()
        async with self._probe_lock:  # тот же selector «probe», что и у проверок: по очереди
            for sp in specs:
                if not await self.select_node("probe", sp["name"]):
                    out[sp["id"]] = {"mbps": None, "mb": 0.0, "detail": "узла нет в конфиге sing-box: нажмите «Применить правила»"}
                    continue
                out[sp["id"]] = await asyncio.to_thread(speed_check, ("127.0.0.1", PROBE_PORT))
        return out

    async def http_get(self, url: str, via_vpn: bool = False, timeout: float = 20) -> tuple[int, dict, bytes]:
        from ..subscriptions import UA, MAX_BYTES, http_get_socks
        from ..vpn import PROBE_PORT
        if not via_vpn:
            import httpx
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": UA}) as c:
                r = await c.get(url)
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content[:MAX_BYTES]
        st = await self.vpn_status()
        now = st["chosen"].get("auto")
        if not st["running"] or not now:
            raise OSError("VPN не запущен — загрузить через него нельзя")
        if self._probe_lock is None:
            self._probe_lock = asyncio.Lock()
        async with self._probe_lock:
            if not await self.select_node("probe", now):
                raise OSError("не удалось выбрать узел для загрузки")
            return await asyncio.to_thread(http_get_socks, url, ("127.0.0.1", PROBE_PORT), timeout)

    # ---- звонки (UDP/STUN) ----
    CALLS_HELPER = "/usr/local/lib/netpanel/zapret-calls.sh"

    async def zapret_calls(self) -> str | None:
        try:
            return calls_state((self._zdir / "config").read_text(encoding="utf-8"))
        except OSError:
            return None

    async def zapret_set_calls(self, strategy: str | None) -> None:
        if not self._zapret_installed():
            raise NotAvailable("zapret2 не установлен")
        if not Path(self.CALLS_HELPER).exists():
            raise NotAvailable("Нет помощника для звонков: sudo sh /opt/netpanel/current/deploy/setup-services.sh")
        rc, out = await _run("sudo", "-n", self.CALLS_HELPER, strategy or "off", timeout=45)
        if rc != 0:
            raise NotAvailable(f"Не удалось применить: {out.strip()[-300:] or rc}")

    # ---- Telegram через tg-ws-proxy ----
    TGWS_BIN = "/usr/local/bin/tg-ws-proxy"
    TGWS_UNIT = "tg-ws-proxy.service"

    @staticmethod
    def _lan_ifaces_from(ip_json: str) -> list[str]:
        """Интерфейсы с «домашним» IPv4-адресом (LAN, WireGuard), без WAN, loopback, контейнеров и аварийного порта."""
        out: list[str] = []
        try:
            for d in json.loads(ip_json):
                name = d.get("ifname", "")
                if not name or name == "lo" or name.startswith(("ppp", "docker", "veth", "virbr", "tun", "tailscale")):
                    continue
                for a in d.get("addr_info", []):
                    ip = a.get("local", "")
                    if a.get("family") == "inet" and ip.startswith(("192.168.", "10.")) and not ip.startswith("192.168.99."):
                        out.append(name)
                        break
        except (ValueError, TypeError, AttributeError):
            return []
        return out

    async def tgws_state(self) -> dict:
        installed = Path(self.TGWS_BIN).exists() and (await _run("systemctl", "cat", self.TGWS_UNIT))[0] == 0
        running = installed and (await _run("systemctl", "is-active", self.TGWS_UNIT))[0] == 0
        ifaces = self._lan_ifaces_from((await _run("ip", "-j", "-4", "addr"))[1])
        log = ""
        if installed:
            rc, out = await _run("sudo", "-n", "journalctl", "-u", self.TGWS_UNIT, "-n", "30", "--no-pager", "-o", "cat", timeout=8)
            log = out.strip()[-2500:] if rc == 0 else ""
        return {"installed": installed, "running": running, "ifaces": ifaces, "log": log}

    async def tgws_apply(self, enabled: bool, env: dict[str, str]) -> None:
        if not Path(self.TGWS_BIN).exists() or (await _run("systemctl", "cat", self.TGWS_UNIT))[0] != 0:
            raise NotAvailable("tg-ws-proxy не установлен: sudo sh /opt/netpanel/current/deploy/install-tgws.sh")
        try:
            _atomic(Path(self.s.tgws_env), "".join(f"{k}={v}\n" for k, v in sorted(env.items())), 0o600)
        except OSError as e:
            raise NotAvailable(f"Не удалось записать настройки tg-ws-proxy: {e}")
        if enabled:
            for args in (("enable", "--now"), ("restart",)):  # restart — чтобы подхватить новые настройки
                rc, out = await _run("sudo", "-n", "systemctl", *args, self.TGWS_UNIT, timeout=30)
                if rc != 0:
                    raise NotAvailable(f"Не удалось запустить tg-ws-proxy: {out.strip()[-200:]}")
        else:
            rc, out = await _run("sudo", "-n", "systemctl", "disable", "--now", self.TGWS_UNIT, timeout=30)
            if rc != 0:
                raise NotAvailable(f"Не удалось остановить tg-ws-proxy: {out.strip()[-200:]}")

    async def tgws_check(self, env: dict[str, str]) -> dict:
        """Пробный запуск `tg-ws-proxy --transparent --check`: ничего не привязывает и не трогает файрвол."""
        if not Path(self.TGWS_BIN).exists():
            raise NotAvailable("tg-ws-proxy не установлен: sudo sh /opt/netpanel/current/deploy/install-tgws.sh")
        e = {**os.environ, **env}
        try:
            p = await asyncio.create_subprocess_exec(self.TGWS_BIN, "--transparent", "--check", env=e,
                                                     stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(p.communicate(), 75)
        except asyncio.TimeoutError:
            p.kill()
            return {"ok": False, "output": "Проверка не уложилась в 75 секунд"}
        except OSError as ex:
            raise NotAvailable(f"Не удалось запустить проверку: {ex}")
        text = re.sub(r"\x1b\[[0-9;]*m", "", out.decode(errors="replace"))
        return {"ok": p.returncode == 0, "output": text.strip()[-2500:]}

    async def _wan(self) -> dict:
        rc, out = await _run("ip", "-j", "addr", "show", "ppp0")
        if rc == 0:
            try:
                d = json.loads(out)[0]
                ip = next((a["local"] for a in d.get("addr_info", []) if a["family"] == "inet"), None)
                return {"up": bool(ip), "proto": "pppoe", "ip": ip or "—", "mtu": d.get("mtu", 0), "link_mbps": 1000, "iface": "ppp0"}
            except (ValueError, IndexError, KeyError):
                pass
        return {"up": False, "proto": "pppoe", "ip": "—", "mtu": 0, "link_mbps": 1000, "iface": "enp5s0"}

    async def system(self) -> dict:
        now = time.time()
        wan = await self._wan()
        iface = wan["iface"] if wan["up"] else "enp5s0"
        b = self._iface_bytes(iface)
        if b and self._net_prev and now > self._net_prev[0]:
            dt = now - self._net_prev[0]
            self._rx, self._tx = max(0, (b[0] - self._net_prev[1]) / dt), max(0, (b[1] - self._net_prev[2]) / dt)
        if b:
            self._net_prev = (now, b[0], b[1])
        cpu, cores = self._cpu()
        used, total = self._mem()
        temp = self._temp()
        if now - self._hist_last >= 1.5:
            self._hist_last = now
            for k, v in (("rx", self._rx), ("tx", self._tx), ("cpu", cpu), ("ram", 100 * used / total if total else 0), ("temp", temp or 0)):
                self._hist[k].append(round(v, 1))
                del self._hist[k][:-HIST_LEN]
        disk = shutil.disk_usage("/")
        try:
            load = list(os.getloadavg())
        except OSError:
            load = [0, 0, 0]
        up = self._read("/proc/uptime").split()
        return {"uptime_s": int(float(up[0])) if up else 0, "wan": {k: v for k, v in wan.items() if k != "iface"},
                "rx_bps": int(self._rx), "tx_bps": int(self._tx),
                "cpu": {"total": cpu, "cores": cores, "load": [round(x, 2) for x in load]},
                "ram": {"used": used, "total": total}, "disk": {"used": disk.used, "total": disk.total},
                "temp_c": round(temp, 1) if temp is not None else None,
                "history": {k: list(v) for k, v in self._hist.items()}}

    # ---- устройства ----
    def _leases(self) -> dict[str, str]:
        out = {}
        for ln in self._read(LEASES).splitlines():
            f = ln.split()
            if len(f) >= 4:
                out[f[1].lower()] = f[3] if f[3] != "*" else ""
        return out

    async def _traffic(self) -> dict[str, tuple[int, int]]:
        """ip -> (rx_bps, tx_bps) по счётчикам nft (таблица netpanel_acct); считаем скорость между вызовами."""
        rc, out = await _run("sudo", "-n", "nft", "-j", "list", "table", "inet", "netpanel_acct", timeout=5)
        if rc != 0:
            return {}
        try:
            items = json.loads(out)["nftables"]
        except (ValueError, KeyError):
            return {}
        cur: dict[str, list[int]] = {}
        for it in items:
            st = it.get("set")
            if not st or st.get("name") not in ("up", "down"):
                continue
            for el in st.get("elem", []):
                e = el.get("elem") if isinstance(el, dict) else None
                if not e:
                    continue
                cur.setdefault(e["val"], [0, 0])[0 if st["name"] == "down" else 1] = e.get("counter", {}).get("bytes", 0)
        now = time.time()
        prev, t0 = getattr(self, "_tr_prev", ({}, now))
        self._tr_prev = (cur, now)
        dt = now - t0
        if dt < 0.5:  # слишком частый опрос: отдаём прошлые значения
            return getattr(self, "_tr_rate", {})
        rate = {ip: (int(max(0, v[0] - prev.get(ip, v)[0]) * 8 / dt), int(max(0, v[1] - prev.get(ip, v)[1]) * 8 / dt)) for ip, v in cur.items()}
        self._tr_rate = rate
        return rate

    async def devices(self) -> list[Device]:
        names = self._leases()
        res, now = [], time.time()
        traffic = await self._traffic()
        dns_cnt = Counter(q.client for q in await self.dns_log(100000))
        for dev in LAN_IFACES:
            rc, out = await _run("ip", "-j", "neigh", "show", "dev", dev)
            if rc != 0:
                continue
            try:
                rows = json.loads(out)
            except ValueError:
                continue
            for n in rows:
                mac, ip = (n.get("lladdr") or "").lower(), n.get("dst", "")
                if not mac or ":" in ip or "FAILED" in n.get("state", []):
                    continue
                online = any(st in n.get("state", []) for st in ("REACHABLE", "DELAY", "PROBE", "STALE"))
                name = names.get(mac) or ("Cudy (Wi-Fi-роутер)" if ip == "192.168.60.10" else ip)
                kind = "ap" if ip == "192.168.60.10" else "pc"
                rx, tx = traffic.get(ip, (0, 0))
                res.append(Device(mac=mac, name=name, ip=ip, kind=kind, online=online, rx_bps=rx, tx_bps=tx, dns_queries=dns_cnt.get(ip, 0)))
        return res

    # ---- проверки ----
    async def probe(self, domain: str) -> Probe:
        r = await asyncio.to_thread(smart_probe, domain)
        return Probe(ok=r.ok, ms=r.ms, method=r.method, at=time.time(), kb=r.kb, detail=r.detail)

    async def dns_test(self, cfg: DnsConfig) -> list[dict]:
        def one(u) -> dict:
            addr = u.address
            t0 = time.time()
            try:
                if addr == "dhcp":  # DNS провайдера: проверяем системным резолвером
                    socket.getaddrinfo("google.com", 443)
                elif addr.startswith("https://"):
                    host = addr.split("/")[2]
                    socket.create_connection((host.split(":")[0], int(host.split(":")[1]) if ":" in host else 443), timeout=4).close()
                elif addr.startswith("tls://"):
                    host = addr[6:]
                    socket.create_connection((host.split(":")[0], int(host.split(":")[1]) if ":" in host else 853), timeout=4).close()
                else:
                    host = addr.split(":")[0]
                    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                        sk.settimeout(3)
                        sk.sendto(q, (host, 53))
                        sk.recv(512)
                return {"name": u.name, "ok": True, "ms": int((time.time() - t0) * 1000)}
            except OSError:
                return {"name": u.name, "ok": False, "ms": None}
        return await asyncio.gather(*(asyncio.to_thread(one, u) for u in cfg.upstreams if u.enabled))

    # ---- VPN (sing-box) ----
    @property
    def _sbdir(self) -> Path:
        return Path(self.s.singbox_dir)

    async def _clash(self, method: str, path: str, **kw):
        import httpx
        sec = self._clash_secret or self._load_secret()
        async with httpx.AsyncClient(timeout=kw.pop("timeout", 4)) as c:
            return await c.request(method, f"http://{CLASH_ADDR}{path}", headers={"Authorization": f"Bearer {sec}"}, **kw)

    _clash_secret = ""

    def _load_secret(self) -> str:
        try:
            self._clash_secret = json.loads((self._sbdir / "config.json").read_text())["experimental"]["clash_api"]["secret"]
        except (OSError, ValueError, KeyError):
            pass
        return self._clash_secret

    async def nodes(self, specs: list[dict]) -> list[Node]:
        running = (await _run("systemctl", "is-active", "sing-box.service"))[0] == 0
        alive: dict[str, int | None] = {}
        chosen: dict[str, str] = {}
        if running:
            try:
                data = (await self._clash("GET", "/proxies")).json().get("proxies", {})
                for name, pr in data.items():
                    hist = pr.get("history") or []
                    if hist:
                        alive[name] = hist[-1].get("delay") or None
                    if pr.get("type") == "Selector":
                        chosen[name] = pr.get("now", "")
            except Exception:
                pass
        res = []
        for sp in specs:
            lat = alive.get(sp["name"])
            res.append(Node(id=sp["id"], name=sp["name"], protocol=sp["protocol"], transport=transport_label(sp),
                            server=f"{sp['server']}:{sp['port']}", group=sp["group"], alive=bool(lat) and sp.get("enabled", True),
                            latency_ms=lat or None, selected=chosen.get(sp["group"]) == sp["name"], enabled=sp.get("enabled", True)))
        return res

    async def probe_nodes(self, specs: list[dict]) -> None:
        """Замер задержки каждого узла через sing-box (Clash API): результат попадает в history и виден в nodes()."""
        async def one(name: str):
            try:
                await self._clash("GET", f"/proxies/{quote(name, safe='')}/delay", params={"url": TEST_URL, "timeout": 5000}, timeout=8)
            except Exception:
                pass
        await asyncio.gather(*(one(s["name"]) for s in specs if s.get("enabled", True)))

    async def select_node(self, group: str, name: str) -> bool:
        try:
            r = await self._clash("PUT", f"/proxies/{quote(group, safe='')}", json={"name": name})
            return r.status_code < 300
        except Exception:
            return False  # sing-box не запущен: выбор сохранён в панели и применится при старте

    def set_dns(self, cfg: DnsConfig) -> None:
        self._dns_cfg = cfg

    def _upstream_names(self) -> dict[str, str]:
        out = {}
        for u in getattr(self, "_dns_cfg", None).upstreams if getattr(self, "_dns_cfg", None) else []:
            host = u.address.split("://")[-1].split("/")[0].split(":")[0]
            out[host] = u.name
        return out

    def _client_names(self) -> dict[str, str]:
        names = {"127.0.0.1": "мини-ПК", "192.168.60.10": "Cudy (Wi-Fi)"}
        for ln in self._read(LEASES).splitlines():
            f = ln.split()
            if len(f) >= 4 and f[3] != "*":
                names[f[2]] = f[3]
        return names

    async def dns_log_status(self) -> str | None:
        p = Path(self.s.dns_log)
        try:
            with open(p, "rb"):
                return None
        except FileNotFoundError:
            return f"Журнал DNS не включён. Выполните на мини-ПК один раз: sudo sh /opt/netpanel/current/deploy/enable-dns-log.sh"
        except PermissionError:
            return f"Нет доступа к {p}: повторите sudo sh /opt/netpanel/current/deploy/enable-dns-log.sh"

    async def dns_log(self, limit: int = 100) -> list[DnsQuery]:
        p = Path(self.s.dns_log)
        try:
            st = p.stat()
            key = (st.st_mtime_ns, st.st_size, int(time.time() // 5))
            if getattr(self, "_dl_key", None) != key:
                with open(p, "rb") as f:
                    f.seek(max(0, st.st_size - 4 * 1024 * 1024))  # последние ~4 МБ: хватает на десятки тысяч запросов
                    data = f.read().decode("utf-8", "replace").splitlines()
                self._dl = parse(data, names=self._client_names(), upstream_names=self._upstream_names())
                self._dl_key = key
            return self._dl[:limit]
        except OSError:
            return []

    async def connections(self) -> AsyncIterator[list[Connection]]:
        first: dict[str, float] = {}
        while True:
            rc, out = await _run("sudo", "-n", "cat", "/proc/net/nf_conntrack", timeout=5)
            res: list[Connection] = []
            if rc == 0:
                now = time.time()
                hosts: dict[str, str] = {}
                for q in await self.dns_log(100000):  # новые первыми: самое свежее имя для IP
                    for ip in q.answer.split(", "):
                        hosts.setdefault(ip.strip(), q.domain)
                names = self._client_names()
                rows = conntrack_parse(out)
                for c in rows:
                    first.setdefault(c["id"], now)
                    res.append(Connection(id=c["id"], host=hosts.get(c["dst"], c["dst"]) + ("" if c["dport"] in (443, 80) else f":{c['dport']}"),
                                          rule="", chain="", up=c["up"], down=c["down"], started=first[c["id"]],
                                          client=names.get(c["client"], c["client"])))
                live = {c["id"] for c in rows}
                for k in [k for k in first if k not in live]:
                    del first[k]
                res.sort(key=lambda c: -(c.up + c.down))
            yield res[:300]
            await asyncio.sleep(2)

    @property
    def _zdir(self) -> Path:
        return Path(self.s.zapret_dir)

    def _zapret_installed(self) -> bool:
        return (self._zdir / "binaries" / "my" / "nfqws2").exists() or (self._zdir / "nfq2" / "nfqws2").exists()

    async def _apply_zapret(self, files: dict[str, str]) -> dict:
        if not self._zapret_installed():
            return {"written": [], "reloaded": [], "note": "zapret2 не установлен: правила сохранены в панели, но не применены"}
        written = write_lists(str(self._zdir / "ipset"), load_catalog(), files)
        rc, out = await _run("sudo", "-n", "systemctl", "reload", "zapret2.service", timeout=15)
        # reload не нужен, если служба остановлена (выключена кнопкой): списки применятся при её запуске
        return {"written": written, "reloaded": ["zapret2"] if rc == 0 else [],
                "note": "" if rc == 0 else "списки записаны; служба zapret2 сейчас не запущена"}

    async def apply(self, files: dict[str, str]) -> dict:
        z = await self._apply_zapret(files)
        v = await self._apply_vpn(files)
        notes = [x for x in (z.get("note"), v.get("note")) if x]
        return {**z, "vpn": v, "note": "; ".join(notes)}

    async def _apply_vpn(self, files: dict[str, str]) -> dict:
        if not shutil.which("sing-box") and not Path("/usr/local/bin/sing-box").exists():
            return {"note": "sing-box не установлен: VPN-правила сохранены, но не применены (sudo sh /opt/netpanel/current/deploy/install-singbox.sh)"}
        d = self._sbdir
        try:
            d.mkdir(parents=True, exist_ok=True)
            for rel, content in files.items():
                if rel.startswith("singbox/vpn-") and rel.endswith(".json"):
                    _atomic(d / Path(rel).name, content, 0o644)
            for old in d.glob("vpn-*.json"):  # группы, у которых больше нет правил
                if f"singbox/{old.name}" not in files:
                    old.unlink()
            cfg = d / "config.json"
            new = d / "config.json.new"
            _atomic(new, files["singbox/config.json"], 0o600)
        except OSError as e:
            return {"note": f"sing-box: не удалось записать конфиг: {e}"}
        xnote = await self._apply_xray(files.get("xray/config.json", ""))
        sb = shutil.which("sing-box") or "/usr/local/bin/sing-box"
        rc, out = await _run(sb, "check", "-c", str(new), timeout=20)
        if rc != 0:
            new.unlink(missing_ok=True)
            return {"note": f"sing-box: конфиг не прошёл проверку, оставлен прежний ({out.strip().splitlines()[-1] if out.strip() else rc})", "error": True}
        os.replace(new, cfg)
        self._clash_secret = ""
        notes = [xnote] if xnote else []
        rc, _ = await _run("sudo", "-n", "systemctl", "reload", "sing-box.service", timeout=15)
        if rc != 0:
            notes.append("служба sing-box не запущена, конфиг применится при её включении")
        if "policy/tg-vpn" in files:  # подсети Telegram перехватываются только при включённом «Telegram через VPN»
            await _run("sudo", "-n", "/usr/local/lib/netpanel/vpn-net.sh", "tg", "on" if files["policy/tg-vpn"] == "1" else "off", timeout=10)
        dn = await self._apply_dnsmasq(files.get("dnsmasq/netpanel-vpn.conf", ""))
        if dn:
            notes.append(dn)
        return {"note": "; ".join(notes)}

    async def _apply_xray(self, content: str) -> str:
        """Xray-мост для xhttp-узлов: пишет конфиг, проверяет и перезапускает службу только при изменении."""
        xr = shutil.which("xray") or "/usr/local/bin/xray"
        active = (await _run("systemctl", "is-active", "xray.service"))[0] == 0
        if not content:  # xhttp-узлов нет: мост не нужен
            if active:
                await _run("sudo", "-n", "systemctl", "stop", "xray.service", timeout=20)
            return ""
        if not Path(xr).exists():
            return "xhttp-узлы: Xray не установлен (sudo sh /opt/netpanel/current/deploy/install-xray.sh)"
        d = Path(self.s.xray_dir)
        cfg, new = d / "config.json", d / "config.new.json"  # Xray берёт формат по расширению: .json обязательно
        try:
            d.mkdir(parents=True, exist_ok=True)
            old = cfg.read_text() if cfg.exists() else ""
            if old == content and active:
                return ""
            _atomic(new, content, 0o600)
        except OSError as e:
            return f"Xray: не удалось записать конфиг: {e}"
        rc, out = await _run(xr, "run", "-test", "-format", "json", "-c", str(new), timeout=20)
        if rc != 0:
            new.unlink(missing_ok=True)
            return f"Xray: конфиг не прошёл проверку, оставлен прежний ({out.strip().splitlines()[-1] if out.strip() else rc})"
        os.replace(new, cfg)
        rc, _ = await _run("sudo", "-n", "systemctl", "restart", "xray.service", timeout=30)
        return "" if rc == 0 else "Xray-мост не перезапустился (journalctl -u xray)"

    async def _apply_dnsmasq(self, content: str) -> str:
        p = Path(self.s.dnsmasq_vpn_conf)
        try:
            old = p.read_text()
        except FileNotFoundError:
            return "нет /etc/dnsmasq.d/netpanel-vpn.conf — выполните install-singbox.sh"
        except OSError as e:
            return f"dnsmasq: нет доступа к конфигу ({e})"
        if old == content:
            return ""
        try:
            p.write_text(content)
        except OSError as e:
            return f"dnsmasq: не удалось записать правила ({e})"
        dm = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
        rc, out = await _run(dm, "--test", timeout=10)
        if rc != 0:  # не ломаем DNS всей сети: возвращаем прежний файл
            p.write_text(old)
            return f"dnsmasq не принял правила, откатил ({out.strip().splitlines()[-1] if out.strip() else rc})"
        rc, _ = await _run("sudo", "-n", "systemctl", "restart", "dnsmasq.service", timeout=20)
        return "" if rc == 0 else "dnsmasq не перезапустился"

    def _profile_info(self) -> list[dict]:
        try:
            return [{"name": s["id"], "args": s["args"], "hits": 0, "title": s.get("title", "")} for s in load_catalog()]
        except (OSError, ValueError):
            return []

    @staticmethod
    def _nfq_packets(queue: int = 200) -> int | None:
        """Сколько пакетов прошло через очередь nfqueue (id_sequence); читается без root."""
        try:
            for ln in Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines():
                f = ln.split()
                if len(f) >= 8 and f[0] == str(queue):
                    return int(f[7])
        except (OSError, ValueError):
            pass
        return None

    @staticmethod
    def _clean_version(raw: str | None) -> str | None:
        if not raw:
            return None
        raw = raw.strip()
        return "сборка " + raw.split("version", 1)[1].strip() if "self-built version" in raw else raw

    async def zapret_info(self) -> dict:
        inst = self._zapret_installed()
        ver = running = since = None
        if inst:
            exe = self._zdir / "binaries" / "my" / "nfqws2"
            rc, out = await _run(str(exe), "--version", timeout=5)
            ver = self._clean_version(out.splitlines()[0] if rc == 0 and out else None)
            rc, _ = await _run("systemctl", "is-active", "zapret2.service")
            running = rc == 0
            if running:
                rc, out = await _run("systemctl", "show", "zapret2.service", "-p", "ActiveEnterTimestampMonotonic", "--value")
                try:
                    mono = int(out.strip()) / 1e6
                    up = float(Path("/proc/uptime").read_text().split()[0])
                    since = time.time() - max(0.0, up - mono)
                except (ValueError, OSError):
                    since = None
        return {"installed": inst, "version": ver, "latest": None, "update_available": False, "running": bool(running),
                "since": since, "checked": None, "updated": None, "nfqws_queue": 200, "queue_packets": self._nfq_packets(),
                "profiles": self._profile_info()}

    async def zapret_selfcheck(self, expected: dict[str, int]) -> list[dict]:
        res: list[dict] = []

        def add(ok, title, detail):
            res.append({"ok": ok, "title": title, "detail": detail})

        if not self._zapret_installed():
            return [{"ok": False, "title": "zapret2", "detail": "не установлен: sudo sh /opt/netpanel/current/deploy/install-zapret2.sh"}]
        rc, _ = await _run("systemctl", "is-active", "zapret2.service")
        add(rc == 0, "Служба zapret2", "запущена" if rc == 0 else "остановлена (netctl zapret on или переключатель в панели)")
        rc, _ = await _run("pgrep", "-x", "nfqws2")
        add(rc == 0, "Процесс nfqws2", "работает" if rc == 0 else "не найден: journalctl -u zapret2 -n 30")
        rc, out = await _run("sudo", "-n", "nft", "list", "table", "inet", "zapret2", timeout=8)
        if rc != 0:
            add(None, "Правила nftables", "не удалось прочитать (нет права: выполните setup-services.sh) либо таблицы inet zapret2 нет")
        else:
            q = "queue" in out
            add(q, "Правила nftables", "есть, пакеты направляются в nfqws2" if q else "таблица есть, но в очередь ничего не направляется")
        try:
            cfg = (self._zdir / "config").read_text()
            ok = "NetPanel" in cfg and "hostlist-s1.txt" in cfg
            add(ok, "Конфиг zapret2", "профили NetPanel на месте" if ok else "конфиг не от NetPanel: повторите install-zapret2.sh")
        except OSError as e:
            add(False, "Конфиг zapret2", f"не читается: {e}")
        lists = {}
        for sid in (p["name"] for p in self._profile_info()):
            try:
                lines = [x.strip() for x in (self._zdir / "ipset" / f"hostlist-{sid}.txt").read_text().splitlines() if x.strip()]
                lists[sid] = len([x for x in lines if x != PLACEHOLDER])
            except OSError:
                lists[sid] = None
        total = sum(expected.values())
        mismatch = [s for s in lists if (lists[s] or 0) != expected.get(s, 0)]
        if total == 0:
            add(False, "Домены в обходе", "в zapret нет ни одного домена: он обрабатывает только домены из списков. Добавьте домен ниже")
        elif mismatch:
            add(None, "Списки доменов", f"не совпадают с правилами ({', '.join(mismatch)}): нажмите «Применить правила»")
        else:
            add(True, "Списки доменов", f"{total} шт., синхронизированы")
        before = self._nfq_packets()
        if before is None:
            add(None, "Живой трафик", "очередь 200 не найдена в /proc/net/netfilter/nfnetlink_queue (nfqws2 не подключён к очереди)")
        else:
            import ssl
            try:  # пробное TLS-соединение: ClientHello должен пройти через очередь
                ctx = ssl.create_default_context()
                _, w = await asyncio.wait_for(asyncio.open_connection("1.1.1.1", 443, ssl=ctx, server_hostname="one.one.one.one"), 6)
                w.close()
            except Exception:  # noqa: BLE001 — важен сам факт пакетов, а не успех соединения
                pass
            await asyncio.sleep(0.6)
            after = self._nfq_packets() or 0
            add(after > before, "Живой трафик", f"через nfqws2 прошло +{after - before} пакетов" if after > before
                else "счётчик очереди не растёт: правила nft не перехватывают исходящий трафик (проверьте IFACE_WAN=ppp0 и flowoffload)")
        return res

    async def zapret_check(self) -> dict:
        raise NotAvailable("zapret2 обновляется вместе с панелью (раздел «Настройки → Обновление»)")

    async def zapret_update(self) -> dict:
        raise NotAvailable("zapret2 обновляется вместе с панелью (раздел «Настройки → Обновление»)")

    async def zapret_restart(self) -> dict:
        if not self._zapret_installed():
            raise NotAvailable("zapret2 не установлен")
        rc, out = await _run("sudo", "-n", "systemctl", "restart", "zapret2.service", timeout=40)
        if rc != 0:
            raise RuntimeError(out.strip()[-200:])
        return await self.zapret_info()

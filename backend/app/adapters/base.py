from abc import ABC, abstractmethod
from typing import AsyncIterator

from ..models import Connection, Device, DnsConfig, DnsQuery, Node, Probe


class NotAvailable(Exception):
    """Операция пока не поддерживается реальным адаптером (-> HTTP 501)."""


class Backend(ABC):
    """Единая точка связи с реальными службами (sing-box, AdGuard, zapret, система)."""

    zapret_profiles: list[str]

    @abstractmethod
    async def nodes(self, specs: list[dict]) -> list[Node]: ...

    @abstractmethod
    async def select_node(self, group: str, name: str) -> bool: ...

    @abstractmethod
    async def dns_log(self, limit: int = 100) -> list[DnsQuery]: ...

    @abstractmethod
    async def dns_test(self, cfg: DnsConfig) -> list[dict]: ...

    async def dns_log_status(self) -> str | None:
        """Текст-подсказка, если журнал DNS недоступен (иначе None)."""
        return None

    async def services(self) -> list[dict]:
        """Раздельные службы обхода: [{id,title,unit,installed,enabled,active}]."""
        return []

    async def set_service(self, sid: str, enabled: bool, run: bool) -> dict:
        raise NotAvailable("не поддерживается")

    async def set_bypass(self, enabled: bool) -> dict:
        """Включить/выключить все службы обхода разом. enabled=False -> чистая сеть."""
        return {"enabled": enabled, "services": {}}

    # ---- WireGuard-сервер (удалённый доступ) ----
    async def wg_state(self) -> dict:
        """{installed, active, dump} — dump это вывод `wg show wg0 dump` (пустой, если интерфейса нет)."""
        return {"installed": False, "active": False, "dump": ""}

    async def wg_write(self, conf: str) -> None:
        """Записать конфиг сервера; если сервер запущен — применить без разрыва соединений."""
        raise NotAvailable("не поддерживается")

    async def wg_power(self, on: bool) -> None:
        raise NotAvailable("не поддерживается")

    async def wan_ip(self) -> str:
        return ""

    # ---- VPN: состояние, проверки узлов, загрузка подписок ----
    async def vpn_status(self) -> dict:
        """{"running": bool, "chosen": {тег группы: имя активного узла}}"""
        return {"running": False, "chosen": {}}

    async def node_health(self, specs: list[dict], targets: list | None = None) -> dict[str, dict]:
        """{id узла: {"state": ok|ip_blocked|cut|down|unknown, "ip_ok", "ip_ms", "ms", "kb", "detail"}}"""
        raise NotAvailable("не поддерживается")

    async def node_speed(self, specs: list[dict]) -> dict[str, dict]:
        """{id узла: {"mbps": float|None, "mb": float, "detail": str}} — замер скорости загрузки через каждый узел."""
        raise NotAvailable("не поддерживается")

    async def http_get(self, url: str, via_vpn: bool = False, timeout: float = 20) -> tuple[int, dict, bytes]:
        raise NotAvailable("не поддерживается")

    # ---- звонки (UDP/STUN) через zapret ----
    async def zapret_calls(self) -> str | None:
        return None

    async def zapret_set_calls(self, strategy: str | None) -> None:
        raise NotAvailable("не поддерживается")

    # ---- Telegram через tg-ws-proxy (прозрачный режим) ----
    async def tgws_state(self) -> dict:
        """{installed, running, ifaces: [...], log}"""
        return {"installed": False, "running": False, "ifaces": [], "log": ""}

    async def tgws_apply(self, enabled: bool, env: dict[str, str]) -> None:
        raise NotAvailable("не поддерживается")

    async def tgws_check(self, env: dict[str, str]) -> dict:
        raise NotAvailable("не поддерживается")

    def set_dns(self, cfg: DnsConfig) -> None:  # уведомление о новой конфигурации
        pass

    @abstractmethod
    def connections(self) -> AsyncIterator[list[Connection]]: ...

    @abstractmethod
    async def devices(self) -> list[Device]: ...

    @abstractmethod
    async def probe(self, domain: str) -> Probe: ...

    @abstractmethod
    async def apply(self, files: dict[str, str]) -> dict: ...

    @abstractmethod
    async def system(self) -> dict: ...

    @abstractmethod
    async def zapret_info(self) -> dict: ...

    async def zapret_selfcheck(self, expected: dict[str, int]) -> list[dict]:
        raise NotAvailable("не поддерживается")

    @abstractmethod
    async def zapret_check(self) -> dict: ...

    @abstractmethod
    async def zapret_update(self) -> dict: ...

    @abstractmethod
    async def zapret_restart(self) -> dict: ...

from abc import ABC, abstractmethod
from typing import AsyncIterator

from ..models import Connection, Device, DnsConfig, DnsQuery, Node, Probe


class NotAvailable(Exception):
    """Операция пока не поддерживается реальным адаптером (-> HTTP 501)."""


class Backend(ABC):
    """Единая точка связи с реальными службами (sing-box, AdGuard, zapret, система)."""

    zapret_profiles: list[str]
    vpn_groups: list[str]

    @abstractmethod
    async def nodes(self) -> list[Node]: ...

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

    @abstractmethod
    async def zapret_check(self) -> dict: ...

    @abstractmethod
    async def zapret_update(self) -> dict: ...

    @abstractmethod
    async def zapret_restart(self) -> dict: ...

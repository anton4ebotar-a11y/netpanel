from typing import Optional

from .singbox import render_singbox
from .zapret import render_zapret
from .adguard import render_adguard
from .policy import render_policy
from ..models import DnsConfig, Route


def render_all(routes: list[Route], dns: Optional[DnsConfig] = None, direct_devices: Optional[list[str]] = None,
               mode: str = "smart") -> dict[str, str]:
    files: dict[str, str] = {}
    files.update(render_singbox(routes))
    files.update(render_zapret(routes))
    files.update(render_adguard(routes, dns))
    files.update(render_policy(direct_devices or [], mode))
    return files

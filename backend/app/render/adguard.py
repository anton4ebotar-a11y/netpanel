import json
from typing import Optional

from ..models import DnsConfig, Route


def render_adguard(routes: list[Route], cfg: Optional[DnsConfig] = None) -> dict[str, str]:
    """upstreams.txt: `[/domain/]address` для доменов с отдельным DNS; dns.json: общие настройки."""
    addr = {u.name: u.address for u in cfg.upstreams if u.enabled} if cfg else {}
    lines = []
    for r in sorted(routes, key=lambda x: x.domain):
        if not r.dns:
            continue
        a = addr.get(r.dns, r.dns if not cfg else None)
        if a is None:
            continue  # сервер выключен или удалён — домен идёт через общие
        if a == "dhcp":
            lines.append(f"# {r.domain}: provider (dhcp) — использовать общий upstream")
        else:
            lines.append(f"[/{r.domain}/]{a}")
    files = {"adguard/upstreams.txt": "\n".join(lines) + ("\n" if lines else "")}
    if cfg:
        files["adguard/dns.json"] = json.dumps({
            "upstream_dns": [u.address for u in cfg.upstreams if u.enabled and u.address != "dhcp"],
            "upstream_mode": cfg.mode,
            "bootstrap_dns": cfg.bootstrap,
            "cache_size": cfg.cache_mb * 1024 * 1024,
            "cache_enabled": cfg.cache_mb > 0,
            "protection_enabled": cfg.block_ads,
        }, indent=2)
    return files

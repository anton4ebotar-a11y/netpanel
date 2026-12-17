import json
from collections import defaultdict

from ..models import Route
from ..vpn import slug


def render_singbox(routes: list[Route]) -> dict[str, str]:
    """rule-set (source format v2) на каждую VPN-группу + блок-лист."""
    groups: dict[str, list[str]] = defaultdict(list)
    block: list[str] = []
    for r in routes:
        if r.mode == "vpn" and r.target:
            groups[r.target].append(r.domain)
        elif r.mode == "block":
            block.append(r.domain)
    files = {}
    for g, doms in groups.items():
        files[f"singbox/vpn-{slug(g)}.json"] = json.dumps(
            {"version": 2, "rules": [{"domain_suffix": sorted(set(doms))}]}, indent=2)
    if block:
        files["singbox/block.json"] = json.dumps(
            {"version": 2, "rules": [{"domain_suffix": sorted(set(block))}]}, indent=2)
    return files

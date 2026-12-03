from collections import defaultdict

from ..models import Route


def render_zapret(routes: list[Route]) -> dict[str, str]:
    """hostlist на каждый профиль nfqws + список исключений (direct/vpn/block)."""
    prof: dict[str, list[str]] = defaultdict(list)
    exclude: list[str] = []
    for r in routes:
        if r.mode == "zapret" and r.target:
            prof[r.target].append(r.domain)
        else:
            exclude.append(r.domain)
    files = {f"zapret/hostlist-{p}.txt": "\n".join(sorted(set(d))) + "\n" for p, d in prof.items()}
    files["zapret/exclude.txt"] = "\n".join(sorted(set(exclude))) + ("\n" if exclude else "")
    return files

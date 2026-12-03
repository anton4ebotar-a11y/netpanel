"""Интеграция с zapret2: каталог стратегий, генерация config и списков доменов.

Идея: каждая стратегия = отдельный профиль nfqws2 со своим hostlist (hostlist-<id>.txt).
Домен попадает ровно в один список — туда, где его сайт открывается. Панель перекладывает домен между списками
и посылает nfqws2 сигнал SIGHUP (он перечитывает списки на лету, без перезапуска).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from .config import RELEASE_ROOT

PLACEHOLDER = "netpanel-placeholder.invalid"  # пустой hostlist = «применять ко всем»: этого допускать нельзя
DEFAULT_BASE = "/opt/zapret2"
HTTP_ARGS = "--payload=http_req --lua-desync=fake:blob=fake_default_http:tcp_md5 --lua-desync=multisplit:pos=method+2"
QUIC_ARGS = "--payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=6"


def load_catalog(path: str | os.PathLike | None = None) -> list[dict]:
    p = Path(path) if path else Path(RELEASE_ROOT) / "deploy" / "zapret2" / "strategies.json"
    items = json.loads(p.read_text(encoding="utf-8"))
    ids = [x["id"] for x in items]
    if len(set(ids)) != len(ids) or not all(i.replace("_", "").isalnum() for i in ids):
        raise ValueError("strategies.json: id должны быть уникальными и состоять из букв/цифр")
    return items


def list_path(ipset_dir: str, sid: str) -> str:
    return f"{ipset_dir}/hostlist-{sid}.txt"


def render_nfqws2_opt(catalog: list[dict], ipset_dir: str) -> str:
    """Профили: по одному на стратегию для TLS(443), общий для HTTP(80) и QUIC(443)."""
    lines = [f"--filter-tcp=443 --filter-l7=tls --hostlist={list_path(ipset_dir, s['id'])} {s['args']} --new" for s in catalog]
    lines.append(f"--filter-tcp=80 --filter-l7=http --hostlist={list_path(ipset_dir, 'all')} {HTTP_ARGS} --new")
    lines.append(f"--filter-udp=443 --filter-l7=quic --hostlist={list_path(ipset_dir, 'all')} {QUIC_ARGS}")
    return "\n" + "\n".join(lines) + "\n"


def render_config(config_default: str, catalog: list[dict], ipset_dir: str, wan_iface: str = "ppp0") -> str:
    """Полный config: заводской config.default + наши переопределения в конце (в sh побеждает последнее присваивание)."""
    over = f"""
# ---- NetPanel: переопределения (не править вручную, файл создаётся install-zapret2.sh) ----
NFQWS2_ENABLE=1
FWTYPE=nftables
IFACE_WAN={wan_iface}
DISABLE_IPV6=1
MODE_FILTER=none
FLOWOFFLOAD=donttouch
NFQWS2_OPT="{render_nfqws2_opt(catalog, ipset_dir)}"
"""
    return config_default.rstrip("\n") + "\n" + over


def _atomic_write(path: str, text: str) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)  # nfqws2 работает под другим пользователем и должен читать списки
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_lists(ipset_dir: str, catalog: list[dict], files: dict[str, str]) -> list[str]:
    """files — результат render_zapret: zapret/hostlist-<id>.txt. Пишем списки для КАЖДОЙ стратегии (с заглушкой)
    и общий hostlist-all.txt (для HTTP/QUIC). Возвращает список записанных путей."""
    os.makedirs(ipset_dir, exist_ok=True)
    written, allset = [], set()
    for s in catalog:
        raw = files.get(f"zapret/hostlist-{s['id']}.txt", "")
        doms = sorted({d.strip().lower() for d in raw.splitlines() if d.strip()})
        allset.update(doms)
        _atomic_write(list_path(ipset_dir, s["id"]), "\n".join(doms + [PLACEHOLDER]) + "\n")
        written.append(list_path(ipset_dir, s["id"]))
    _atomic_write(list_path(ipset_dir, "all"), "\n".join(sorted(allset) + [PLACEHOLDER]) + "\n")
    written.append(list_path(ipset_dir, "all"))
    return written


def main(argv: list[str]) -> int:
    """python -m app.zapret2 render-config <каталог zapret2>   → config на stdout
       python -m app.zapret2 init-lists <каталог zapret2>      → создать пустые списки (с заглушкой)"""
    if len(argv) < 2 or argv[0] not in ("render-config", "init-lists"):
        print(main.__doc__)
        return 2
    base = argv[1]
    ipset = f"{base}/ipset"
    cat = load_catalog()
    if argv[0] == "render-config":
        default = Path(base, "config.default").read_text(encoding="utf-8")
        sys.stdout.write(render_config(default, cat, ipset, argv[2] if len(argv) > 2 else "ppp0"))
    else:
        existing = {f"zapret/hostlist-{s['id']}.txt": "" for s in cat}
        for s in cat:  # не затираем уже назначенные домены при переустановке
            p = Path(list_path(ipset, s["id"]))
            if p.exists():
                existing[f"zapret/hostlist-{s['id']}.txt"] = "\n".join(x for x in p.read_text().splitlines() if x != PLACEHOLDER)
        write_lists(ipset, cat, existing)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

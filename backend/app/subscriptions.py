"""Подписки VPN: загрузка списка узлов по ссылке, обновление без потери идентификаторов узлов."""
from __future__ import annotations

import hashlib
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from . import vpn
from .probe import socks5_connect

UA = "v2rayN/7.0 sing-box NetPanel"
MAX_BYTES = 5_000_000
MAX_NODES = 300
BAD_SERVERS = ("0.0.0.0", "127.0.0.1", "localhost", "::1", "")  # служебные «узлы» с остатком трафика и сроком


def parse_userinfo(h: str | None) -> dict:
    """subscription-userinfo: upload=1; download=2; total=3; expire=4"""
    out: dict = {}
    for part in (h or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k in ("upload", "download", "total", "expire") and v.strip().isdigit():
            out[k] = int(v.strip())
    return out


def _identity(n: dict) -> str:
    p = n["p"]
    return str(p.get("uuid") or p.get("password") or p.get("public_key") or p.get("method") or n.get("name", ""))


def node_id(sub_id: str, n: dict) -> str:
    return hashlib.sha1(f"{sub_id}|{n['protocol']}|{n['server']}|{n['port']}|{_identity(n)}".encode()).hexdigest()[:8]


def merge(specs: list[dict], sub: dict, fresh: list[dict]) -> tuple[list[dict], dict]:
    """Обновляет узлы подписки в общем списке. Возвращает (новый список, {added, removed, kept}).
    Узлы других источников не трогаются; у сохранившихся узлов остаются id, включённость, группа и имя, заданное пользователем."""
    sid = sub["id"]
    rx = re.compile(sub["exclude"], re.I) if sub.get("exclude") else None
    mine = {s["id"]: s for s in specs if s.get("sub") == sid}
    others = [s for s in specs if s.get("sub") != sid]
    taken = {s["name"] for s in others} | set(vpn.RESERVED_NAMES)
    out, seen = [], set()
    for n in fresh[:MAX_NODES]:
        if n["server"] in BAD_SERVERS or (rx and rx.search(n["name"])):
            continue
        nid = node_id(sid, n)
        if nid in seen:
            continue
        seen.add(nid)
        old = mine.get(nid)
        if old and old.get("name_custom"):
            name = old["name"]
        else:
            base = (n["name"] or n["server"]).strip()[:40] or n["server"]
            name, i = base, 2
            while name in taken:
                name, i = f"{base} {i}", i + 1
        taken.add(name)
        out.append({**n, "id": nid, "name": name, "sub": sid, "group": (old or {}).get("group", sub.get("group", "main")),
                    "enabled": (old or {}).get("enabled", True), **({"name_custom": True} if old and old.get("name_custom") else {})})
    stats = {"added": len(seen - set(mine)), "removed": len(set(mine) - seen), "kept": len(seen & set(mine))}
    return others + out, stats


# ---- HTTP через SOCKS5 (если сам сервер подписки недоступен напрямую) ----
def _decode_http(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        raise OSError("Ответ сервера не похож на HTTP")
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        out, pos = b"", 0
        while True:
            eol = body.find(b"\r\n", pos)
            if eol < 0:
                break
            try:
                size = int(body[pos:eol].split(b";")[0] or b"0", 16)
            except ValueError:
                raise OSError("Сломанный chunked-ответ")
            if size == 0:
                break
            out += body[eol + 2:eol + 2 + size]
            pos = eol + 2 + size + 2
        body = out
    return status, headers, body


def http_get_socks(url: str, proxy: tuple[str, int], timeout: float = 20, redirects: int = 3) -> tuple[int, dict[str, str], bytes]:
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise OSError("Нужна ссылка http(s)://…")
    port = u.port or (443 if u.scheme == "https" else 80)
    raw = socks5_connect(proxy, u.hostname, port, timeout)
    try:
        s = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname) if u.scheme == "https" else raw
        s.settimeout(timeout)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while len(buf) < MAX_BYTES:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except (ssl.SSLError, socket.timeout) as e:
        raise OSError(str(e) or "таймаут")
    finally:
        raw.close()
    status, headers, body = _decode_http(buf)
    if status in (301, 302, 303, 307, 308) and headers.get("location") and redirects > 0:
        from urllib.parse import urljoin
        return http_get_socks(urljoin(url, headers["location"]), proxy, timeout, redirects - 1)
    return status, headers, body


async def fetch(backend, url: str) -> tuple[bytes, dict]:
    """Тело подписки и subscription-userinfo. Сначала напрямую, затем через VPN-узел (если прямой доступ закрыт)."""
    errs = []
    for via in (False, True):
        try:
            status, headers, body = await backend.http_get(url, via_vpn=via)
        except Exception as e:  # noqa: BLE001 — любая сетевая ошибка = пробуем следующий путь
            errs.append(f"{'через VPN' if via else 'напрямую'}: {e}")
            continue
        if status == 200 and body:
            ui = parse_userinfo(headers.get("subscription-userinfo"))
            iv = headers.get("profile-update-interval", "")
            if iv.isdigit():
                ui["interval_h"] = int(iv)
            return body, ui
        errs.append(f"{'через VPN' if via else 'напрямую'}: HTTP {status}")
    raise vpn.VpnError("Подписка недоступна — " + "; ".join(errs))


def due(sub: dict, now: float | None = None) -> bool:
    return bool(sub.get("enabled", True)) and (now or time.time()) - sub.get("updated_at", 0) >= max(1, sub.get("interval_h", 12)) * 3600

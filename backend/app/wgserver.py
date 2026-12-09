"""WireGuard-сервер на мини-ПК: ключи, конфиг сервера, конфиги клиентов, разбор `wg show dump`.

Ключи делаются через X25519 (cryptography) — бинарник wg для этого не нужен.
Приватный ключ клиента показывается один раз при создании и в панели не хранится.
"""
from __future__ import annotations

import base64
import ipaddress
import re
import secrets
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

SUBNET = ipaddress.ip_network("10.66.0.0/24")  # то же значение зашито в deploy/wg-ctl.sh
SERVER_IP = "10.66.0.1"
MTU = 1380  # PPPoE 1492 минус заголовки WireGuard с запасом
DEFAULT_PORT = 51820
HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
MODES = ("full", "lan")  # full — весь трафик через мини-ПК; lan — только домашняя сеть


class WgError(ValueError):
    pass


def gen_keypair() -> tuple[str, str]:
    k = x25519.X25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode(), base64.b64encode(pub).decode()


def gen_psk() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def valid_endpoint(host: str) -> str:
    host = host.strip()
    try:
        ip = ipaddress.ip_address(host)
        if ip.version != 4:
            raise WgError("Пока поддерживается только IPv4-адрес")
        return host
    except ValueError:
        pass
    if not host or len(host) > 253 or not HOST_RE.match(host):
        raise WgError("Адрес: IPv4 или доменное имя (например, home.example.com)")
    return host.lower()


def valid_port(p) -> int:
    try:
        n = int(p)
    except (TypeError, ValueError):
        raise WgError("Порт должен быть числом")
    if not 1024 <= n <= 65535:
        raise WgError("Порт: от 1024 до 65535")
    return n


def is_public_ip(ip: str) -> bool | None:
    """True — белый адрес, False — серый/CGNAT (снаружи не подключиться), None — адреса нет."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return a.is_global and not (a in ipaddress.ip_network("100.64.0.0/10"))


def next_ip(peers: list[dict]) -> str:
    used = {p["ip"] for p in peers} | {SERVER_IP}
    for h in SUBNET.hosts():
        if str(h) not in used:
            return str(h)
    raise WgError("В подсети закончились адреса (253 клиента)")


def new_peer(peers: list[dict], name: str, mode: str) -> tuple[dict, str]:
    """Создаёт клиента. Возвращает (запись для хранения, приватный ключ клиента — показать один раз)."""
    name = " ".join(name.split())[:40]
    if not name:
        raise WgError("Дайте клиенту имя, например «Телефон»")
    if mode not in MODES:
        raise WgError("Режим: full или lan")
    if any(p["name"].lower() == name.lower() for p in peers):
        raise WgError("Клиент с таким именем уже есть")
    priv, pub = gen_keypair()
    peer = {"id": secrets.token_hex(4), "name": name, "ip": next_ip(peers), "public_key": pub, "psk": gen_psk(),
            "mode": mode, "enabled": True, "created": int(time.time())}
    return peer, priv


def render_server_conf(server_private: str, port: int, peers: list[dict]) -> str:
    """Чистый формат `wg setconf` (без Address/PostUp — их выставляет root-скрипт, чтобы панель не могла запускать команды)."""
    lines = ["[Interface]", f"PrivateKey = {server_private}", f"ListenPort = {port}", ""]
    for p in peers:
        if not p.get("enabled", True):
            continue
        lines += ["[Peer]", f"# {re.sub(r'[^0-9A-Za-zА-Яа-яЁё _.-]', '', p['name'])}", f"PublicKey = {p['public_key']}",
                  f"PresharedKey = {p['psk']}", f"AllowedIPs = {p['ip']}/32", ""]
    return "\n".join(lines)


def client_conf(peer: dict, client_private: str, server_public: str, endpoint: str, port: int, lan_nets: list[str]) -> str:
    allowed = "0.0.0.0/0, ::/0" if peer["mode"] == "full" else ", ".join([str(SUBNET), *lan_nets])
    return "\n".join([
        "[Interface]", f"PrivateKey = {client_private}", f"Address = {peer['ip']}/32", f"DNS = {SERVER_IP}", f"MTU = {MTU}", "",
        "[Peer]", f"PublicKey = {server_public}", f"PresharedKey = {peer['psk']}", f"Endpoint = {endpoint}:{port}",
        f"AllowedIPs = {allowed}", "PersistentKeepalive = 25", ""])


def qr_data_uri(text: str) -> str:
    import segno
    return segno.make(text, error="m").svg_data_uri(scale=5, border=2, dark="#000000", light="#ffffff")


def parse_dump(text: str, now: float | None = None) -> dict[str, dict]:
    """`wg show wg0 dump` → {публичный ключ: {handshake, rx, tx, endpoint, online}}."""
    now = now or time.time()
    out: dict[str, dict] = {}
    for ln in text.splitlines()[1:]:  # первая строка — сам интерфейс
        f = ln.split("\t")
        if len(f) < 8:
            continue
        hs = int(f[4]) if f[4].isdigit() else 0
        out[f[0]] = {"handshake": hs or None, "rx": int(f[5]) if f[5].isdigit() else 0, "tx": int(f[6]) if f[6].isdigit() else 0,
                     "endpoint": f[2] if f[2] != "(none)" else "", "online": bool(hs) and now - hs < 180}
    return out

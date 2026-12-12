"""VPN-узлы: разбор ссылок/конфигов, генерация конфига sing-box, правила dnsmasq.

Поддержано: VLESS (tcp / ws / grpc / httpupgrade / http, tls и reality), WireGuard, HTTP(S)-прокси, SOCKS5.
Не поддержано: MTProto (sing-box его не умеет), VLESS xhttp/splithttp (нет в sing-box).
"""
from __future__ import annotations

import base64
import ipaddress
import re
import uuid as _uuid
from collections import defaultdict
from urllib.parse import parse_qs, unquote, urlsplit

GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
PROTOCOLS = ("vless", "wireguard", "http", "socks")
SELECTOR_PORT = 7895
CLASH_ADDR = "127.0.0.1:9090"
TEST_URL = "https://www.gstatic.com/generate_204"


class VpnError(ValueError):
    pass


def _q(qs: dict, key: str, default: str = "") -> str:
    v = qs.get(key)
    return unquote(v[0]).strip() if v else default


def _port(v) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise VpnError("Неверный порт")
    if not 1 <= p <= 65535:
        raise VpnError("Порт вне диапазона 1–65535")
    return p


def transport_label(spec: dict) -> str:
    p = spec["p"]
    if spec["protocol"] == "vless":
        t = p.get("network", "tcp")
        sec = p.get("security", "none")
        return t + ("+reality" if sec == "reality" else "+tls" if sec == "tls" else "")
    if spec["protocol"] == "wireguard":
        return "udp"
    if spec["protocol"] == "http":
        return "tls" if p.get("tls") else "plain"
    return "tcp"


# ---------- разбор ----------
def _urlport(u):
    try:
        return u.port
    except ValueError:
        raise VpnError("Порт вне диапазона 1–65535")


def parse_vless(link: str) -> dict:
    u = urlsplit(link)
    if not u.hostname or not u.username:
        raise VpnError("VLESS: в ссылке нет адреса или UUID")
    try:
        _uuid.UUID(u.username)
    except ValueError:
        raise VpnError("VLESS: UUID некорректен")
    qs = parse_qs(u.query)
    net = _q(qs, "type", "tcp").lower()
    if net in ("xhttp", "splithttp"):
        raise VpnError("Транспорт xhttp не поддерживается sing-box. Включите на сервере ws, grpc, httpupgrade или reality+tcp.")
    if net == "h2":
        net = "http"
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "http"):
        raise VpnError(f"Транспорт {net} не поддерживается")
    if _q(qs, "headerType", "none") not in ("none", ""):
        raise VpnError("tcp с headerType=http не поддерживается")
    sec = _q(qs, "security", "none").lower()
    if sec not in ("none", "tls", "reality"):
        raise VpnError(f"security={sec} не поддерживается")
    p = {"uuid": u.username, "network": net, "security": sec, "flow": _q(qs, "flow"),
         "sni": _q(qs, "sni") or _q(qs, "host") or u.hostname, "fp": _q(qs, "fp"), "alpn": _q(qs, "alpn"),
         "host": _q(qs, "host"), "path": _q(qs, "path") or ("/" if net in ("ws", "httpupgrade", "http") else ""),
         "service_name": _q(qs, "serviceName"), "pbk": _q(qs, "pbk"), "sid": _q(qs, "sid"),
         "insecure": _q(qs, "allowInsecure") in ("1", "true")}
    if sec == "reality" and not p["pbk"]:
        raise VpnError("Reality: нет публичного ключа (pbk)")
    if net == "grpc" and not p["service_name"]:
        p["service_name"] = ""
    return {"protocol": "vless", "name": unquote(u.fragment) or u.hostname, "server": u.hostname, "port": _port(_urlport(u) or 443), "p": p}


def parse_proxy(link: str) -> dict:
    u = urlsplit(link)
    if not u.hostname:
        raise VpnError("В ссылке нет адреса")
    scheme = u.scheme.lower()
    if scheme in ("socks5", "socks", "socks5h"):
        proto, tls, default = "socks", False, 1080
    else:
        proto, tls, default = "http", scheme == "https", 443 if scheme == "https" else 8080
    return {"protocol": proto, "name": unquote(u.fragment) or u.hostname, "server": u.hostname, "port": _port(_urlport(u) or default),
            "p": {"username": unquote(u.username or ""), "password": unquote(u.password or ""), "tls": tls}}


def parse_wireguard(text: str) -> dict:
    sec, cur, data = None, None, {"Interface": {}, "Peer": [{}]}
    for raw in text.splitlines():
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            continue
        if ln.startswith("["):
            sec = ln.strip("[]").lower()
            if sec == "peer":
                if data["Peer"][-1]:
                    data["Peer"].append({})
            cur = data["Interface"] if sec == "interface" else data["Peer"][-1]
            continue
        if "=" in ln and cur is not None:
            k, v = ln.split("=", 1)
            cur[k.strip().lower()] = v.strip()
    i, peers = data["Interface"], [x for x in data["Peer"] if x]
    if not i.get("privatekey") or not i.get("address"):
        raise VpnError("WireGuard: в [Interface] нужны PrivateKey и Address")
    if len(peers) != 1:
        raise VpnError("WireGuard: поддерживается ровно один [Peer]")
    pr = peers[0]
    if not pr.get("publickey") or not pr.get("endpoint"):
        raise VpnError("WireGuard: в [Peer] нужны PublicKey и Endpoint")
    host, _, port = pr["endpoint"].rpartition(":")
    host = host.strip("[]")
    for key in (i["privatekey"], pr["publickey"]):
        try:
            if len(base64.b64decode(key, validate=True)) != 32:
                raise ValueError
        except ValueError:
            raise VpnError("WireGuard: ключ должен быть base64 длиной 32 байта")
    addrs = [a.strip() for a in i["address"].split(",") if a.strip()]
    for a in addrs:
        try:
            ipaddress.ip_interface(a)
        except ValueError:
            raise VpnError(f"WireGuard: неверный адрес {a}")
    allowed = [a.strip() for a in pr.get("allowedips", "0.0.0.0/0, ::/0").split(",") if a.strip()]
    p = {"private_key": i["privatekey"], "address": addrs, "public_key": pr["publickey"], "psk": pr.get("presharedkey", ""),
         "allowed": allowed, "mtu": int(i["mtu"]) if i.get("mtu", "").isdigit() else 1420, "reserved": []}
    return {"protocol": "wireguard", "name": host, "server": host, "port": _port(port), "p": p}


def parse_input(text: str) -> list[dict]:
    """Принимает ссылки (по одной в строке) или содержимое WireGuard .conf. Возвращает список узлов (без id)."""
    text = text.strip()
    if not text:
        raise VpnError("Пусто: вставьте ссылку или конфиг")
    if "[Interface]" in text:
        return [parse_wireguard(text)]
    out = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        low = ln.lower()
        if low.startswith("vless://"):
            out.append(parse_vless(ln))
        elif low.startswith(("http://", "https://", "socks5://", "socks://", "socks5h://")):
            out.append(parse_proxy(ln))
        elif low.startswith(("vmess://", "trojan://", "ss://", "hysteria2://", "tuic://")):
            raise VpnError(f"{ln.split(':', 1)[0]}:// пока не поддерживается (есть VLESS, WireGuard, HTTP, SOCKS5)")
        elif low.startswith(("tg://proxy", "https://t.me/proxy")):
            raise VpnError("MTProto — прокси только для Telegram, как VPN-узел для роутера он не подходит")
        else:
            raise VpnError(f"Не понял строку: {ln[:40]}")
    return out


# ---------- sing-box ----------
def _tls(p: dict, server_name: str, force: bool = False) -> dict | None:
    sec = p.get("security", "none")
    if sec == "none" and not force:
        return None
    t: dict = {"enabled": True, "server_name": server_name or p.get("sni", "")}
    if p.get("alpn"):
        t["alpn"] = [a for a in p["alpn"].split(",") if a]
    if p.get("insecure"):
        t["insecure"] = True
    if sec == "reality" or p.get("fp"):
        t["utls"] = {"enabled": True, "fingerprint": p.get("fp") or "chrome"}
    if sec == "reality":
        t["reality"] = {"enabled": True, "public_key": p["pbk"], "short_id": p.get("sid", "")}
    return t


def outbound(spec: dict, tag: str) -> tuple[str, dict]:
    """('outbounds'|'endpoints', объект sing-box)."""
    p, proto = spec["p"], spec["protocol"]
    if proto == "vless":
        o: dict = {"type": "vless", "tag": tag, "server": spec["server"], "server_port": spec["port"], "uuid": p["uuid"],
                   "packet_encoding": "xudp"}
        if p.get("flow"):
            o["flow"] = p["flow"]
        tls = _tls(p, p.get("sni"))
        if tls:
            o["tls"] = tls
        net = p.get("network", "tcp")
        if net == "ws":
            o["transport"] = {"type": "ws", "path": p.get("path") or "/", **({"headers": {"Host": p["host"]}} if p.get("host") else {})}
        elif net == "grpc":
            o["transport"] = {"type": "grpc", "service_name": p.get("service_name", "")}
        elif net == "httpupgrade":
            o["transport"] = {"type": "httpupgrade", "path": p.get("path") or "/", **({"host": p["host"]} if p.get("host") else {})}
        elif net == "http":
            o["transport"] = {"type": "http", "path": p.get("path") or "/", **({"host": [p["host"]]} if p.get("host") else {})}
        return "outbounds", o
    if proto == "wireguard":
        peer = {"address": spec["server"], "port": spec["port"], "public_key": p["public_key"], "allowed_ips": p.get("allowed") or ["0.0.0.0/0"]}
        if p.get("psk"):
            peer["pre_shared_key"] = p["psk"]
        if p.get("reserved"):
            peer["reserved"] = p["reserved"]
        return "endpoints", {"type": "wireguard", "tag": tag, "address": p["address"], "private_key": p["private_key"],
                             "mtu": p.get("mtu", 1420), "peers": [peer]}
    o = {"type": "socks" if proto == "socks" else "http", "tag": tag, "server": spec["server"], "server_port": spec["port"]}
    if proto == "socks":
        o["version"] = "5"
    if p.get("username"):
        o["username"], o["password"] = p["username"], p.get("password", "")
    if p.get("tls"):
        o["tls"] = {"enabled": True, "server_name": spec["server"]}
    return "outbounds", o


def groups_of(specs: list[dict]) -> list[str]:
    active = [s for s in specs if s.get("enabled", True)]
    if not active:
        return []
    return ["auto"] + sorted({s["group"] for s in active if s["group"] != "auto"})


def render_config(specs: list[dict], routes_groups: set[str], selected: dict[str, str], secret: str, ruleset_dir: str,
                  ip_route: tuple[str, list[str]] | None = None) -> dict:
    """Полный конфиг sing-box. routes_groups — группы, для которых есть VPN-правила (rule-set vpn-<группа>.json в ruleset_dir)."""
    active = [s for s in specs if s.get("enabled", True)]
    outs: list[dict] = [{"type": "direct", "tag": "direct"}]
    eps: list[dict] = []
    tags: dict[str, str] = {}
    for s in active:
        kind, o = outbound(s, s["name"])
        (eps if kind == "endpoints" else outs).append(o)
        tags[s["id"]] = s["name"]
    by_group: dict[str, list[str]] = defaultdict(list)
    for s in active:
        by_group[s["group"]].append(s["name"])
    if active:
        outs.append({"type": "urltest", "tag": "auto", "outbounds": [tags[s["id"]] for s in active], "url": TEST_URL,
                     "interval": "3m", "tolerance": 50})
        for g, members in sorted(by_group.items()):
            if g == "auto":
                continue
            sel = selected.get(g)
            outs.append({"type": "selector", "tag": g, "outbounds": members, "default": sel if sel in members else members[0]})
    rules: list[dict] = [{"action": "sniff"}]
    if ip_route and ip_route[0] in groups_of(specs) and ip_route[1]:  # трафик без SNI (Telegram): маршрут по IP
        rules.append({"ip_cidr": sorted(ip_route[1]), "action": "route", "outbound": ip_route[0]})
    rule_sets = []
    for g in sorted(routes_groups):
        if g in groups_of(specs):
            rule_sets.append({"type": "local", "tag": f"vpn-{g}", "format": "source", "path": f"{ruleset_dir}/vpn-{g}.json"})
            rules.append({"rule_set": [f"vpn-{g}"], "action": "route", "outbound": g})
    cfg: dict = {
        "log": {"level": "warn", "timestamp": True},
        "experimental": {"clash_api": {"external_controller": CLASH_ADDR, "secret": secret}},
        "inbounds": [{"type": "tproxy", "tag": "tp-in", "listen": "0.0.0.0", "listen_port": SELECTOR_PORT}],
        "outbounds": outs,
        "route": {"rules": rules, "final": "direct"},
    }
    if eps:
        cfg["endpoints"] = eps
    if rule_sets:
        cfg["route"]["rule_set"] = rule_sets
    return cfg


def render_dnsmasq(domains: list[str]) -> str:
    """dnsmasq кладёт IP этих доменов (и поддоменов) в nft-set, откуда трафик заворачивается в sing-box."""
    lines = ["# NetPanel: домены, которые идут через VPN (файл создаётся панелью)"]
    for d in sorted(set(domains)):
        lines.append(f"nftset=/{d}/4#inet#netpanel_vpn#vpn4")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    """python -m app.vpn init-config <каталог sing-box>  → пустой рабочий конфиг (если ещё нет)"""
    import json
    import os
    import secrets
    if len(argv) != 2 or argv[0] != "init-config":
        print(main.__doc__)
        return 2
    path = os.path.join(argv[1], "config.json")
    if os.path.exists(path):
        print("config.json уже есть — не трогаю")
        return 0
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(render_config([], set(), {}, secrets.token_hex(16), argv[1]), f, indent=2)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))

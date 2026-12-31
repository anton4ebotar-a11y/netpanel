"""VPN-узлы: разбор ссылок/конфигов, генерация конфига sing-box, правила dnsmasq.

Поддержано: VLESS (tcp / ws / grpc / httpupgrade / http, tls и reality), VMess, Trojan, Shadowsocks, Hysteria2,
WireGuard, HTTP(S)-прокси, SOCKS5. Не поддержано: MTProto (sing-box его не умеет), xhttp/splithttp идёт через Xray-мост (в sing-box его нет, см. render_xray),
Shadowsocks с plugin.

Пулы и группы: маршрут домена указывает пул узлов и политику. «Мягкая» политика разрешает при недоступности
пула перейти на любой другой рабочий узел, «строгая» — только узлы пула. Какой узел активен, решает панель по
результатам проверок (IP-блок, обрыв на 16–32 КБ), а в sing-box каждая такая группа — selector.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import uuid as _uuid
from urllib.parse import parse_qs, unquote, urlsplit

GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard", "http", "socks")
UDP_PROTOCOLS = ("wireguard", "hysteria2")  # TCP-проверка адреса для них не годится
RESERVED_NAMES = ("direct", "auto", "probe")
SELECTOR_PORT = 7895
PROBE_PORT = 7896  # локальный SOCKS-вход sing-box для проверок узлов
XHTTP_BASE = 17100  # локальные SOCKS-входы Xray-моста для xhttp-узлов: 17100..19099
XHTTP_SPAN = 2000
XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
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
    p, proto = spec["p"], spec["protocol"]
    if proto in ("vless", "vmess", "trojan"):
        net = p.get("network", "tcp")
        sec = p.get("security", "none")
        return net + ("+reality" if sec == "reality" else "+tls" if sec == "tls" else "")
    if proto in ("wireguard", "hysteria2"):
        return "udp" if proto == "wireguard" else "quic"
    if proto == "http":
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
    if net == "splithttp":
        net = "xhttp"
    if net == "h2":
        net = "http"
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "http", "xhttp"):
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
    if net == "xhttp":
        mode = _q(qs, "mode", "auto").lower()
        if mode not in XHTTP_MODES:
            raise VpnError(f"XHTTP: режим {mode} не поддерживается")
        extra = _q(qs, "extra")
        if extra:
            try:
                if not isinstance(json.loads(extra), dict):
                    raise ValueError
            except ValueError:
                raise VpnError("XHTTP: параметр extra должен быть JSON-объектом")
        p.update(mode=mode, extra=extra, spx=_q(qs, "spx"), encryption=_q(qs, "encryption", "none") or "none",
                 path=_q(qs, "path") or "/")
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


def _b64(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _net(qs_net: str) -> str:
    net = (qs_net or "tcp").lower()
    if net in ("xhttp", "splithttp"):
        raise VpnError("Транспорт xhttp поддерживается только для VLESS")
    if net == "h2":
        net = "http"
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "http"):
        raise VpnError(f"Транспорт {net} не поддерживается")
    return net


def parse_vmess(link: str) -> dict:
    try:
        d = json.loads(_b64(link.split("://", 1)[1].split("#", 1)[0]).decode("utf-8", "replace"))
    except (ValueError, IndexError):
        raise VpnError("VMess: ссылка не расшифровалась")
    if not isinstance(d, dict) or not d.get("add") or not d.get("id"):
        raise VpnError("VMess: нет адреса или UUID")
    try:
        _uuid.UUID(str(d["id"]))
    except ValueError:
        raise VpnError("VMess: UUID некорректен")
    net = _net(str(d.get("net") or "tcp"))
    if str(d.get("type") or "none") not in ("none", ""):
        raise VpnError("VMess: tcp с headerType=http не поддерживается")
    tls = str(d.get("tls") or "").lower() == "tls"
    host = str(d.get("host") or "")
    p = {"uuid": str(d["id"]), "alter_id": int(d.get("aid") or 0) if str(d.get("aid") or "0").isdigit() else 0,
         "cipher": str(d.get("scy") or "auto"), "network": net, "security": "tls" if tls else "none",
         "sni": str(d.get("sni") or host or d["add"]), "fp": str(d.get("fp") or ""), "alpn": str(d.get("alpn") or ""),
         "host": host, "path": str(d.get("path") or ("/" if net in ("ws", "httpupgrade", "http") else "")),
         "service_name": str(d.get("path") or "") if net == "grpc" else "", "insecure": False}
    return {"protocol": "vmess", "name": str(d.get("ps") or d["add"]), "server": str(d["add"]), "port": _port(d.get("port") or 443), "p": p}


def parse_trojan(link: str) -> dict:
    u = urlsplit(link)
    if not u.hostname or not u.username:
        raise VpnError("Trojan: нет адреса или пароля")
    qs = parse_qs(u.query)
    net = _net(_q(qs, "type", "tcp"))
    sec = _q(qs, "security", "tls").lower()
    if sec not in ("none", "tls"):
        raise VpnError(f"Trojan: security={sec} не поддерживается")
    p = {"password": unquote(u.username), "network": net, "security": sec, "sni": _q(qs, "sni") or _q(qs, "peer") or _q(qs, "host") or u.hostname,
         "fp": _q(qs, "fp"), "alpn": _q(qs, "alpn"), "host": _q(qs, "host"),
         "path": _q(qs, "path") or ("/" if net in ("ws", "httpupgrade", "http") else ""),
         "service_name": _q(qs, "serviceName"), "insecure": _q(qs, "allowInsecure") in ("1", "true")}
    return {"protocol": "trojan", "name": unquote(u.fragment) or u.hostname, "server": u.hostname, "port": _port(_urlport(u) or 443), "p": p}


SS_METHODS = ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-192-gcm",
              "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5")


def parse_ss(link: str) -> dict:
    body = link.split("://", 1)[1]
    body, _, frag = body.partition("#")
    body, _, query = body.partition("?")
    if "plugin=" in query:
        raise VpnError("Shadowsocks с plugin не поддерживается")
    try:
        if "@" in body:
            userinfo, _, hostport = body.rpartition("@")
            userinfo = unquote(userinfo)
            if ":" not in userinfo:
                userinfo = _b64(userinfo).decode("utf-8", "replace")
        else:  # старый формат: всё в base64
            userinfo, _, hostport = _b64(unquote(body)).decode("utf-8", "replace").rpartition("@")
        method, _, password = userinfo.partition(":")
        host, _, port = hostport.rpartition(":")
    except (ValueError, UnicodeError):
        raise VpnError("Shadowsocks: ссылка не расшифровалась")
    host = host.strip("[]")
    if not host or not method or not password:
        raise VpnError("Shadowsocks: нет адреса, метода или пароля")
    if method not in SS_METHODS:
        raise VpnError(f"Shadowsocks: метод {method} не поддерживается")
    return {"protocol": "shadowsocks", "name": unquote(frag) or host, "server": host, "port": _port(port), "p": {"method": method, "password": password}}


def parse_hysteria2(link: str) -> dict:
    u = urlsplit(link.replace("hy2://", "hysteria2://", 1))
    if not u.hostname or not (u.username or u.password):
        raise VpnError("Hysteria2: нет адреса или пароля")
    qs = parse_qs(u.query)
    pw = unquote(u.username or "") + (":" + unquote(u.password) if u.password else "")
    if _q(qs, "obfs") not in ("", "none", "salamander"):
        raise VpnError("Hysteria2: поддерживается только obfs=salamander")
    p = {"password": pw, "sni": _q(qs, "sni") or u.hostname, "insecure": _q(qs, "insecure") in ("1", "true"), "alpn": _q(qs, "alpn"),
         "obfs": _q(qs, "obfs"), "obfs_password": _q(qs, "obfs-password")}
    return {"protocol": "hysteria2", "name": unquote(u.fragment) or u.hostname, "server": u.hostname, "port": _port(_urlport(u) or 443), "p": p}


def parse_one(ln: str) -> dict:
    """Одна ссылка → узел (без id). VpnError, если не понял или не поддерживается."""
    ln = ln.strip()
    low = ln.lower()
    if low.startswith("vless://"):
        return parse_vless(ln)
    if low.startswith("vmess://"):
        return parse_vmess(ln)
    if low.startswith("trojan://"):
        return parse_trojan(ln)
    if low.startswith("ss://"):
        return parse_ss(ln)
    if low.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(ln)
    if low.startswith(("http://", "https://", "socks5://", "socks://", "socks5h://")):
        return parse_proxy(ln)
    if low.startswith(("tuic://", "hysteria://", "ssr://")):
        raise VpnError(f"{ln.split(':', 1)[0]}:// не поддерживается")
    if low.startswith(("tg://proxy", "https://t.me/proxy")):
        raise VpnError("MTProto — прокси только для Telegram, как VPN-узел для роутера он не подходит")
    raise VpnError(f"Не понял строку: {ln[:40]}")


def parse_input(text: str) -> list[dict]:
    """Принимает ссылки (по одной в строке) или содержимое WireGuard .conf. Возвращает список узлов (без id)."""
    text = text.strip()
    if not text:
        raise VpnError("Пусто: вставьте ссылку или конфиг")
    if "[Interface]" in text:
        return [parse_wireguard(text)]
    return [parse_one(ln) for ln in text.splitlines() if ln.strip()]


def parse_subscription(raw: str | bytes) -> tuple[list[dict], list[str]]:
    """Тело подписки → (узлы, причины пропуска). Понимает список ссылок: открытым текстом или в base64."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.strip().lstrip("\ufeff")
    if not text:
        raise VpnError("Подписка пустая")
    if text.startswith(("{", "[")):
        raise VpnError("Подписка в формате JSON/Clash не поддерживается: нужен список ссылок (vless://, vmess://, trojan://, ss://, hysteria2://). "
                       "У большинства провайдеров формат выбирается параметром в ссылке или в личном кабинете.")
    if "://" not in text.split("\n", 1)[0]:
        try:
            text = _b64("".join(text.split())).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            raise VpnError("Не удалось прочитать подписку: это не список ссылок и не base64")
    nodes, skipped, seen = [], [], set()
    for ln in text.replace("\r", "").split("\n"):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        try:
            n = parse_one(ln)
        except VpnError as e:
            skipped.append(str(e))
            continue
        except (ValueError, KeyError, TypeError):
            skipped.append(f"Не разобрал: {ln[:30]}")
            continue
        key = (n["protocol"], n["server"], n["port"], json.dumps(n["p"], sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        nodes.append(n)
    if not nodes:
        raise VpnError("В подписке нет поддерживаемых узлов" + (f" ({skipped[0]})" if skipped else ""))
    return nodes, skipped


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


def _transport(p: dict) -> dict | None:
    net = p.get("network", "tcp")
    if net == "ws":
        return {"type": "ws", "path": p.get("path") or "/", **({"headers": {"Host": p["host"]}} if p.get("host") else {})}
    if net == "grpc":
        return {"type": "grpc", "service_name": p.get("service_name", "")}
    if net == "httpupgrade":
        return {"type": "httpupgrade", "path": p.get("path") or "/", **({"host": p["host"]} if p.get("host") else {})}
    if net == "http":
        return {"type": "http", "path": p.get("path") or "/", **({"host": [p["host"]]} if p.get("host") else {})}
    return None


def is_xhttp(spec: dict) -> bool:
    return spec.get("protocol") == "vless" and spec.get("p", {}).get("network") == "xhttp"


def xhttp_ports(specs: list[dict]) -> dict[str, int]:
    """Стабильные локальные порты моста для включённых xhttp-узлов: от хэша id, коллизии разрешаются по порядку id."""
    ports: dict[str, int] = {}
    taken: set[int] = set()
    for s in sorted((x for x in specs if x.get("enabled", True) and is_xhttp(x)), key=lambda x: x["id"]):
        port = XHTTP_BASE + int(hashlib.sha1(s["id"].encode()).hexdigest()[:8], 16) % XHTTP_SPAN
        while port in taken:
            port = XHTTP_BASE + (port - XHTTP_BASE + 1) % XHTTP_SPAN
        taken.add(port)
        ports[s["id"]] = port
    return ports


def outbound(spec: dict, tag: str, ports: dict[str, int] | None = None) -> tuple[str, dict]:
    """('outbounds'|'endpoints', объект sing-box). ports — порты Xray-моста (xhttp_ports)."""
    p, proto = spec["p"], spec["protocol"]
    if is_xhttp(spec):  # sing-box не умеет xhttp: трафик уходит в локальный SOCKS Xray, а тот — на сервер
        port = (ports or {}).get(spec.get("id", ""))
        if not port:
            raise VpnError("xhttp-узел без порта моста")
        return "outbounds", {"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port, "version": "5"}
    base = {"tag": tag, "server": spec["server"], "server_port": spec["port"]}
    if proto in ("vless", "vmess", "trojan"):
        if proto == "vless":
            o: dict = {"type": "vless", **base, "uuid": p["uuid"], "packet_encoding": "xudp"}
            if p.get("flow"):
                o["flow"] = p["flow"]
        elif proto == "vmess":
            o = {"type": "vmess", **base, "uuid": p["uuid"], "security": p.get("cipher") or "auto", "alter_id": p.get("alter_id", 0),
                 "packet_encoding": "xudp"}
        else:
            o = {"type": "trojan", **base, "password": p["password"]}
        tls = _tls(p, p.get("sni"))
        if tls:
            o["tls"] = tls
        tr = _transport(p)
        if tr:
            o["transport"] = tr
        return "outbounds", o
    if proto == "shadowsocks":
        return "outbounds", {"type": "shadowsocks", **base, "method": p["method"], "password": p["password"]}
    if proto == "hysteria2":
        o = {"type": "hysteria2", **base, "password": p["password"],
             "tls": {"enabled": True, "server_name": p.get("sni") or spec["server"], **({"insecure": True} if p.get("insecure") else {}),
                     **({"alpn": [a for a in p["alpn"].split(",") if a]} if p.get("alpn") else {})}}
        if p.get("obfs") == "salamander" and p.get("obfs_password"):
            o["obfs"] = {"type": "salamander", "password": p["obfs_password"]}
        return "outbounds", o
    if proto == "wireguard":
        peer = {"address": spec["server"], "port": spec["port"], "public_key": p["public_key"], "allowed_ips": p.get("allowed") or ["0.0.0.0/0"]}
        if p.get("psk"):
            peer["pre_shared_key"] = p["psk"]
        if p.get("reserved"):
            peer["reserved"] = p["reserved"]
        return "endpoints", {"type": "wireguard", "tag": tag, "address": p["address"], "private_key": p["private_key"],
                             "mtu": p.get("mtu", 1420), "peers": [peer]}
    o = {"type": "socks" if proto == "socks" else "http", **base}
    if proto == "socks":
        o["version"] = "5"
    if p.get("username"):
        o["username"], o["password"] = p["username"], p.get("password", "")
    if p.get("tls"):
        o["tls"] = {"enabled": True, "server_name": spec["server"]}
    return "outbounds", o


# ---------- пулы, группы, политика ----------
def slug(tag: str) -> str:
    """Имя файла rule-set для группы: простое имя остаётся как есть, остальное — хэш."""
    return tag if GROUP_RE.match(tag) else "g" + hashlib.sha1(tag.encode()).hexdigest()[:10]


def pool_names(specs: list[dict], pools: list[dict]) -> list[str]:
    """Пулы, которые можно выбрать в правиле: auto (все узлы), явные пулы и «группы-метки» старых узлов."""
    active = [s for s in specs if s.get("enabled", True)]
    if not active:
        return []
    names = ["auto"]
    for pl in pools:
        if pl["name"] not in names:
            names.append(pl["name"])
    for g in sorted({s.get("group", "main") for s in active}):
        if g not in names:
            names.append(g)
    return names


def resolve_members(tokens: list[str], specs: list[dict]) -> list[dict]:
    """Состав пула: all | node:<id> | sub:<id> | group:<метка>. Только включённые узлы, без повторов, порядок сохраняется."""
    active = [s for s in specs if s.get("enabled", True)]
    out, seen = [], set()
    for tk in tokens:
        if tk == "all":
            cand = active
        elif tk.startswith("node:"):
            cand = [s for s in active if s["id"] == tk[5:]]
        elif tk.startswith("sub:"):
            cand = [s for s in active if s.get("sub") == tk[4:]]
        elif tk.startswith("group:"):
            cand = [s for s in active if s.get("group") == tk[6:]]
        else:
            cand = []
        for s in cand:
            if s["id"] not in seen:
                seen.add(s["id"])
                out.append(s)
    return out


def pool_def(target: str | None, pools: list[dict]) -> tuple[list[str], str]:
    """(состав, порядок) для цели маршрута: auto, node:<id>, явный пул или метка группы."""
    if not target or target == "auto":
        return ["all"], "fastest"
    if target.startswith("node:"):
        return [target], "ordered"
    for pl in pools:
        if pl["name"] == target:
            return list(pl.get("members", [])), pl.get("order", "fastest")
    return [f"group:{target}"], "fastest"


def group_tag(target: str | None, policy: str) -> str:
    t = target or "auto"
    return t if policy != "strict" else f"{t}!strict"


def plan_groups(specs: list[dict], pools: list[dict], wanted: set[tuple[str, str]]) -> list[dict]:
    """Группы sing-box (selector). pref — узлы пула по приоритету; members — что видит selector:
    для мягкой политики к пулу добавляются все остальные узлы (запасные), для строгой — только пул."""
    active = [s for s in specs if s.get("enabled", True)]
    out = []
    for target, policy in sorted(wanted):
        tokens, order = pool_def(target, pools)
        pref = resolve_members(tokens, specs)
        if not pref:
            continue
        names = [s["name"] for s in pref]
        rest = [s["name"] for s in active if s["name"] not in names] if policy == "soft" else []
        out.append({"tag": group_tag(target, policy), "target": target, "policy": policy, "order": order,
                    "pref": names, "members": names + rest})
    uniq = {g["tag"]: g for g in out}
    return [uniq[k] for k in sorted(uniq)]


def rank(h: dict | None) -> int:
    """0 — проверен и работает, 1 — ещё не проверялся, 2 — не работает."""
    st = (h or {}).get("state", "unknown")
    return 0 if st == "ok" else 1 if st == "unknown" else 2


def choose(group: dict, health: dict[str, dict], current: str | None, pin: str | None = None) -> str:
    """Какой узел должен быть активным в группе. health — по имени узла: {"state","ms"}."""
    members = group["members"]
    if pin and pin in members:
        return pin
    pref = group["pref"]

    def best(names: list[str]) -> str | None:
        ok = [n for n in names if rank(health.get(n)) == 0]
        if ok:
            if group["order"] == "ordered":
                return ok[0]
            fast = min(ok, key=lambda n: (health[n].get("ms") or 99999, names.index(n)))
            ms = lambda n: health[n].get("ms") or 99999  # noqa: E731
            # не дёргаемся из-за мелкой разницы в задержке
            if current in ok and ms(current) <= ms(fast) * 1.3 + 40:
                return current
            return fast
        unk = [n for n in names if rank(health.get(n)) == 1]
        if unk:
            return current if current in unk else unk[0]
        return None

    pick = best(pref)
    if pick is None and group["policy"] == "soft":
        pick = best([n for n in members if n not in pref])
    if pick is None:  # живых нет: остаёмся где были (строгая политика не выходит за пул)
        pick = current if current in (pref if group["policy"] == "strict" else members) else pref[0]
    return pick


def render_config(specs: list[dict], groups: list[dict], selected: dict[str, str], secret: str, ruleset_dir: str,
                  ip_route: tuple[str, list[str]] | None = None, used_tags: set[str] | None = None) -> dict:
    """Полный конфиг sing-box. groups — результат plan_groups; used_tags — группы, для которых есть VPN-правила
    (rule-set vpn-<slug>.json в ruleset_dir)."""
    active = [s for s in specs if s.get("enabled", True)]
    outs: list[dict] = [{"type": "direct", "tag": "direct"}]
    eps: list[dict] = []
    bridge = xhttp_ports(active)
    for s in active:
        kind, o = outbound(s, s["name"], bridge)
        (eps if kind == "endpoints" else outs).append(o)
    by_tag = {g["tag"]: g for g in groups}
    for g in groups:
        sel = selected.get(g["tag"])
        outs.append({"type": "selector", "tag": g["tag"], "outbounds": g["members"], "default": sel if sel in g["members"] else g["members"][0]})
    inbounds: list[dict] = [{"type": "tproxy", "tag": "tp-in", "listen": "0.0.0.0", "listen_port": SELECTOR_PORT}]
    rules: list[dict] = []
    if active:  # локальный вход для проверок узлов: выбранный узел указывается через Clash API (selector «probe»)
        outs.append({"type": "selector", "tag": "probe", "outbounds": [s["name"] for s in active], "default": active[0]["name"]})
        inbounds.append({"type": "socks", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT})
        rules.append({"inbound": ["probe-in"], "action": "route", "outbound": "probe"})
    rules.append({"action": "sniff"})
    if ip_route and ip_route[0] in by_tag and ip_route[1]:  # трафик без SNI (Telegram): маршрут по IP
        rules.append({"ip_cidr": sorted(ip_route[1]), "action": "route", "outbound": ip_route[0]})
    rule_sets = []
    for tag in sorted(used_tags or ()):
        if tag in by_tag:
            rule_sets.append({"type": "local", "tag": f"vpn-{slug(tag)}", "format": "source", "path": f"{ruleset_dir}/vpn-{slug(tag)}.json"})
            rules.append({"rule_set": [f"vpn-{slug(tag)}"], "action": "route", "outbound": tag})
    cfg: dict = {
        "log": {"level": "warn", "timestamp": True},
        "experimental": {"clash_api": {"external_controller": CLASH_ADDR, "secret": secret}},
        "inbounds": inbounds,
        "outbounds": outs,
        "route": {"rules": rules, "final": "direct"},
    }
    if eps:
        cfg["endpoints"] = eps
    if rule_sets:
        cfg["route"]["rule_set"] = rule_sets
    return cfg


def render_xray(specs: list[dict]) -> dict | None:
    """Конфиг Xray-моста для xhttp-узлов: на каждый узел — свой SOCKS-вход на 127.0.0.1 и свой исходящий VLESS.
    Возвращает None, если xhttp-узлов нет (службу Xray тогда не держим)."""
    active = [s for s in specs if s.get("enabled", True) and is_xhttp(s)]
    if not active:
        return None
    ports = xhttp_ports(active)
    inbounds, outbounds, rules = [], [], []
    for s in sorted(active, key=lambda x: x["id"]):
        p, sid = s["p"], s["id"]
        xs: dict = {"path": p.get("path") or "/", "mode": p.get("mode") or "auto"}
        if p.get("host"):
            xs["host"] = p["host"]
        if p.get("extra"):
            xs["extra"] = json.loads(p["extra"])
        sec = p.get("security", "none")
        ss: dict = {"network": "xhttp", "xhttpSettings": xs, "security": sec}
        if sec == "tls":
            tls: dict = {"serverName": p.get("sni") or s["server"], "fingerprint": p.get("fp") or "chrome"}
            if p.get("alpn"):
                tls["alpn"] = [a for a in p["alpn"].split(",") if a]
            if p.get("insecure"):
                tls["allowInsecure"] = True
            ss["tlsSettings"] = tls
        elif sec == "reality":
            ss["realitySettings"] = {"serverName": p.get("sni") or s["server"], "fingerprint": p.get("fp") or "chrome", "publicKey": p["pbk"],
                                     "shortId": p.get("sid", ""), "spiderX": p.get("spx") or ""}
        user = {"id": p["uuid"], "encryption": p.get("encryption") or "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        inbounds.append({"tag": f"in-{sid}", "listen": "127.0.0.1", "port": ports[sid], "protocol": "socks", "settings": {"auth": "noauth", "udp": True}})
        outbounds.append({"tag": f"out-{sid}", "protocol": "vless", "settings": {"vnext": [{"address": s["server"], "port": s["port"], "users": [user]}]},
                          "streamSettings": ss})
        rules.append({"type": "field", "inboundTag": [f"in-{sid}"], "outboundTag": f"out-{sid}"})
    return {"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"domainStrategy": "AsIs", "rules": rules}}


def render_dnsmasq(domains: list[str]) -> str:
    """dnsmasq кладёт IP этих доменов (и поддоменов) в nft-set, откуда трафик заворачивается в sing-box."""
    lines = ["# NetPanel: домены, которые идут через VPN (файл создаётся панелью)"]
    for d in sorted(set(domains)):
        lines.append(f"nftset=/{d}/4#inet#netpanel_vpn#vpn4")
    return "\n".join(lines) + "\n"


# DoH/DoT-серверы панели → обычный DNS-адрес тех же провайдеров (dnsmasq не умеет DoH/DoT)
PLAIN_DNS = {
    "cloudflare-dns.com": ("1.1.1.1", "1.0.0.1"),
    "one.one.one.one": ("1.1.1.1", "1.0.0.1"),
    "dns.quad9.net": ("9.9.9.9", "149.112.112.112"),
    "dns.google": ("8.8.8.8", "8.8.4.4"),
    "common.dot.dns.yandex.net": ("77.88.8.8", "77.88.8.1"),
    "dns.adguard-dns.com": ("94.140.14.14", "94.140.15.15"),
}


def plain_dns(address: str) -> tuple[str, ...]:
    """Адрес upstream из настроек → IP для dnsmasq; пусто, если превратить нельзя (dhcp/неизвестный хост)."""
    import ipaddress
    import re
    a = (address or "").strip()
    if not a or a == "dhcp":
        return ()
    host = re.sub(r"^[a-z]+://", "", a).split("/")[0]
    if host.startswith("["):
        return ()
    host, _, port = host.partition(":")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return PLAIN_DNS.get(host.lower(), ())
    if ip.version != 4:
        return ()
    return (f"{host}#{port}" if port and a.split("://")[0] in ("udp", "") else host,)


def render_dnsmasq_dns(routes, cfg) -> str:
    """Домены с выбранным в таблице DNS получают в dnsmasq свой upstream: server=/домен/IP."""
    addr = {u.name: u.address for u in cfg.upstreams if u.enabled} if cfg else {}
    lines = []
    for r in sorted(routes, key=lambda x: x.domain):
        if not r.dns or "/" in r.domain or r.domain.replace(".", "").isdigit():
            continue
        for ip in plain_dns(addr.get(r.dns, "" if cfg else r.dns)):
            lines.append(f"server=/{r.domain}/{ip}")
    if not lines:
        return ""
    return "# NetPanel: DNS-сервер, выбранный для домена в таблице\n" + "\n".join(lines) + "\n"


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
        json.dump(render_config([], [], {}, secrets.token_hex(16), argv[1]), f, indent=2)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))

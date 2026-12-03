"""Разбор /proc/net/nf_conntrack: активные соединения клиентов локальной сети."""
from __future__ import annotations

import hashlib
import ipaddress

LAN = ipaddress.ip_network("192.168.0.0/16")


def _kv(parts: list[str]) -> list[dict]:
    """Делит поля на два кортежа (прямое и обратное направление): src=… dst=… sport=… dport=… packets=… bytes=…"""
    tuples: list[dict] = []
    cur: dict = {}
    for p in parts:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        if k == "src" and "src" in cur:  # начало второго кортежа
            tuples.append(cur)
            cur = {}
        cur.setdefault(k, v)
    if cur:
        tuples.append(cur)
    return tuples


def parse(text: str) -> list[dict]:
    out = []
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 8 or f[0] != "ipv4":
            continue
        proto = f[2]
        if proto not in ("tcp", "udp"):
            continue
        t = _kv(f[4:])
        if len(t) < 2:
            continue
        o, r = t[0], t[1]
        try:
            src, dst = ipaddress.ip_address(o["src"]), ipaddress.ip_address(o["dst"])
        except (KeyError, ValueError):
            continue
        if src not in LAN or dst.is_private or dst.is_loopback or dst.is_multicast:
            continue  # только клиенты → интернет
        if o.get("dport") == "53":
            continue  # DNS-запросы не засоряют список
        if proto == "tcp" and f[5] in ("TIME_WAIT", "CLOSE", "SYN_SENT"):
            continue
        key = f"{proto}|{o['src']}|{o.get('sport')}|{o['dst']}|{o.get('dport')}"
        out.append({"id": hashlib.sha1(key.encode()).hexdigest()[:10], "proto": proto, "client": o["src"], "dst": o["dst"],
                    "dport": int(o.get("dport", 0) or 0), "up": int(o.get("bytes", 0) or 0), "down": int(r.get("bytes", 0) or 0)})
    return out

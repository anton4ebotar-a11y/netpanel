"""Разбор журнала dnsmasq (log-queries=extra) в записи DnsQuery.

Строки выглядят так (все четыре — один запрос, связанный номером и портом клиента):
  Dec  2 02:30:11 dnsmasq[812]: 17 192.168.50.10/53421 query[A] example.com from 192.168.50.10
  Dec  2 02:30:11 dnsmasq[812]: 17 192.168.50.10/53421 forwarded example.com to 1.1.1.1
  Dec  2 02:30:11 dnsmasq[812]: 17 192.168.50.10/53421 reply example.com is 93.184.216.34
  Dec  2 02:30:11 dnsmasq[812]: 17 192.168.50.10/53421 cached example.com is 93.184.216.34
Время в журнале с точностью до секунды, поэтому задержку ответа он не даёт (ms = None).
"""
from __future__ import annotations

import re
import time

from .models import DnsQuery

LINE = re.compile(r"^(\w{3})\s+(\d+)\s+(\d\d):(\d\d):(\d\d)\s+dnsmasq\[\d+\]:\s+(\d+)\s+(\S+)\s+(query\[(\w+)\]|forwarded|reply|cached|config|cached-stale|reply-stale)\s+(\S+)\s+(?:from|to|is)\s+(.*)$")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
TIMEOUT_S = 8  # «ушло наружу, ответа нет»


def _ts(mon: str, day: str, hh: str, mm: str, ss: str, now: float) -> float:
    lt = time.localtime(now)
    t = time.mktime((lt.tm_year, MONTHS.get(mon, 1), int(day), int(hh), int(mm), int(ss), 0, 0, -1))
    if t > now + 86400:  # журнал за конец прошлого года
        t = time.mktime((lt.tm_year - 1, MONTHS.get(mon, 1), int(day), int(hh), int(mm), int(ss), 0, 0, -1))
    return t


def _status(answer: str) -> str:
    a = answer.strip().upper()
    if a.startswith("NXDOMAIN"):
        return "nxdomain"
    if a.startswith(("SERVFAIL", "REFUSED", "FORMERR", "NOTIMP")):
        return "servfail"
    return "ok"


def parse(lines, now: float | None = None, names: dict[str, str] | None = None,
          upstream_names: dict[str, str] | None = None) -> list[DnsQuery]:
    """names: IP клиента -> имя; upstream_names: IP сервера -> имя из настроек. Результат: новые записи первыми."""
    now = now or time.time()
    names, upstream_names = names or {}, upstream_names or {}
    open_q: dict[tuple[str, str], dict] = {}
    done: list[DnsQuery] = []

    def finish(q: dict, answer: str, cached: bool, status: str, upstream: str | None = None):
        done.append(DnsQuery(time=q["t"], client=q["client"], client_name=names.get(q["client"], ""), domain=q["domain"],
                             qtype=q["qtype"], upstream=upstream or q.get("up") or ("cache" if cached else "local"),
                             answer=answer[:120], ms=None, status=status, cached=cached))

    for ln in lines:
        m = LINE.match(ln.rstrip("\n"))
        if not m:
            continue
        mon, day, hh, mm, ss, ident, cl, kind, qtype, domain, rest = m.groups()
        key = (ident, cl)
        if kind.startswith("query"):
            ip = cl.split("/")[0]
            open_q[key] = {"t": _ts(mon, day, hh, mm, ss, now), "client": ip, "domain": domain.lower().rstrip("."), "qtype": qtype or "A"}
            continue
        q = open_q.get(key)
        if not q:
            continue
        if kind == "forwarded":
            ip = rest.strip().split("#")[0]
            q["up"] = upstream_names.get(ip, ip)
        elif kind in ("reply", "cached", "config", "cached-stale", "reply-stale"):
            # на один запрос может быть несколько строк reply (цепочка CNAME + адреса): берём итоговые
            ans = rest.strip()
            if q.get("done"):
                if ans and not ans.startswith("<CNAME>") and q["answers"] < 3:
                    done[-1].answer = (done[-1].answer + ", " + ans)[:120]
                    q["answers"] += 1
                continue
            q["done"] = True
            q["answers"] = 1
            cached = kind.startswith("cached")
            finish(q, ans, cached, _status(ans), None if kind != "config" else "local")
    for key, q in open_q.items():
        if not q.get("done") and q.get("up") and now - q["t"] > TIMEOUT_S:
            finish(q, "", False, "timeout")
    done.sort(key=lambda x: x.time, reverse=True)
    return done

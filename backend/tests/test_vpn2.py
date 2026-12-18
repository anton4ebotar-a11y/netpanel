import base64
import json
import socket
import threading

import pytest

from app import subscriptions as subs
from app import vpn

from .conftest import H

UUID = "11111111-2222-3333-4444-555555555555"


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def vmess(**kw):
    d = {"v": "2", "ps": "VM", "add": "vm.example", "port": "443", "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
         "host": "vm.example", "path": "/w", "tls": "tls", "sni": "vm.example", **kw}
    return "vmess://" + b64(json.dumps(d))


# ---------- разбор ссылок ----------
def test_parse_vmess_trojan_ss_hy2():
    n = vpn.parse_one(vmess())
    assert n["protocol"] == "vmess" and n["name"] == "VM" and n["p"]["network"] == "ws" and n["p"]["security"] == "tls"
    kind, o = vpn.outbound({**n, "id": "1"}, "VM")
    assert kind == "outbounds" and o["type"] == "vmess" and o["uuid"] == UUID and o["transport"]["type"] == "ws" and o["tls"]["server_name"] == "vm.example"
    with pytest.raises(vpn.VpnError, match="только для VLESS"):
        vpn.parse_one(vmess(net="xhttp"))

    t = vpn.parse_one("trojan://s3cret@tr.example:8443?security=tls&sni=cdn.example&type=grpc&serviceName=svc#TR")
    o = vpn.outbound({**t, "id": "2"}, "TR")[1]
    assert o["type"] == "trojan" and o["password"] == "s3cret" and o["server_port"] == 8443
    assert o["transport"] == {"type": "grpc", "service_name": "svc"} and o["tls"]["server_name"] == "cdn.example"

    userinfo = b64("aes-256-gcm:pw")
    s1 = vpn.parse_one(f"ss://{userinfo}@ss.example:8388#SS1")
    s2 = vpn.parse_one("ss://" + b64("chacha20-ietf-poly1305:p2@ss2.example:1234") + "#SS2")
    s3 = vpn.parse_one("ss://aes-128-gcm:plain@ss3.example:99#SS3")
    assert (s1["server"], s1["p"]["method"], s1["port"]) == ("ss.example", "aes-256-gcm", 8388)
    assert (s2["server"], s2["p"]["password"], s2["port"]) == ("ss2.example", "p2", 1234)
    assert s3["p"]["password"] == "plain"
    assert vpn.outbound({**s1, "id": "3"}, "x")[1] == {"type": "shadowsocks", "tag": "x", "server": "ss.example", "server_port": 8388,
                                                        "method": "aes-256-gcm", "password": "pw"}
    with pytest.raises(vpn.VpnError, match="plugin"):
        vpn.parse_one(f"ss://{userinfo}@h:1?plugin=v2ray-plugin#x")
    with pytest.raises(vpn.VpnError, match="метод"):
        vpn.parse_one("ss://bf-cfb:pw@h:1#x")

    h = vpn.parse_one("hy2://pass@hy.example:443?sni=hy.example&insecure=1&obfs=salamander&obfs-password=ob#HY")
    o = vpn.outbound({**h, "id": "4"}, "HY")[1]
    assert o["type"] == "hysteria2" and o["tls"]["insecure"] and o["obfs"] == {"type": "salamander", "password": "ob"}
    assert vpn.transport_label(h) == "quic" and vpn.transport_label(n) == "ws+tls"
    with pytest.raises(vpn.VpnError, match="tuic"):
        vpn.parse_one("tuic://x@h:1")


def test_parse_subscription_formats():
    links = "\n".join([f"vless://{UUID}@a.example:443?type=ws&security=tls#A", vmess(), "trojan://p@t.example:443#T",
                       f"vless://{UUID}@x.example:443?type=kcp#bad", "garbage line", f"vless://{UUID}@a.example:443?type=ws&security=tls#A"])
    for body in (links, b64(links), b64(links).encode(), "\ufeff" + links):
        nodes, skipped = vpn.parse_subscription(body)
        assert [n["protocol"] for n in nodes] == ["vless", "vmess", "trojan"]  # дубль убран
        assert len(skipped) == 2 and any("kcp" in x for x in skipped)
    with pytest.raises(vpn.VpnError, match="JSON"):
        vpn.parse_subscription('{"outbounds": []}')
    with pytest.raises(vpn.VpnError, match="нет поддерживаемых"):
        vpn.parse_subscription("tuic://x@h:1\n")
    with pytest.raises(vpn.VpnError):
        vpn.parse_subscription("   ")
    assert subs.parse_userinfo("upload=1; download=2; total=30; expire=99") == {"upload": 1, "download": 2, "total": 30, "expire": 99}


# ---------- слияние подписки ----------
def test_merge_keeps_ids_and_user_state():
    sub = {"id": "s1", "name": "S", "exclude": "ИНФО"}
    n1, n2 = vpn.parse_one(f"vless://{UUID}@a.example:443#A"), vpn.parse_one("trojan://p@t.example:443#T")
    junk = vpn.parse_one("trojan://p@127.0.0.1:1#Осталось 5 ГБ")
    info = vpn.parse_one("trojan://q@i.example:443#ИНФО срок")
    manual = {**vpn.parse_one("http://p.example:80#A"), "id": "man", "group": "main", "sub": None, "enabled": True}  # то же имя «A»
    first, st = subs.merge([manual], sub, [n1, n2, junk, info])
    assert st == {"added": 2, "removed": 0, "kept": 0}
    mine = {x["name"]: x for x in first if x.get("sub") == "s1"}
    assert set(mine) == {"A 2", "T"}  # «A» занято ручным узлом; служебные и отфильтрованные не попали
    # пользователь выключил T и переименовал A 2; в новой выдаче пропал T и появился N
    for x in first:
        if x["name"] == "T":
            x["enabled"] = False
        if x["name"] == "A 2":
            x["name"], x["name_custom"] = "Мой", True
    n3 = vpn.parse_one("trojan://z@n.example:443#N")
    second, st = subs.merge(first, sub, [n1, n3])
    assert st == {"added": 1, "removed": 1, "kept": 1}
    mine2 = {x["name"]: x for x in second if x.get("sub") == "s1"}
    assert set(mine2) == {"Мой", "N"} and mine2["Мой"]["id"] == mine["A 2"]["id"]
    assert [x for x in second if x["id"] == "man"]  # чужие узлы не тронуты


# ---------- пулы и выбор узла ----------
def _spec(i, name, sub=None, group="main", enabled=True):
    return {"id": i, "name": name, "protocol": "http", "server": f"{name}.example", "port": 80, "p": {}, "group": group, "sub": sub, "enabled": enabled}


def test_plan_groups_strict_vs_soft():
    specs = [_spec("1", "A", "s1"), _spec("2", "B", "s1"), _spec("3", "C", "s2"), _spec("4", "D", "s2", enabled=False)]
    pools = [{"name": "work", "members": ["sub:s1"], "order": "ordered"}, {"name": "mix", "members": ["node:3", "node:1"], "order": "fastest"}]
    groups = {g["tag"]: g for g in vpn.plan_groups(specs, pools, {("work", "soft"), ("work", "strict"), ("mix", "soft"), ("auto", "soft"), ("node:2", "strict")})}
    assert set(groups) == {"work", "work!strict", "mix", "auto", "node:2!strict"}
    assert groups["work"]["pref"] == ["A", "B"] and groups["work"]["members"] == ["A", "B", "C"]  # мягкая: запасной C
    assert groups["work!strict"]["members"] == ["A", "B"]  # строгая: только пул
    assert groups["mix"]["pref"] == ["C", "A"] and groups["auto"]["members"] == ["A", "B", "C"]
    assert groups["node:2!strict"]["members"] == ["B"] and "D" not in groups["auto"]["members"]
    assert vpn.slug("work!strict") != "work!strict" and vpn.slug("work") == "work" and vpn.slug("work!strict") == vpn.slug("work!strict")
    assert vpn.pool_names(specs, pools) == ["auto", "work", "mix", "main"]
    assert vpn.pool_def("main", pools) == (["group:main"], "fastest")  # метка группы работает как пул


def H_(state, ms=None):
    return {"state": state, "ms": ms}


def test_choose_policies():
    soft = {"tag": "p", "policy": "soft", "order": "ordered", "pref": ["A", "B"], "members": ["A", "B", "C"]}
    strict = {**soft, "policy": "strict", "members": ["A", "B"]}
    fast = {**soft, "order": "fastest"}
    ok = lambda ms: H_("ok", ms)  # noqa: E731
    # по порядку: первый рабочий; вернулись на A, когда он ожил
    assert vpn.choose(soft, {"A": ok(90), "B": ok(10), "C": ok(5)}, None) == "A"
    assert vpn.choose(soft, {"A": H_("cut"), "B": ok(10), "C": ok(5)}, "A") == "B"
    assert vpn.choose(soft, {"A": ok(50), "B": ok(10)}, "B") == "A"
    # мягкая: пул мёртв → любой рабочий узел; строгая: остаёмся в пуле
    dead = {"A": H_("ip_blocked"), "B": H_("down"), "C": ok(70)}
    assert vpn.choose(soft, dead, "A") == "C"
    assert vpn.choose(strict, dead, "A") == "A" and vpn.choose(strict, dead, "C") == "A"
    # самый быстрый, без дёрганья из-за мелочей и с переходом при заметной разнице
    assert vpn.choose(fast, {"A": ok(100), "B": ok(90)}, "A") == "A"
    assert vpn.choose(fast, {"A": ok(300), "B": ok(50)}, "A") == "B"
    # непроверенные узлы лучше упавших, хуже проверенных
    assert vpn.choose(fast, {"A": H_("unknown"), "B": ok(500)}, None) == "B"
    assert vpn.choose(fast, {"A": H_("unknown"), "B": H_("cut")}, None) == "A"
    # закрепление важнее здоровья, но только узлом из группы
    assert vpn.choose(soft, {"A": ok(1), "B": H_("cut")}, "A", pin="B") == "B"
    assert vpn.choose(strict, {"A": ok(1)}, "A", pin="C") == "A"


# ---------- API ----------
def _login_subs(client, body, url="https://sub.example/s1"):
    client.app.state.backend.sub_bodies[url] = body
    return url


def test_subscription_lifecycle_and_pools(client):
    be = client.app.state.backend
    body = "\n".join(f"vless://{UUID}@h{i}.example:443?type=ws&security=tls#{n}" for i, n in enumerate(["fast", "cut-1", "dead-1", "down-1"]))
    url = _login_subs(client, b64(body))
    r = client.post("/api/subs", headers=H, json={"url": url, "name": "Моя"})
    assert r.status_code == 200, r.text
    sub = r.json()["sub"]
    assert r.json()["added"] == 4 and sub["count"] == 4 and sub["userinfo"]["total"] == 100
    assert client.post("/api/subs", headers=H, json={"url": url}).status_code == 409
    assert client.post("/api/subs", headers=H, json={"url": "ftp://x"}).status_code == 422
    assert client.post("/api/subs", headers=H, json={"url": "https://no.example/x"}).status_code == 422  # недоступна
    st = client.get("/api/vpn", headers=H).json()
    mine = [n for n in st["nodes"] if n["sub"] == sub["id"]]
    assert len(mine) == 4 and all(n["state"] == "unknown" for n in mine)

    # проверка: рабочий узел один, остальные — по своим причинам
    st = client.post("/api/vpn/test", headers=H, json={}).json()
    by = {n["name"]: n for n in st["nodes"] if n["sub"] == sub["id"]}
    assert by["fast"]["state"] == "ok" and by["fast"]["ip_ok"] is True and by["fast"]["latency_ms"]
    assert by["cut-1"]["state"] == "cut" and "16" in by["cut-1"]["detail"]
    assert by["dead-1"]["state"] == "ip_blocked" and by["dead-1"]["ip_ok"] is False
    assert by["down-1"]["state"] == "down"

    # пул «work» только из подписки; домены: строго и мягко
    assert client.put("/api/pools/work", headers=H, json={"members": [f"sub:{sub['id']}"], "order": "ordered"}).status_code == 200
    assert client.put("/api/pools/work", headers=H, json={"members": ["sub:nope"]}).status_code == 422
    assert client.put("/api/pools/auto", headers=H, json={"members": ["all"]}).status_code == 422
    assert client.put("/api/routes/strict.example.com", headers=H, json={"mode": "vpn", "target": "work", "policy": "strict"}).json()["policy"] == "strict"
    assert client.put("/api/routes/soft.example.com", headers=H, json={"mode": "vpn", "target": "work"}).json()["policy"] == "soft"
    assert client.put("/api/routes/x.example.com", headers=H, json={"mode": "vpn", "target": "нет"}).status_code == 422
    client.post("/api/apply", headers=H)
    out = client.app.state.settings.out_dir
    cfg = json.load(open(f"{out}/singbox/config.json"))
    sel = {o["tag"]: o for o in cfg["outbounds"] if o["type"] == "selector"}
    assert {"work", "work!strict", "probe"} <= set(sel)
    assert sel["work!strict"]["outbounds"] == ["fast", "cut-1", "dead-1", "down-1"]
    assert sel["work"]["outbounds"][:4] == sel["work!strict"]["outbounds"] and len(sel["work"]["outbounds"]) > 4  # + запасные узлы
    assert sel["work!strict"]["default"] == "fast" and sel["work"]["default"] == "fast"  # выбран единственный рабочий
    rs = {r["tag"]: r["path"] for r in cfg["route"]["rule_set"]}
    assert f"vpn-{vpn.slug('work!strict')}" in rs and "vpn-work" in rs
    strict_rules = json.load(open(f"{out}/singbox/vpn-{vpn.slug('work!strict')}.json"))["rules"][0]["domain_suffix"]
    assert strict_rules == ["strict.example.com"]
    assert json.load(open(f"{out}/singbox/vpn-work.json"))["rules"][0]["domain_suffix"] == ["soft.example.com"]
    dm = open(f"{out}/dnsmasq/netpanel-vpn.conf").read()
    assert "nftset=/strict.example.com/" in dm and "nftset=/soft.example.com/" in dm

    # единственный рабочий узел пула упал: мягкая уходит на запасной из других узлов, строгая остаётся в пуле
    manual = client.post("/api/nodes/import", headers=H, json={"text": "http://backup.example:3128#backup", "group": "spare"})
    assert manual.status_code == 200
    client.post("/api/vpn/test", headers=H, json={})
    be.node_health_override = None
    orig = be.node_health

    async def fail_fast(specs, targets=None):
        r = await orig(specs, targets)
        for s in specs:
            if s["name"] == "fast":
                r[s["id"]] = {"state": "cut", "ip_ok": True, "ip_ms": 5, "ms": 20, "kb": 16, "detail": "поток оборвался на 16 КБ (блок 16–32 КБ)"}
        return r
    be.node_health = fail_fast
    st = client.post("/api/vpn/test", headers=H, json={}).json()
    act = {g["tag"]: g["active"] for g in st["groups"]}
    assert act["work"] in ("fi-vless-reality", "fi-ws", "de-http", "backup")  # мягкая ушла на рабочий узел вне пула
    assert act["work!strict"] in ("fast", "cut-1", "dead-1", "down-1")  # строгая не вышла за пределы пула
    assert any("→" in e["text"] for e in client.get("/api/events", headers=H).json())

    # пул используется доменами → удалить нельзя; после смены — можно
    assert client.delete("/api/pools/work", headers=H).status_code == 409
    client.put("/api/routes/strict.example.com", headers=H, json={"mode": "direct"})
    client.put("/api/routes/soft.example.com", headers=H, json={"mode": "direct"})
    assert client.delete("/api/pools/work", headers=H).status_code == 200
    # удаление подписки убирает её узлы
    assert client.delete(f"/api/subs/{sub['id']}", headers=H).status_code == 200
    assert not [n for n in client.get("/api/vpn", headers=H).json()["nodes"] if n["sub"] == sub["id"]]


def test_subscription_refresh_error_keeps_nodes(client):
    body = f"vless://{UUID}@h.example:443?type=ws&security=tls#one\nvless://{UUID}@h2.example:443?type=ws&security=tls#two"
    url = _login_subs(client, b64(body), "https://sub.example/r")
    sub = client.post("/api/subs", headers=H, json={"url": url}).json()["sub"]
    ids = {n["id"] for n in client.get("/api/vpn", headers=H).json()["nodes"] if n["sub"] == sub["id"]}
    # провайдер отдал мусор → узлы остаются, ошибка видна
    client.app.state.backend.sub_bodies[url] = "это не подписка"
    r = client.post(f"/api/subs/{sub['id']}/refresh", headers=H).json()
    assert r["ok"] is False
    st = client.get("/api/vpn", headers=H).json()
    assert {n["id"] for n in st["nodes"] if n["sub"] == sub["id"]} == ids
    assert next(x for x in st["subs"] if x["id"] == sub["id"])["error"]
    # провайдер убрал один узел и добавил другой
    client.app.state.backend.sub_bodies[url] = b64(body.split("\n")[0] + f"\nvless://{UUID}@h3.example:443?type=ws&security=tls#three")
    r = client.post(f"/api/subs/{sub['id']}/refresh", headers=H).json()
    assert r["ok"] and (r["added"], r["removed"], r["kept"]) == (1, 1, 1)
    assert client.patch(f"/api/subs/{sub['id']}", headers=H, json={"exclude": "(["}).status_code == 422
    assert client.patch(f"/api/subs/{sub['id']}", headers=H, json={"enabled": False}).status_code == 200
    assert not any(n["enabled"] for n in client.get("/api/vpn", headers=H).json()["nodes"] if n["sub"] == sub["id"])


def test_route_policy_persists_and_old_db_migrates(tmp_path):
    import sqlite3
    from app.db import Store
    from app.models import Route
    old = tmp_path / "old.db"
    c = sqlite3.connect(old)
    c.executescript("CREATE TABLE routes(domain TEXT PRIMARY KEY, mode TEXT NOT NULL, target TEXT, dns TEXT, source TEXT NOT NULL DEFAULT 'auto',"
                    " note TEXT NOT NULL DEFAULT '', probe TEXT, updated_at REAL NOT NULL, expires_at REAL, prev TEXT);"
                    "INSERT INTO routes VALUES('a.com','vpn','finland',NULL,'manual','',NULL,1,NULL,NULL);")
    c.commit()
    c.close()
    st = Store(str(old))
    assert st.get("a.com").policy == "soft"
    st.upsert(Route(domain="b.com", mode="vpn", target="x", policy="strict"))
    assert st.get("b.com").policy == "strict"


# ---------- сетевой код: SOCKS, HTTP, проверки узла ----------
def _serve(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def _socks_to(target_port):
    """Минимальный SOCKS5-сервер: принимает CONNECT и соединяет с 127.0.0.1:target_port."""
    def h(c):
        try:
            assert c.recv(3) == b"\x05\x01\x00"
            c.sendall(b"\x05\x00")
            hdr = c.recv(4)
            ln = c.recv(1)[0]
            c.recv(ln + 2)
            assert hdr[3] == 3
            up = socket.create_connection(("127.0.0.1", target_port))
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)

            def pipe(a, b):
                try:
                    while d := a.recv(65536):
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    for s in (a, b):
                        try:
                            s.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
            threading.Thread(target=pipe, args=(up, c), daemon=True).start()
            pipe(c, up)
        except Exception:  # noqa: BLE001
            c.close()
    return _serve(h)


def test_http_get_over_socks_with_chunked_and_redirect():
    def web(c):
        req = c.recv(4096).decode()
        if req.startswith("GET /old"):
            c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n")
        else:
            c.sendall(b"HTTP/1.1 200 OK\r\nsubscription-userinfo: total=5\r\nTransfer-Encoding: chunked\r\n\r\n"
                      b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        c.close()
    _, wport = _serve(web)
    _, sport = _socks_to(wport)
    st, headers, body = subs.http_get_socks("http://sub.example:80/old", ("127.0.0.1", sport), timeout=5)
    assert st == 200 and body == b"hello world" and headers["subscription-userinfo"] == "total=5"
    # SOCKS-сервер ответил ошибкой → понятное исключение
    from app.probe import SocksError, socks5_connect

    def refuse(c):
        c.recv(3)
        c.sendall(b"\x05\x00")
        c.recv(64)
        c.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
        c.close()
    _, rport = _serve(refuse)
    with pytest.raises(SocksError, match="код 5"):
        socks5_connect(("127.0.0.1", rport), "x.example", 443, 3)


def test_tunnel_check_classification(monkeypatch):
    from app import probe
    R = probe.ProbeResult
    seq = {"r": []}
    monkeypatch.setattr(probe, "deep_probe", lambda host, **kw: seq["r"].pop(0))
    seq["r"] = [R(True, 120, 40, "", "tls+32k")]
    assert probe.tunnel_check(("127.0.0.1", 1)) == {"state": "ok", "ms": 120, "kb": 40, "detail": ""}
    # оборвалось на ~16 КБ на обоих тестовых хостах → блок 16–32 КБ
    seq["r"] = [R(False, 100, 16, "соединение оборвано на 16 КБ", "tls+data"), R(False, 100, 15, "данные застряли на 15 КБ", "tls+data")]
    r = probe.tunnel_check(("127.0.0.1", 1))
    assert r["state"] == "cut" and r["kb"] == 15 and "16–32" in r["detail"]
    # первый хост не ответил, второй сработал — узел рабочий
    seq["r"] = [R(False, 100, 0, "сайт не отвечает после рукопожатия", "tls+data"), R(True, 90, 33, "", "tls+32k")]
    assert probe.tunnel_check(("127.0.0.1", 1))["state"] == "ok"
    # узел не смог установить соединение
    seq["r"] = [R(False, None, 0, "узел не отвечает (таймаут)", "tcp"), R(False, None, 0, "узел не отвечает (таймаут)", "tcp")]
    r = probe.tunnel_check(("127.0.0.1", 1))
    assert r["state"] == "down" and "не отвечает" in r["detail"]


def test_tcp_check(monkeypatch):
    from app import probe
    srv, port = _serve(lambda c: c.close())
    ok, ms, why = probe.tcp_check("127.0.0.1", port)
    assert ok and why == "" and ms is not None
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # порт заведомо свободен: никто не слушает
    ok, ms, why = probe.tcp_check("127.0.0.1", port, timeout=1)
    assert not ok and str(port) in why
    monkeypatch.setattr(probe, "resolve_v4", lambda h, d=None: [])
    assert probe.tcp_check("nope.example", 1)[2].startswith("DNS")


def test_real_node_health_flow(tmp_path, monkeypatch):
    import asyncio
    from app.adapters import real
    from app.config import Settings
    from app import probe
    be = real.RealBackend(Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), singbox_dir=str(tmp_path / "sb")))
    calls = []

    async def fake_run(*a, **k):
        return 0, ""
    monkeypatch.setattr(real, "_run", fake_run)

    async def fake_select(group, name):
        calls.append((group, name))
        return name != "ghost"
    monkeypatch.setattr(be, "select_node", fake_select)
    monkeypatch.setattr(probe, "tcp_check", lambda s, p, *a, **k: (False, None, "таймаут") if s == "blocked.example" else (True, 12, ""))
    monkeypatch.setattr(probe, "tunnel_check", lambda proxy, targets=None: {"state": "cut", "ms": 50, "kb": 16, "detail": "оборв"} if calls[-1][1] == "cutty" else
                        {"state": "ok", "ms": 40, "kb": 33, "detail": ""})
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: type("S", (), {"close": lambda self: None})())
    mk = lambda i, n, srv, proto="http": {"id": i, "name": n, "protocol": proto, "server": srv, "port": 80, "p": {}}  # noqa: E731
    specs = [mk("1", "good", "g.example"), mk("2", "blocked", "blocked.example"), mk("3", "cutty", "c.example"), mk("4", "wg", "w.example", "wireguard"),
             mk("5", "ghost", "gh.example")]
    res = asyncio.run(be.node_health(specs, None))
    assert res["1"]["state"] == "ok" and res["1"]["ip_ok"] is True
    assert res["2"]["state"] == "ip_blocked" and res["2"]["ip_ok"] is False and "таймаут" in res["2"]["detail"]
    assert res["3"]["state"] == "cut" and res["3"]["kb"] == 16
    assert res["4"]["state"] == "ok" and res["4"]["ip_ok"] is None  # UDP-протокол: адрес по TCP не проверяется
    assert res["5"]["state"] == "unknown" and "Применить" in res["5"]["detail"]
    assert [c[0] for c in calls] == ["probe"] * 4 and "blocked" not in [c[1] for c in calls]  # заблокированный по IP через туннель не гоняем

    # sing-box не запущен → «не проверен» с причиной, а не «упал»
    async def stopped(*a, **k):
        return (3, "") if a[:2] == ("systemctl", "is-active") else (0, "")
    monkeypatch.setattr(real, "_run", stopped)
    res = asyncio.run(be.node_health([mk("1", "good", "g.example")], None))
    assert res["1"]["state"] == "unknown" and "не запущен" in res["1"]["detail"]

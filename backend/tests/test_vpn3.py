import asyncio
import json
import socket
import threading
import time

import pytest

from app import probe, vpn

from .conftest import H

UUID = "11111111-2222-3333-4444-555555555555"
XH = (f"vless://{UUID}@xh.example:443?type=xhttp&security=reality&pbk=PUBKEY&sid=ab&sni=www.example.com&fp=chrome&path=%2Fapi&host=cdn.example"
      "&mode=packet-up&flow=&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#XH")


def test_parse_xhttp_and_outbound_bridge():
    n = vpn.parse_one(XH)
    assert n["protocol"] == "vless" and n["p"]["network"] == "xhttp" and n["p"]["mode"] == "packet-up"
    assert n["p"]["path"] == "/api" and n["p"]["host"] == "cdn.example" and json.loads(n["p"]["extra"]) == {"xPaddingBytes": "100-1000"}
    assert vpn.transport_label(n) == "xhttp+reality"
    assert vpn.parse_one(XH.replace("type=xhttp", "type=splithttp"))["p"]["network"] == "xhttp"
    for bad in (XH.replace("mode=packet-up", "mode=weird"), XH.replace("%7B%22xPaddingBytes%22%3A%22100-1000%22%7D", "notjson")):
        with pytest.raises(vpn.VpnError):
            vpn.parse_one(bad)
    spec = {**n, "id": "n1", "enabled": True}
    ports = vpn.xhttp_ports([spec])
    kind, o = vpn.outbound(spec, "XH", ports)
    assert kind == "outbounds" and o == {"type": "socks", "tag": "XH", "server": "127.0.0.1", "server_port": ports["n1"], "version": "5"}
    assert vpn.XHTTP_BASE <= ports["n1"] < vpn.XHTTP_BASE + vpn.XHTTP_SPAN
    with pytest.raises(vpn.VpnError):
        vpn.outbound(spec, "XH", {})


def test_xhttp_ports_stable_and_unique():
    specs = []
    for i in range(300):
        n = vpn.parse_one(XH)
        specs.append({**n, "id": f"id{i:04d}", "enabled": True})
    a = vpn.xhttp_ports(specs)
    assert len(set(a.values())) == 300  # коллизии разрешены
    # добавление/удаление других узлов не двигает порт, если коллизий нет
    solo = vpn.xhttp_ports([specs[5]])
    assert solo["id0005"] == vpn.XHTTP_BASE + int(__import__("hashlib").sha1(b"id0005").hexdigest()[:8], 16) % vpn.XHTTP_SPAN
    assert vpn.xhttp_ports(specs) == a
    off = [{**s, "enabled": False} if i == 0 else s for i, s in enumerate(specs)]
    assert "id0000" not in vpn.xhttp_ports(off)


def test_render_xray_reality_and_tls():
    r = {**vpn.parse_one(XH), "id": "r1", "enabled": True}
    t = {**vpn.parse_one(f"vless://{UUID}@t.example:8443?type=xhttp&security=tls&sni=t.example&alpn=h2&path=/x#T"), "id": "t1", "enabled": True}
    ws = {**vpn.parse_one(f"vless://{UUID}@w.example:443?type=ws&security=tls#W"), "id": "w1", "enabled": True}
    off = {**vpn.parse_one(XH), "id": "o1", "enabled": False}
    assert vpn.render_xray([ws, off]) is None
    cfg = vpn.render_xray([ws, off, t, r])
    ports = vpn.xhttp_ports([r, t])
    ins = {i["tag"]: i for i in cfg["inbounds"]}
    assert set(ins) == {"in-r1", "in-t1"} and ins["in-r1"]["listen"] == "127.0.0.1" and ins["in-r1"]["port"] == ports["r1"]
    assert ins["in-t1"]["settings"] == {"auth": "noauth", "udp": True}
    outs = {o["tag"]: o for o in cfg["outbounds"]}
    ss = outs["out-r1"]["streamSettings"]
    assert ss["network"] == "xhttp" and ss["security"] == "reality" and ss["realitySettings"]["publicKey"] == "PUBKEY"
    assert ss["xhttpSettings"] == {"path": "/api", "mode": "packet-up", "host": "cdn.example", "extra": {"xPaddingBytes": "100-1000"}}
    assert outs["out-r1"]["settings"]["vnext"][0]["users"][0] == {"id": UUID, "encryption": "none"}
    st = outs["out-t1"]["streamSettings"]
    assert st["security"] == "tls" and st["tlsSettings"] == {"serverName": "t.example", "fingerprint": "chrome", "alpn": ["h2"]}
    assert outs["out-t1"]["settings"]["vnext"][0]["port"] == 8443
    assert {(x["inboundTag"][0], x["outboundTag"]) for x in cfg["routing"]["rules"]} == {("in-r1", "out-r1"), ("in-t1", "out-t1")}


def test_sing_box_config_uses_bridge(client):
    r = client.post("/api/nodes/import", headers=H, json={"text": XH, "group": "main"})
    assert r.status_code == 200, r.text
    client.post("/api/apply", headers=H)
    out = client.app.state.settings.out_dir
    cfg = json.load(open(f"{out}/singbox/config.json"))
    xh = next(o for o in cfg["outbounds"] if o["tag"] == "XH")
    assert xh["type"] == "socks" and xh["server"] == "127.0.0.1"
    xr = json.load(open(f"{out}/xray/config.json"))
    assert xr["inbounds"][0]["port"] == xh["server_port"]
    n = next(x for x in client.get("/api/nodes", headers=H).json() if x["name"] == "XH")
    assert n["transport"] == "xhttp+reality"
    # удалили единственный xhttp-узел → xray-конфиг пустой (служба не нужна)
    client.delete(f"/api/nodes/{n['id']}", headers=H)
    client.post("/api/apply", headers=H)
    assert open(f"{out}/xray/config.json").read() == ""


# ---------- реальный адаптер: Xray ----------
def _real(tmp_path):
    from app.adapters import real
    from app.config import Settings
    return real, real.RealBackend(Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"),
                                           singbox_dir=str(tmp_path / "sb"), xray_dir=str(tmp_path / "xr")))


def test_apply_xray_restarts_only_on_change(tmp_path, monkeypatch):
    real, be = _real(tmp_path)
    fake = tmp_path / "xray"
    fake.write_text("")
    monkeypatch.setattr(real.shutil, "which", lambda n: str(fake) if n == "xray" else None)
    calls = []
    state = {"active": False, "test_rc": 0}

    async def run(*a, **k):
        calls.append(a)
        if a[:2] == ("systemctl", "is-active"):
            return (0 if state["active"] else 3), ""
        if len(a) > 2 and a[1:3] == ("run", "-test"):
            # настоящий Xray определяет формат по расширению файла; проверяем, что и расширение, и формат заданы
            assert a[3:5] == ("-format", "json") and a[-1].endswith(".json")
            return state["test_rc"], "bad config line"
        if "restart" in a:
            state["active"] = True
        return 0, ""
    monkeypatch.setattr(real, "_run", run)
    cfg = '{"inbounds": []}'
    assert asyncio.run(be._apply_xray(cfg)) == ""
    assert (tmp_path / "xr" / "config.json").read_text() == cfg and oct((tmp_path / "xr" / "config.json").stat().st_mode & 0o777) == "0o600"
    assert sum("restart" in c for c in calls) == 1
    assert asyncio.run(be._apply_xray(cfg)) == ""  # без изменений и служба работает: не трогаем
    assert sum("restart" in c for c in calls) == 1
    state["test_rc"] = 1
    note = asyncio.run(be._apply_xray('{"inbounds": [1]}'))
    assert "не прошёл проверку" in note and "bad config line" in note
    assert (tmp_path / "xr" / "config.json").read_text() == cfg and not (tmp_path / "xr" / "config.new.json").exists()
    # xhttp-узлов не осталось → служба останавливается
    assert asyncio.run(be._apply_xray("")) == ""
    assert any("stop" in c for c in calls)
    # Xray не установлен
    fake.unlink()
    assert "install-xray.sh" in asyncio.run(be._apply_xray(cfg))


def test_node_health_xhttp_needs_xray(tmp_path, monkeypatch):
    real, be = _real(tmp_path)
    monkeypatch.setattr(probe, "tcp_check", lambda s, p, *a, **k: (True, 10, ""))
    monkeypatch.setattr(probe, "tunnel_check", lambda proxy, targets=None: {"state": "ok", "ms": 40, "kb": 33, "detail": ""})

    async def run(*a, **k):
        return (0, "") if a[1:3] == ("is-active", "sing-box.service") else (3, "")
    monkeypatch.setattr(real, "_run", run)

    async def sel(g, n):
        return True
    monkeypatch.setattr(be, "select_node", sel)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: type("S", (), {"close": lambda self: None})())
    x = {**vpn.parse_one(XH), "id": "x1", "enabled": True}
    w = {**vpn.parse_one("http://p.example:3128#plain"), "id": "w1", "enabled": True}
    res = asyncio.run(be.node_health([x, w], None))
    assert res["x1"]["state"] == "unknown" and "install-xray.sh" in res["x1"]["detail"]
    assert res["w1"]["state"] == "ok"


# ---------- замер скорости ----------
def _http_server(body_len: int, status: str = "200 OK", slow: float = 0.0):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def handle(c):
        try:
            c.recv(4096)
            c.sendall(f"HTTP/1.1 {status}\r\nContent-Length: {body_len}\r\n\r\n".encode())
            sent = 0
            while sent < body_len:
                n = min(65536, body_len - sent)
                c.sendall(b"x" * n)
                sent += n
                if slow:
                    time.sleep(slow)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def _patch_plain(monkeypatch, port):
    monkeypatch.setattr(probe, "socks5_connect", lambda proxy, host, p, timeout: socket.create_connection(("127.0.0.1", port), timeout=5))

    class Ctx:
        def wrap_socket(self, raw, server_hostname=None):
            return raw
    monkeypatch.setattr(probe.ssl, "create_default_context", lambda *a, **k: Ctx())


def test_speed_check_measures_and_classifies(monkeypatch):
    _patch_plain(monkeypatch, _http_server(8_000_000))
    r = probe.speed_check(("127.0.0.1", 1), targets=[("x.example", "/f")], seconds=5)
    assert r["detail"] == "" and r["mbps"] and r["mbps"] > 50 and 7.5 <= r["mb"] <= 8.1  # локально быстро: главное — число и объём
    # ограничение по времени: медленный источник не держит нас дольше seconds
    _patch_plain(monkeypatch, _http_server(5_000_000, slow=0.05))
    t0 = time.time()
    r = probe.speed_check(("127.0.0.1", 1), targets=[("x.example", "/f")], seconds=1.0)
    assert time.time() - t0 < 4 and r["mbps"] and 0 < r["mbps"] < 40
    # ошибка сервера и «обрыв»: понятная причина, второй хост пробуется
    _patch_plain(monkeypatch, _http_server(100, status="403 Forbidden"))
    r = probe.speed_check(("127.0.0.1", 1), targets=[("x.example", "/f")])
    assert r["mbps"] is None and "403" in r["detail"]
    _patch_plain(monkeypatch, _http_server(20_000))
    r = probe.speed_check(("127.0.0.1", 1), targets=[("x.example", "/f")])
    assert r["mbps"] is None and "обрыв" in r["detail"]


def test_speed_api_flow(client):
    body = "\n".join(f"vless://{UUID}@h{i}.example:443?type=ws&security=tls#{n}" for i, n in enumerate(["fast", "slow-1", "dead-1"]))
    import base64
    url = "https://sub.example/sp"
    client.app.state.backend.sub_bodies[url] = base64.b64encode(body.encode())
    sub = client.post("/api/subs", headers=H, json={"url": url}).json()["sub"]
    # без проверки нет рабочих узлов → понятная ошибка
    r = client.post("/api/vpn/speed", headers=H, json={})
    assert r.status_code == 422
    client.post("/api/vpn/test", headers=H, json={})
    r = client.post("/api/vpn/speed", headers=H, json={})
    assert r.status_code == 200 and r.json()["started"] >= 2  # рабочие: fast, slow-1 (+ демо-узлы)
    for _ in range(50):
        st = client.get("/api/vpn", headers=H).json()
        if not st["speed"]["running"]:
            break
        time.sleep(0.1)
    assert st["speed"]["running"] is False and st["speed"]["done"] == st["speed"]["total"]
    by = {n["name"]: n for n in st["nodes"] if n["sub"] == sub["id"]}
    assert by["slow-1"]["speed_mbps"] == 3.2 and by["fast"]["speed_mbps"] > 40 and by["fast"]["speed_at"]
    assert by["dead-1"]["speed_mbps"] is None  # нерабочие не мерили
    # один выбранный узел, в том числе нерабочий: причина видна
    ids = {n["name"]: n["id"] for n in st["nodes"]}
    assert client.post("/api/vpn/speed", headers=H, json={"ids": [ids["dead-1"]]}).status_code == 200
    for _ in range(50):
        st = client.get("/api/vpn", headers=H).json()
        if not st["speed"]["running"]:
            break
        time.sleep(0.1)
    d = next(n for n in st["nodes"] if n["name"] == "dead-1")
    assert d["speed_mbps"] is None and d["speed_detail"]
    # удалили подписку — результаты её узлов тоже уходят
    client.delete(f"/api/subs/{sub['id']}", headers=H)
    assert "slow-1" not in {n["name"] for n in client.get("/api/vpn", headers=H).json()["nodes"]}

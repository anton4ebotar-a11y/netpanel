from .conftest import H


def test_health_open(client):
    assert client.get("/api/health").json()["ok"]


def test_auth_required(client):
    assert client.get("/api/routes").status_code == 401
    assert client.get("/api/routes", headers={"Authorization": "Bearer x"}).status_code == 401


def test_routes_seeded_and_filter(client):
    r = client.get("/api/routes", headers=H).json()
    assert len(r) >= 5
    assert all(x["mode"] == "vpn" for x in client.get("/api/routes?mode=vpn", headers=H).json())
    assert client.get("/api/routes?q=youtube", headers=H).json()[0]["domain"] == "youtube.com"


def test_put_and_delete(client):
    r = client.put("/api/routes/Example.org", headers=H, json={"mode": "vpn", "target": "finland"})
    assert r.status_code == 200 and r.json()["source"] == "manual" and r.json()["domain"] == "example.org"
    assert client.delete("/api/routes/example.org", headers=H).status_code == 200
    assert client.delete("/api/routes/example.org", headers=H).status_code == 404


def test_validation(client):
    assert client.put("/api/routes/bad_domain", headers=H, json={"mode": "direct"}).status_code == 422
    assert client.put("/api/routes/a.com", headers=H, json={"mode": "zapret", "target": "nope"}).status_code == 422
    assert client.put("/api/routes/a.com", headers=H, json={"mode": "vpn", "target": "x"}).status_code == 422
    assert client.put("/api/routes/a.com", headers=H, json={"mode": "direct", "dns": "x"}).status_code == 422


def test_direct_drops_target(client):
    r = client.put("/api/routes/a.com", headers=H, json={"mode": "direct", "target": "finland"}).json()
    assert r["target"] is None


def test_overview_nodes_dns_probe(client):
    o = client.get("/api/overview", headers=H).json()
    assert o["routes_total"] == sum(o["by_mode"].values())
    assert len(client.get("/api/nodes", headers=H).json()) == 3
    assert client.get("/api/dns?limit=5", headers=H).json()
    assert client.post("/api/routes/youtube.com/probe", headers=H).json()["probe"]


def test_select_node(client):
    assert client.post("/api/nodes/finland/fi-ws/select", headers=H).status_code == 200
    st = client.get("/api/vpn", headers=H).json()
    g = next(x for x in st["groups"] if x["tag"] == "finland")
    assert g["active"] == "fi-ws" and g["pinned"] == "fi-ws"
    assert next(n for n in st["nodes"] if n["name"] == "fi-ws")["selected"]
    # снять закрепление — вернётся выбор по проверкам
    assert client.delete("/api/vpn/pins/finland", headers=H).status_code == 200
    g = next(x for x in client.get("/api/vpn", headers=H).json()["groups"] if x["tag"] == "finland")
    assert g["pinned"] is None
    assert client.post("/api/nodes/zzz/fi-http/select", headers=H).status_code == 404


def test_apply_writes_files(client, tmp_path):
    r = client.post("/api/apply", headers=H).json()
    assert "zapret/exclude.txt" in r["written"]
    assert (tmp_path / "out" / "zapret" / "hostlist-yt-split.txt").read_text().startswith("googlevideo.com")


def test_ws(client):
    import pytest
    with pytest.raises(Exception):
        with client.websocket_connect("/api/connections?token=bad"):
            pass
    with client.websocket_connect("/api/connections?token=t") as ws:
        assert isinstance(ws.receive_json(), list)


def test_system_and_overview(client):
    s = client.get("/api/system", headers=H).json()
    assert s["ram"]["total"] > s["ram"]["used"] > 0 and len(s["history"]["cpu"]) == 90 and len(s["cpu"]["cores"]) == 4
    o = client.get("/api/overview", headers=H).json()
    assert o["mode"]["mode"] == "smart" and "dns_errors" in o


def test_dns_config_roundtrip(client):
    cfg = client.get("/api/dns/config", headers=H).json()
    assert cfg["mode"] == "parallel"
    cfg["upstreams"].append({"name": "my-dns", "address": "9.9.9.9", "enabled": True})
    cfg["mode"] = "fastest_addr"
    assert client.put("/api/dns/config", headers=H, json=cfg).status_code == 200
    assert "my-dns" in client.get("/api/options", headers=H).json()["dns_upstreams"]
    assert client.put("/api/routes/z.com/dns", headers=H, json={"dns": "my-dns"}).json()["dns"] == "my-dns"
    # удаляем сервер -> привязка снимается
    cfg["upstreams"] = [u for u in cfg["upstreams"] if u["name"] != "my-dns"]
    client.put("/api/dns/config", headers=H, json=cfg)
    assert client.get("/api/routes?q=z.com", headers=H).json()[0]["dns"] is None


def test_dns_config_validation(client):
    cfg = client.get("/api/dns/config", headers=H).json()
    dup = {**cfg, "upstreams": cfg["upstreams"] + [cfg["upstreams"][0]]}
    assert client.put("/api/dns/config", headers=H, json=dup).status_code == 422
    none = {**cfg, "upstreams": [{**u, "enabled": False} for u in cfg["upstreams"]]}
    assert client.put("/api/dns/config", headers=H, json=none).status_code == 422
    bad = {**cfg, "upstreams": [{"name": "Bad Name", "address": "1.1.1.1"}]}
    assert client.put("/api/dns/config", headers=H, json=bad).status_code == 422
    assert client.put("/api/routes/a.com/dns", headers=H, json={"dns": "nope"}).status_code == 422


def test_dns_queries_stats_test(client):
    q = client.get("/api/dns/queries?limit=20", headers=H).json()
    assert q and {"client_name", "status", "qtype", "answer"} <= set(q[0])
    errs = client.get("/api/dns/queries?errors=true&limit=500", headers=H).json()
    assert errs and all(x["status"] in ("nxdomain", "servfail", "timeout") for x in errs)
    st = client.get("/api/dns/stats", headers=H).json()
    assert st["total"] > 0 and st["upstreams"] and st["top_clients"]
    t = client.post("/api/dns/test", headers=H).json()
    assert len(t) == 4 and {"name", "ok", "ms"} <= set(t[0])


def test_zapret(client):
    z = client.get("/api/zapret", headers=H).json()
    assert z["version"] == "72.4" and not z["update_available"] and z["profiles"][0]["domains"] >= 0
    assert client.post("/api/zapret/check", headers=H).json()["update_available"]
    assert client.post("/api/zapret/update", headers=H).json()["version"] == "72.5"
    assert client.post("/api/zapret/restart", headers=H).json()["running"]


def test_devices_policy_mode_events(client):
    d = client.get("/api/devices", headers=H).json()
    mac = d[0]["mac"]
    assert client.put(f"/api/devices/{mac}/policy", headers=H, json={"policy": "direct"}).status_code == 200
    assert [x for x in client.get("/api/devices", headers=H).json() if x["mac"] == mac][0]["policy"] == "direct"
    assert client.put("/api/devices/00:00:00:00:00:00/policy", headers=H, json={"policy": "direct"}).status_code == 404
    m = client.put("/api/mode", headers=H, json={"mode": "direct", "minutes": 15}).json()
    assert m["mode"] == "direct" and 800 < m["remaining_s"] <= 900
    assert client.put("/api/mode", headers=H, json={"mode": "direct", "minutes": 0}).status_code == 422
    client.post("/api/apply", headers=H)
    ev = client.get("/api/events", headers=H).json()
    assert any("Режим" in e["text"] for e in ev) and ev[0]["ts"] >= ev[-1]["ts"]


def test_mode_autorevert(client):
    import time
    client.put("/api/mode", headers=H, json={"mode": "direct", "minutes": 1})
    st = client.app.state.store
    st.set_setting("mode", {"mode": "direct", "until": time.time() - 1})
    assert client.get("/api/mode", headers=H).json()["mode"] == "smart"


def test_device_rename(client):
    devs = client.get("/api/devices", headers=H).json()
    mac = devs[0]["mac"]
    r = client.put(f"/api/devices/{mac}/name", headers=H, json={"name": "  Мой   ноутбук "})
    assert r.json()["name"] == "Мой ноутбук"
    d = next(x for x in client.get("/api/devices", headers=H).json() if x["mac"] == mac)
    assert d["name"] == "Мой ноутбук" and d["renamed"] and d["auto_name"] == devs[0]["name"]
    client.put(f"/api/devices/{mac}/name", headers=H, json={"name": ""})
    d = next(x for x in client.get("/api/devices", headers=H).json() if x["mac"] == mac)
    assert not d["renamed"] and d["name"] == devs[0]["name"]

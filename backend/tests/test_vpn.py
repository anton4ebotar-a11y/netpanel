import json

import pytest

from app import vpn
from .conftest import H

UUID = "11111111-1111-1111-1111-111111111111"
WG = """[Interface]
PrivateKey = YB2uZkbT2Kr0dVcHGdl0ccsB56dkEX7bFa8CyWXKQVs=
Address = 10.8.0.2/32
DNS = 1.1.1.1
MTU = 1380
[Peer]
PublicKey = 5yq7r3XJ0qM0d3NVNpPCSb0m8ULwZ9QqLwB4DdTzR0w=
PresharedKey = 0Ihn1Sy5g2nQZVr8GJq0cYk9B4lq0HkE7YkVgbq0m1I=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wg.example.com:51820
"""


def one(text):
    return vpn.parse_input(text)[0]


def test_vless_transports():
    ws = one(f"vless://{UUID}@h.example:443?type=ws&security=tls&sni=h.example&path=%2Fws%3Fed%3D2048&host=cdn.example&fp=chrome#WS")
    kind, o = vpn.outbound({**ws, "id": "1"}, "WS")
    assert kind == "outbounds" and o["transport"] == {"type": "ws", "path": "/ws?ed=2048", "headers": {"Host": "cdn.example"}}
    assert o["tls"]["server_name"] == "h.example" and o["tls"]["utls"]["fingerprint"] == "chrome"
    g = one(f"vless://{UUID}@h.example:443?type=grpc&security=tls&serviceName=svc#G")
    assert vpn.outbound(g, "G")[1]["transport"] == {"type": "grpc", "service_name": "svc"}
    hu = one(f"vless://{UUID}@h.example:443?type=httpupgrade&security=tls&path=/u&host=h.example#H")
    assert vpn.outbound(hu, "H")[1]["transport"]["type"] == "httpupgrade"
    r = one(f"vless://{UUID}@1.2.3.4:443?type=tcp&security=reality&pbk=PUB&sid=ab&flow=xtls-rprx-vision&sni=x.com&fp=firefox#R")
    o = vpn.outbound(r, "R")[1]
    assert o["flow"] == "xtls-rprx-vision" and o["tls"]["reality"] == {"enabled": True, "public_key": "PUB", "short_id": "ab"}
    assert "transport" not in o and vpn.transport_label(r) == "tcp+reality"


def test_vless_rejects():
    with pytest.raises(vpn.VpnError, match="xhttp"):
        one(f"vless://{UUID}@h.example:443?type=xhttp&security=tls#X")
    with pytest.raises(vpn.VpnError, match="UUID"):
        one("vless://nope@h.example:443?type=tcp#X")
    with pytest.raises(vpn.VpnError, match="Telegram"):
        one("tg://proxy?server=a&port=443&secret=ee00")
    with pytest.raises(vpn.VpnError):
        one(f"vless://{UUID}@h.example:99999?type=tcp#X")


def test_wireguard_and_proxies():
    wg = one(WG)
    kind, e = vpn.outbound(wg, "wg")
    assert kind == "endpoints" and e["type"] == "wireguard" and e["address"] == ["10.8.0.2/32"] and e["mtu"] == 1380
    assert e["peers"][0]["address"] == "wg.example.com" and e["peers"][0]["port"] == 51820 and e["peers"][0]["pre_shared_key"]
    with pytest.raises(vpn.VpnError):
        one(WG.replace("PrivateKey = YB2u", "PrivateKey = ZZ"))
    h = one("http://user:p%40ss@proxy.example:3128#P")
    assert vpn.outbound(h, "p")[1] == {"type": "http", "tag": "p", "server": "proxy.example", "server_port": 3128, "username": "user", "password": "p@ss"}
    s = one("socks5://1.2.3.4:1080")
    assert vpn.outbound(s, "s")[1]["version"] == "5"
    assert vpn.outbound(one("https://proxy.example#T"), "t")[1]["tls"]["enabled"]


def test_render_config_groups_and_rules():
    specs = [{**one(f"vless://{UUID}@a.example:443?type=ws&security=tls#A"), "id": "1", "group": "fi", "enabled": True},
             {**one(WG), "id": "2", "name": "wg", "group": "fi", "enabled": True},
             {**one("http://p.example:80#P"), "id": "3", "group": "main", "enabled": False}]
    groups = vpn.plan_groups(specs, [], {("fi", "soft"), ("main", "soft")})
    assert [g["tag"] for g in groups] == ["fi"]  # у группы main нет включённых узлов
    cfg = vpn.render_config(specs, groups, {"fi": "wg"}, "sec", "/d", None, {"fi"})
    tags = {o["tag"]: o for o in cfg["outbounds"]}
    assert tags["fi"]["type"] == "selector" and tags["fi"]["default"] == "wg" and tags["fi"]["outbounds"] == ["A", "wg"]
    assert tags["probe"]["outbounds"] == ["A", "wg"] and "P" not in tags
    assert cfg["endpoints"][0]["tag"] == "wg"
    # проверочный вход идёт первым правилом, затем sniff, затем правило группы
    assert [r.get("outbound") or r.get("action") for r in cfg["route"]["rules"]] == ["probe", "sniff", "fi"]
    assert cfg["route"]["rules"][0]["inbound"] == ["probe-in"]
    assert {i["tag"] for i in cfg["inbounds"]} == {"tp-in", "probe-in"}
    assert [i for i in cfg["inbounds"] if i["tag"] == "probe-in"][0]["listen"] == "127.0.0.1"
    assert cfg["route"]["rule_set"] == [{"type": "local", "tag": "vpn-fi", "format": "source", "path": "/d/vpn-fi.json"}]
    assert cfg["experimental"]["clash_api"]["secret"] == "sec" and cfg["inbounds"][0]["type"] == "tproxy"
    # без узлов: только direct, групп и проверочного входа нет
    empty = vpn.render_config([], [], {}, "s", "/d")
    assert [o["tag"] for o in empty["outbounds"]] == ["direct"] and "rule_set" not in empty["route"]
    assert [i["tag"] for i in empty["inbounds"]] == ["tp-in"]
    assert vpn.pool_names([], []) == []


def test_dnsmasq_lines():
    assert vpn.render_dnsmasq(["b.com", "a.com", "a.com"]).splitlines()[1:] == [
        "nftset=/a.com/4#inet#netpanel_vpn#vpn4", "nftset=/b.com/4#inet#netpanel_vpn#vpn4"]


def test_api_import_patch_delete(client):
    r = client.post("/api/nodes/import", headers=H, json={"text": f"vless://{UUID}@h.example:443?type=ws&security=tls#New", "group": "ru"})
    assert r.status_code == 200 and r.json()["added"] == ["New"]
    assert "ru" in client.get("/api/options", headers=H).json()["vpn_groups"]
    n = next(x for x in client.get("/api/nodes", headers=H).json() if x["name"] == "New")
    assert n["transport"] == "ws+tls" and n["protocol"] == "vless" and "uuid" not in json.dumps(n)  # секреты наружу не отдаются
    assert client.post("/api/nodes/import", headers=H, json={"text": "vless://x"}).status_code == 422
    assert client.post("/api/nodes/import", headers=H, json={"text": "tg://proxy?server=1"}).status_code == 422
    assert client.post("/api/nodes/import", headers=H, json={"text": "http://a:1", "group": "bad group"}).status_code == 422
    assert client.patch(f"/api/nodes/{n['id']}", headers=H, json={"enabled": False}).status_code == 200
    assert not next(x for x in client.get("/api/nodes", headers=H).json() if x["id"] == n["id"])["enabled"]
    assert client.patch(f"/api/nodes/{n['id']}", headers=H, json={"name": "fi-ws"}).status_code == 409
    assert client.delete(f"/api/nodes/{n['id']}", headers=H).status_code == 200
    assert client.delete(f"/api/nodes/{n['id']}", headers=H).status_code == 404


def test_apply_writes_singbox_config(client, tmp_path):
    import os
    assert client.post("/api/apply", headers=H).status_code == 200
    out = tmp_path / "out"
    cfg = json.load(open(out / "singbox" / "config.json"))
    assert any(o["tag"] == "finland" for o in cfg["outbounds"])
    assert oct(os.stat(out / "singbox" / "config.json").st_mode)[-3:] == "600"  # в файле ключи
    assert "nftset=/telegram.org/4#inet#netpanel_vpn#vpn4" in (out / "dnsmasq" / "netpanel-vpn.conf").read_text()
    assert (out / "singbox" / "vpn-finland.json").exists()


def test_real_apply_vpn_check_failure_and_dnsmasq_rollback(tmp_path, monkeypatch):
    import asyncio
    from app.adapters import real
    from app.config import Settings
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), singbox_dir=str(tmp_path / "sb"),
                 dnsmasq_vpn_conf=str(tmp_path / "vpn.conf"), zapret_dir=str(tmp_path / "z"))
    be = real.RealBackend(s)
    calls = []
    verdict = {"check": 0, "dnsmasq": 0}

    async def fake_run(*a, **k):
        calls.append(a)
        if len(a) > 1 and a[1] == "check":
            return verdict["check"], "FATAL bad config" if verdict["check"] else ""
        if a[0].endswith("dnsmasq") and "--test" in a:
            return verdict["dnsmasq"], "dnsmasq: bad option" if verdict["dnsmasq"] else ""
        return 0, ""
    monkeypatch.setattr(real, "_run", fake_run)
    monkeypatch.setattr(real.shutil, "which", lambda n: f"/bin/{n}")
    (tmp_path / "vpn.conf").write_text("old\n")
    files = {"singbox/config.json": '{"experimental":{"clash_api":{"secret":"zz"}}}', "singbox/vpn-fi.json": "{}", "dnsmasq/netpanel-vpn.conf": "new\n"}
    # 1) sing-box отверг конфиг: прежний остаётся, dnsmasq не трогаем
    verdict["check"] = 1
    r = asyncio.run(be._apply_vpn(files))
    assert r.get("error") and not (tmp_path / "sb" / "config.json").exists() and (tmp_path / "vpn.conf").read_text() == "old\n"
    # 2) конфиг ок, dnsmasq отверг правила (нет nftset): возвращаем старый файл, не перезапускаем dnsmasq
    verdict.update(check=0, dnsmasq=1)
    r = asyncio.run(be._apply_vpn(files))
    assert (tmp_path / "sb" / "config.json").exists() and "откатил" in r["note"] and (tmp_path / "vpn.conf").read_text() == "old\n"
    assert not any(a[:4] == ("sudo", "-n", "systemctl", "restart") and "dnsmasq.service" in a for a in calls)
    # 3) всё хорошо: правила записаны, dnsmasq перезапущен
    verdict["dnsmasq"] = 0
    asyncio.run(be._apply_vpn(files))
    assert (tmp_path / "vpn.conf").read_text() == "new\n"
    assert any(a[:4] == ("sudo", "-n", "systemctl", "restart") and "dnsmasq.service" in a for a in calls)
    assert be._load_secret() == "zz"

import base64

import pytest

from app import wgserver as wg
from .conftest import H


def test_keys_valid():
    priv, pub = wg.gen_keypair()
    assert len(base64.b64decode(priv)) == 32 and len(base64.b64decode(pub)) == 32 and priv != pub
    # известный вектор X25519 (RFC 7748, раздел 6.1: открытый ключ Алисы из её секретного)
    from cryptography.hazmat.primitives.asymmetric import x25519
    sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    pk = x25519.X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()
    assert pk.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"


def test_validation_and_allocation():
    assert wg.valid_endpoint("Home.Example.com") == "home.example.com" and wg.valid_endpoint("95.1.2.3") == "95.1.2.3"
    for bad in ("", "a b", "http://x.com", "-x.com", "::1", "x" * 300):
        with pytest.raises(wg.WgError):
            wg.valid_endpoint(bad)
    for bad in (80, 70000, "x"):
        with pytest.raises(wg.WgError):
            wg.valid_port(bad)
    assert wg.is_public_ip("95.24.1.1") is True and wg.is_public_ip("100.70.1.1") is False and wg.is_public_ip("10.1.1.1") is False
    peers = []
    for n in ("a", "b", "c"):
        p, _ = wg.new_peer(peers, n, "full")
        peers.append(p)
    assert [p["ip"] for p in peers] == ["10.66.0.2", "10.66.0.3", "10.66.0.4"]
    del peers[1]
    assert wg.new_peer(peers, "d", "lan")[0]["ip"] == "10.66.0.3"  # освободившийся адрес используется
    with pytest.raises(wg.WgError):
        wg.new_peer(peers, "A", "full")  # имя без учёта регистра


def test_confs():
    p, priv = wg.new_peer([], "Телефон", "full")
    sc = wg.render_server_conf("SRVPRIV", 51820, [p, {**p, "name": "off", "enabled": False, "public_key": "ZZZ"}])
    assert sc.count("[Peer]") == 1 and "Address" not in sc and "PostUp" not in sc and "ListenPort = 51820" in sc and "ZZZ" not in sc
    cc = wg.client_conf(p, priv, "SRVPUB", "home.example.com", 51820, ["192.168.50.0/24"])
    assert "Endpoint = home.example.com:51820" in cc and "AllowedIPs = 0.0.0.0/0, ::/0" in cc and "DNS = 10.66.0.1" in cc
    lan = wg.client_conf({**p, "mode": "lan"}, priv, "S", "1.2.3.4", 1, ["192.168.50.0/24"])
    assert "AllowedIPs = 10.66.0.0/24, 192.168.50.0/24" in lan
    assert wg.qr_data_uri(cc).startswith("data:image/svg+xml")


def test_parse_dump():
    d = "priv\tpub\t51820\toff\nPK1\tpsk\t1.2.3.4:5555\t10.66.0.2/32\t1000\t10\t20\t25\nPK2\tpsk\t(none)\t10.66.0.3/32\t0\t0\t0\t25\n"
    r = wg.parse_dump(d, now=1050)
    assert r["PK1"] == {"handshake": 1000, "rx": 10, "tx": 20, "endpoint": "1.2.3.4:5555", "online": True}
    assert not r["PK2"]["online"] and r["PK2"]["handshake"] is None and r["PK2"]["endpoint"] == ""


def test_api_flow(client):
    s = client.get("/api/remote", headers=H).json()
    assert s["installed"] and not s["active"] and s["peers"] == [] and s["public_ip"] is True
    assert client.put("/api/remote", headers=H, json={"port": 80}).status_code == 422
    assert client.put("/api/remote", headers=H, json={"endpoint": "bad host"}).status_code == 422
    assert client.put("/api/remote", headers=H, json={"endpoint": "home.example.com", "port": 51999}).json()["port"] == 51999
    r = client.post("/api/remote/peers", headers=H, json={"name": "Телефон", "mode": "full"}).json()
    assert "PrivateKey" in r["config"] and "home.example.com:51999" in r["config"] and r["qr"].startswith("data:image/svg+xml")
    assert client.post("/api/remote/peers", headers=H, json={"name": "Телефон"}).status_code == 422
    listing = client.get("/api/remote", headers=H).text
    assert "PrivateKey" not in listing and r["config"].split("PrivateKey = ")[1].split("\n")[0] not in listing  # ключ клиента не хранится и не отдаётся
    assert client.put("/api/remote/power", headers=H, json={"enabled": True}).json()["active"]
    p = client.get("/api/remote", headers=H).json()["peers"][0]
    assert p["online"] and p["ip"] == "10.66.0.2"
    assert not client.patch(f"/api/remote/peers/{p['id']}", headers=H, json={"enabled": False}).json()["peers"][0]["enabled"]
    assert client.delete(f"/api/remote/peers/{p['id']}", headers=H).json()["peers"] == []
    assert client.delete(f"/api/remote/peers/{p['id']}", headers=H).status_code == 404
    assert not client.put("/api/remote/power", headers=H, json={"enabled": False}).json()["active"]


def test_real_wg_adapter(tmp_path, monkeypatch):
    import asyncio
    import os
    from app.adapters import real
    from app.config import Settings
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), wg_dir=str(tmp_path / "wg"))
    be = real.RealBackend(s)
    calls = []
    state = {"installed": 1, "active": 1}  # коды возврата systemctl: 0 — есть/активна, 1 — нет

    async def fake_run(*a, **k):
        calls.append(a)
        if a[:2] == ("systemctl", "cat"):
            return state["installed"], ""
        if a[:2] == ("systemctl", "is-active"):
            return state["active"], ""
        if "dump" in a:
            return 0, "x\ty\t1\toff\n"
        return 0, ""
    monkeypatch.setattr(real, "_run", fake_run)
    assert asyncio.run(be.wg_state())["installed"] is False
    with pytest.raises(real.NotAvailable, match="install-wg-server"):
        asyncio.run(be.wg_power(True))
    state.update(installed=0, active=0)
    asyncio.run(be.wg_write("[Interface]\nPrivateKey = K\n"))
    f = tmp_path / "wg" / "wg0.conf"
    assert oct(os.stat(f).st_mode)[-3:] == "600" and "PrivateKey" in f.read_text()
    assert ("sudo", "-n", "systemctl", "reload", "netpanel-wg.service") == calls[-1][:5]  # запущен — применяем на лету
    state["active"] = 3  # неактивна
    calls.clear()
    asyncio.run(be.wg_write("[Interface]\n"))
    assert not any("reload" in c for c in calls)  # остановлен — просто файл
    asyncio.run(be.wg_power(True))
    assert any(c[:6] == ("sudo", "-n", "systemctl", "enable", "--now", "netpanel-wg.service") for c in calls)


def _fw():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("wgfw", Path(__file__).resolve().parents[2] / "deploy" / "wg-fw.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


RULESET = {"nftables": [
    {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "hook": "input", "policy": "drop"}},
    {"chain": {"family": "inet", "table": "filter", "name": "forward", "handle": 2, "hook": "forward", "policy": "drop"}},
    {"chain": {"family": "inet", "table": "filter", "name": "output", "handle": 3, "hook": "output", "policy": "accept"}},
    {"chain": {"family": "ip", "table": "nat", "name": "post", "handle": 1, "hook": "postrouting", "policy": "accept"}},
    {"chain": {"family": "inet", "table": "netpanel_acct", "name": "forward", "handle": 1, "hook": "forward", "policy": "accept"}},
    {"chain": {"family": "bridge", "table": "br", "name": "forward", "handle": 1, "hook": "forward", "policy": "drop"}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 9, "comment": "netpanel-wg", "expr": []}},
    {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 10, "comment": "мое правило", "expr": []}},
]}


def test_fw_plan_inserts_only_into_drop_chains():
    cmds = _fw().plan(RULESET, 51820, "ppp0")
    assert cmds[0] == "delete rule inet filter input handle 9"  # старое наше правило убрано, чужое (handle 10) не тронуто
    assert not any("handle 10" in c for c in cmds)
    ins = [c for c in cmds if c.startswith("insert")]
    assert ins == [
        'insert rule inet filter input iifname "ppp0" udp dport 51820 accept comment "netpanel-wg"',
        'insert rule inet filter input iifname "wg0" accept comment "netpanel-wg"',
        'insert rule inet filter forward iifname "wg0" accept comment "netpanel-wg"',
        'insert rule inet filter forward oifname "wg0" ct state established,related accept comment "netpanel-wg"']
    # accept-цепочки, чужие семейства (bridge) не трогаем
    assert not any("output" in c or "bridge" in c or "netpanel_acct" in c for c in ins)


def test_fw_clear_and_no_drop():
    assert _fw().plan(RULESET, 0, "ppp0", clear_only=True) == ["delete rule inet filter input handle 9"]
    assert _fw().plan({"nftables": [RULESET["nftables"][2]]}, 51820, "ppp0") == []

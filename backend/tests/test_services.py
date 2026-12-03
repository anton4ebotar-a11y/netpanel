import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import datetime

from app.probe import deep_probe

H = {"Authorization": "Bearer t"}


def test_services_mock(client):
    r = client.get("/api/services", headers=H).json()
    assert r["master_on"] and {x["id"] for x in r["items"]} == {"zapret", "vpn"} and all(x["active"] for x in r["items"])
    r = client.put("/api/services/vpn", headers=H, json={"enabled": False}).json()
    assert r["enabled"] is False and r["active"] is False
    items = {x["id"]: x for x in client.get("/api/services", headers=H).json()["items"]}
    assert items["zapret"]["active"] and not items["vpn"]["active"]
    # мастер-кнопка выключает всё, не меняя отдельные переключатели
    client.put("/api/mode", headers=H, json={"mode": "direct", "minutes": None})
    r = client.get("/api/services", headers=H).json()
    assert not r["master_on"] and not any(x["active"] for x in r["items"]) and r["items"][0]["enabled"]
    assert client.put("/api/services/nope", headers=H, json={"enabled": True}).status_code == 404
    assert client.get("/api/services").status_code == 401


def test_services_real_not_installed(tmp_path):
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.main import create_app
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"))
    with TestClient(create_app(s)) as c:
        h = {"Authorization": "Bearer t"}
        items = c.get("/api/services", headers=h).json()["items"]
        assert all(not x["installed"] for x in items)  # на машине разработчика таких юнитов нет
        r = c.put("/api/services/zapret", headers=h, json={"enabled": True})
        assert r.status_code == 501 and "не установлена" in r.json()["detail"]


# ---- проверка 32 КБ ----
def _cert(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    cf, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cf, kf


def _server(tmp_path, behaviour):
    cf, kf = _cert(tmp_path)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cf, kf)
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)

    def run():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            try:
                with sctx.wrap_socket(c, server_side=True) as s:
                    s.recv(4096)
                    behaviour(s)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=run, daemon=True).start()
    cctx = ssl.create_default_context()
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    return ls, ls.getsockname()[1], cctx


@pytest.mark.parametrize("name,beh,ok,method,part", [
    ("большой ответ", lambda s: s.sendall(b"x" * 100_000), True, "tls+32k", ""),
    ("короткий ответ", lambda s: s.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 5000), True, "tls", "не проверено"),
    ("застрял на 16 КБ", lambda s: (s.sendall(b"x" * 16384), time.sleep(3)), False, "tls+data", "застряли на 16"),
    ("молчит", lambda s: time.sleep(3), False, "tls+data", "не отвечает"),
])
def test_deep_probe(tmp_path, name, beh, ok, method, part):
    ls, port, cctx = _server(tmp_path, beh)
    try:
        r = deep_probe("localhost", port, ctx=cctx, stall_s=0.6)
    finally:
        ls.close()
    assert (r.ok, r.method) == (ok, method), (name, r)
    assert part in r.detail


def test_probe_no_connection():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    r = deep_probe("127.0.0.1", port, connect_timeout=1)
    assert not r.ok and r.method == "tcp"


def test_device_traffic_rates_from_nft(tmp_path, monkeypatch):
    import asyncio
    import json as _json
    from app.adapters import real
    from app.config import Settings
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"))
    be = real.RealBackend(s)
    state = {"down": 1000, "up": 500}

    async def fake_run(*a, **k):
        data = {"nftables": [{"set": {"name": "down", "elem": [{"elem": {"val": "192.168.50.10", "counter": {"packets": 1, "bytes": state["down"]}}}]}},
                             {"set": {"name": "up", "elem": [{"elem": {"val": "192.168.50.10", "counter": {"packets": 1, "bytes": state["up"]}}}]}}]}
        return 0, _json.dumps(data)
    monkeypatch.setattr(real, "_run", fake_run)
    asyncio.run(be._traffic())
    be._tr_prev = ({"192.168.50.10": [1000, 500]}, time.time() - 2)
    state.update(down=1000 + 250_000, up=500 + 50_000)  # за 2 с
    r = asyncio.run(be._traffic())
    rx, tx = r["192.168.50.10"]
    assert 900_000 < rx <= 1_000_000 and 180_000 < tx <= 200_000  # бит/с, dt чуть больше 2 с


def test_conntrack_parse():
    from app.conntrack import parse
    txt = (
        "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.50.10 dst=142.250.1.1 sport=50000 dport=443 packets=10 bytes=1500 "
        "src=142.250.1.1 dst=95.1.2.3 sport=443 dport=50000 packets=20 bytes=30000 [ASSURED] mark=0 zone=0 use=2\n"
        "ipv4     2 udp      17 20 src=192.168.50.10 dst=8.8.8.8 sport=5 dport=53 packets=1 bytes=70 src=8.8.8.8 dst=95.1.2.3 sport=53 dport=5 packets=1 bytes=90 mark=0 use=2\n"
        "ipv4     2 tcp      6 100 TIME_WAIT src=192.168.50.10 dst=1.1.1.1 sport=1 dport=443 packets=1 bytes=1 src=1.1.1.1 dst=95.1.2.3 sport=443 dport=1 packets=1 bytes=1 use=2\n"
        "ipv4     2 tcp      6 100 ESTABLISHED src=192.168.50.10 dst=192.168.60.10 sport=1 dport=80 packets=1 bytes=1 src=192.168.60.10 dst=192.168.50.10 sport=80 dport=1 packets=1 bytes=1 use=2\n")
    r = parse(txt)
    assert len(r) == 1 and r[0]["client"] == "192.168.50.10" and r[0]["up"] == 1500 and r[0]["down"] == 30000 and r[0]["dport"] == 443

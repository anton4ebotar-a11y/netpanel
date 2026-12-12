import asyncio
import time

from .conftest import H


def test_temp_route_expires_and_restores(client):
    st = client.app.state.store
    s1, s2, s3 = client.app.state.backend.zapret_profiles[:3]
    # временное правило на новый домен: по истечении исчезает
    r = client.put("/api/routes/test1.example.com", headers=H, json={"mode": "zapret", "target": s1, "minutes": 15}).json()
    assert r["expires_at"] and 14 * 60 < r["expires_at"] - time.time() <= 15 * 60 + 2 and r["prev"] is None
    # временное поверх постоянного VPN-правила: запоминается прежнее
    client.put("/api/routes/keep.example.com", headers=H, json={"mode": "vpn", "target": "finland"})
    r2 = client.put("/api/routes/keep.example.com", headers=H, json={"mode": "zapret", "target": s2, "minutes": 5}).json()
    assert r2["prev"] == {"mode": "vpn", "target": "finland"}
    # продление не затирает прежнее
    r3 = client.put("/api/routes/keep.example.com", headers=H, json={"mode": "zapret", "target": s3, "minutes": 30}).json()
    assert r3["prev"] == {"mode": "vpn", "target": "finland"}
    # «истекло»: сдвигаем время вручную и ждём фоновую задачу (watch_interval мал в тестах) либо вызываем через API списка
    for d in ("test1.example.com", "keep.example.com"):
        r = st.get(d)
        r.expires_at = time.time() - 1
        st.upsert(r)
    for _ in range(60):
        if st.get("test1.example.com") is None:
            break
        time.sleep(0.1)
    assert st.get("test1.example.com") is None
    k = st.get("keep.example.com")
    assert k.mode == "vpn" and k.target == "finland" and k.expires_at is None
    # постоянное правило сбрасывает таймер
    client.put("/api/routes/p.example.com", headers=H, json={"mode": "zapret", "target": s1, "minutes": 5})
    assert client.put("/api/routes/p.example.com", headers=H, json={"mode": "zapret", "target": s1}).json()["expires_at"] is None


def test_autotune_temp_only_on_zapret_result(client):
    be = client.app.state.backend
    from app.models import Probe

    async def probe(domain):
        r = client.app.state.store.get(domain)
        return Probe(ok=r.mode == "zapret", ms=40, at=1.0, method="tls+32k", kb=40)
    be.probe = probe
    out = client.post("/api/routes/tmp.example.com/autotune", headers=H, json={"minutes": 60}).json()
    assert out["mode"] == "zapret"
    r = client.get("/api/routes?q=tmp.example", headers=H).json()[0]
    assert r["expires_at"] and r["prev"] is None


def test_selfcheck_mock_and_domains(client):
    ck = client.post("/api/zapret/selfcheck", headers=H).json()["checks"]
    assert any(c["title"] == "Домены в обходе" for c in ck)


def test_real_selfcheck(tmp_path, monkeypatch):
    from app.adapters import real
    from app.config import Settings
    from app.zapret2 import PLACEHOLDER, load_catalog, render_config, write_lists
    z = tmp_path / "z"
    (z / "binaries" / "my").mkdir(parents=True)
    (z / "binaries" / "my" / "nfqws2").write_text("x")
    (z / "ipset").mkdir()
    cat = load_catalog()
    (z / "config").write_text(render_config("A=1\n", cat, str(z / "ipset")))
    write_lists(str(z / "ipset"), cat, {"zapret/hostlist-s1.txt": "a.com\n"})
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), zapret_dir=str(z))
    be = real.RealBackend(s)
    counter = {"n": 100}
    monkeypatch.setattr(real.RealBackend, "_nfq_packets", staticmethod(lambda q=200: counter["n"]))

    async def fake_run(*a, **k):
        if a[0] == "sudo" and "nft" in a:
            return 0, "chain output { queue flags bypass to 200 }"
        return 0, ""
    monkeypatch.setattr(real, "_run", fake_run)

    async def fake_conn(*a, **k):  # «пробное соединение» двигает счётчик, как настоящий трафик
        counter["n"] += 7
        raise OSError("нет сети в тесте")
    monkeypatch.setattr(real.asyncio, "open_connection", fake_conn)
    ck = asyncio.run(be.zapret_selfcheck({"s1": 1}))
    by = {c["title"]: c for c in ck}
    assert all(c["ok"] for c in ck), ck
    assert "+7" in by["Живой трафик"]["detail"]
    # домен в БД есть, а в списке нет → предупреждение о рассинхроне
    ck = asyncio.run(be.zapret_selfcheck({"s2": 1}))
    assert {c["title"]: c for c in ck}["Списки доменов"]["ok"] is None
    # доменов нет вообще → главная причина «не работает»
    assert {c["title"]: c for c in asyncio.run(be.zapret_selfcheck({}))}["Домены в обходе"]["ok"] is False
    # счётчик не растёт → правила не перехватывают трафик
    monkeypatch.setattr(real.asyncio, "open_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
    ck = asyncio.run(be.zapret_selfcheck({"s1": 1}))
    live = {c["title"]: c for c in ck}["Живой трафик"]
    assert live["ok"] is False and "не растёт" in live["detail"]


def test_version_and_queue_parsing(tmp_path):
    from app.adapters.real import RealBackend
    assert RealBackend._clean_version("self-built version Dec 2 2026 04:24:46") == "сборка Dec 2 2026 04:24:46"
    assert RealBackend._clean_version("v1.2.3") == "v1.2.3" and RealBackend._clean_version("") is None


def test_telegram_vpn(client):
    import re
    import subprocess
    from app import telegram as tg
    sh = open(__import__("os").path.join(__import__("os").path.dirname(__file__), "..", "..", "deploy", "vpn-net.sh")).read()
    assert set(re.search(r"TG='([^']+)'", sh).group(1).replace(" ", "").split(",")) == set(tg.TG_CIDRS)
    assert client.get("/api/telegram", headers=H).json()["enabled"] is False
    # несуществующую группу включить нельзя
    assert client.put("/api/telegram", headers=H, json={"enabled": True, "group": "нет-такой"}).status_code == 400
    r = client.put("/api/telegram", headers=H, json={"enabled": True, "group": "auto"}).json()
    assert r["active"] and "t.me" in r["domains"]
    cfg = __import__("json").load(open(__import__("os").path.join(client.app.state.settings.out_dir, "singbox", "config.json")))
    ip_rules = [x for x in cfg["route"]["rules"] if "ip_cidr" in x]
    assert ip_rules and ip_rules[0]["outbound"] == "auto" and "149.154.160.0/20" in ip_rules[0]["ip_cidr"]
    dm = open(__import__("os").path.join(client.app.state.settings.out_dir, "dnsmasq", "netpanel-vpn.conf")).read()
    assert "nftset=/t.me/" in dm
    # выключение убирает и правило, и домены
    client.put("/api/telegram", headers=H, json={"enabled": False, "group": "auto"})
    cfg = __import__("json").load(open(__import__("os").path.join(client.app.state.settings.out_dir, "singbox", "config.json")))
    assert not [x for x in cfg["route"]["rules"] if "ip_cidr" in x]

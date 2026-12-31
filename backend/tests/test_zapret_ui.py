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
    assert r2["prev"] == {"mode": "vpn", "target": "finland", "policy": "soft"}
    # продление не затирает прежнее
    r3 = client.put("/api/routes/keep.example.com", headers=H, json={"mode": "zapret", "target": s3, "minutes": 30}).json()
    assert r3["prev"] == {"mode": "vpn", "target": "finland", "policy": "soft"}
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


def test_dns_a_and_smart_probe(monkeypatch):
    import socket
    import struct
    import threading
    from app import probe

    def fake_dns(sock):
        data, addr = sock.recvfrom(512)
        q = data[12:]
        end = q.index(b"\x00") + 5
        question = q[:end]
        # CNAME-ссылка + две A-записи, имя через указатель 0xC00C
        cname = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c"
        a1 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([142, 250, 1, 2])
        a2 = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([10, 0, 0, 7])
        sock.sendto(data[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 3, 0, 0) + question + cname + a1 + a2, addr)

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    threading.Thread(target=fake_dns, args=(srv,), daemon=True).start()
    real_sock = socket.socket

    class S(real_sock):  # подменяем порт 53 на тестовый
        def sendto(self, data, addr):
            return super().sendto(data, (addr[0], port))
    monkeypatch.setattr(probe.socket, "socket", S)
    assert probe.dns_a("youtube.com", "127.0.0.1") == ["142.250.1.2", "10.0.0.7"]
    monkeypatch.setattr(probe.socket, "socket", real_sock)

    # smart_probe: apex без сайта → берём «настоящий» хост; первый IP мёртв → пробуем следующий
    calls = []

    def fake_resolve(h, dns_server="127.0.0.1"):
        return {"ytimg.com": [], "i.ytimg.com": ["1.1.1.1", "2.2.2.2"]}[h]

    def fake_deep(host, port=443, ctx=None, connect_timeout=5, stall_s=4, path="/", ip=None):
        calls.append((host, ip))
        return probe.ProbeResult(ip == "2.2.2.2", 50, 40, "" if ip == "2.2.2.2" else f"нет соединения с {ip} (таймаут)", "tls+32k" if ip == "2.2.2.2" else "tcp")
    monkeypatch.setattr(probe, "resolve_v4", fake_resolve)
    monkeypatch.setattr(probe, "deep_probe", fake_deep)
    r = probe.smart_probe("ytimg.com")
    assert r.ok and calls == [("i.ytimg.com", "1.1.1.1"), ("i.ytimg.com", "2.2.2.2")] and "i.ytimg.com" in r.detail
    # всё недоступно → понятная причина
    monkeypatch.setattr(probe, "resolve_v4", lambda h, dns_server="127.0.0.1": [])
    r = probe.smart_probe("nothing.example")
    assert not r.ok and "DNS" in r.detail


def test_tgws_api_mock(client):
    r = client.get("/api/tgws", headers=H).json()
    assert r["installed"] and not r["enabled"] and "br-lan" in r["detected"]
    # включение с автоопределением интерфейсов, режим Cloudflare
    r = client.put("/api/tgws", headers=H, json={"enabled": True, "mode": "cf"}).json()
    assert r["enabled"] and r["running"] and r["mode"] == "cf"
    env = client.app.state.backend._tgws["env"]
    assert env["TG_TRANSPARENT"] == "true" and env["TG_TRANSPARENT_INTERFACE"] == "br-lan,wg0"
    assert env["TG_DEFAULT_DOMAINS"] == "true" and env["TG_CF_PRIORITY"] == "true"
    # режим ws — без Cloudflare
    client.put("/api/tgws", headers=H, json={"enabled": True, "mode": "ws", "interfaces": "enp2s0"})
    env = client.app.state.backend._tgws["env"]
    assert env["TG_TRANSPARENT_INTERFACE"] == "enp2s0" and "TG_DEFAULT_DOMAINS" not in env
    # плохое имя интерфейса
    assert client.put("/api/tgws", headers=H, json={"enabled": True, "mode": "ws", "interfaces": "a;rm -rf"}).status_code == 400
    assert client.post("/api/tgws/check", headers=H).json()["ok"] is True
    # включение tg-ws-proxy выключает «Telegram через VPN»
    client.put("/api/telegram", headers=H, json={"enabled": True, "group": "auto"})
    r = client.put("/api/tgws", headers=H, json={"enabled": True, "mode": "ws"}).json()
    assert "VPN" in r["note"] and client.get("/api/telegram", headers=H).json()["enabled"] is False
    r = client.put("/api/tgws", headers=H, json={"enabled": False, "mode": "ws"}).json()
    assert not r["enabled"] and not r["running"]


def test_tgws_real(tmp_path, monkeypatch):
    import asyncio
    import json
    from app.adapters import real
    from app.config import Settings
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), tgws_env=str(tmp_path / "tgws.env"))
    be = real.RealBackend(s)
    ip = json.dumps([
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
        {"ifname": "ppp0", "addr_info": [{"family": "inet", "local": "95.1.2.3"}]},
        {"ifname": "br-lan", "addr_info": [{"family": "inet", "local": "192.168.50.1"}]},
        {"ifname": "enp3s0", "addr_info": [{"family": "inet", "local": "192.168.99.1"}]},
        {"ifname": "wg0", "addr_info": [{"family": "inet", "local": "10.66.0.1"}]},
        {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1"}]}])
    assert be._lan_ifaces_from(ip) == ["br-lan", "wg0"] and be._lan_ifaces_from("мусор") == []
    # не установлен → понятная ошибка с командой установки
    try:
        asyncio.run(be.tgws_apply(True, {"TG_TRANSPARENT": "true"}))
        assert False
    except real.NotAvailable as e:
        assert "install-tgws.sh" in str(e)
    # установлен: пишем env (0600) и запускаем enable --now, затем restart
    binp = tmp_path / "tg-ws-proxy"
    binp.write_text("x")
    monkeypatch.setattr(real.RealBackend, "TGWS_BIN", str(binp))
    cmds = []

    async def fake_run(*a, **k):
        cmds.append(a)
        return 0, ""
    monkeypatch.setattr(real, "_run", fake_run)
    asyncio.run(be.tgws_apply(True, {"TG_TRANSPARENT": "true", "TG_PORT": "1443"}))
    assert (tmp_path / "tgws.env").read_text() == "TG_PORT=1443\nTG_TRANSPARENT=true\n"
    assert oct((tmp_path / "tgws.env").stat().st_mode & 0o777) == "0o600"
    assert ("sudo", "-n", "systemctl", "enable", "--now", "tg-ws-proxy.service") in [c[:6] for c in cmds]
    assert ("sudo", "-n", "systemctl", "restart", "tg-ws-proxy.service") in [c[:5] for c in cmds]
    cmds.clear()
    asyncio.run(be.tgws_apply(False, {}))
    assert cmds[-1][:6] == ("sudo", "-n", "systemctl", "disable", "--now", "tg-ws-proxy.service")
    # check: запускает бинарь с --transparent --check и срезает ANSI-цвета
    fake = tmp_path / "fake.sh"
    fake.write_text("#!/bin/sh\necho \"\x1b[32mDC2 ok $TG_PORT\x1b[0m $*\"\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setattr(real.RealBackend, "TGWS_BIN", str(fake))
    r = asyncio.run(be.tgws_check({"TG_PORT": "1443"}))
    assert r["ok"] and r["output"] == "DC2 ok 1443 --transparent --check"


def test_calls_api_mock(client):
    r = client.get("/api/zapret/calls", headers=H).json()
    assert r["active"] is None and [c["id"] for c in r["catalog"]][:2] == ["c1", "c2"]
    assert client.put("/api/zapret/calls", headers=H, json={"strategy": "c2"}).json()["active"] == "c2"
    assert client.put("/api/zapret/calls", headers=H, json={"strategy": "zz"}).status_code == 400
    assert client.put("/api/zapret/calls", headers=H, json={"strategy": None}).json()["active"] is None


def test_calls_config_and_real_adapter(tmp_path, monkeypatch):
    import asyncio
    from app.adapters import real
    from app.config import Settings
    from app.zapret2 import calls_state, load_calls, load_catalog, render_config
    cat = load_catalog()
    off = render_config("A=1\n", cat, "/z/ipset")
    on = render_config("A=1\n", cat, "/z/ipset", calls="c3")
    assert "--filter-l7=stun,discord,wireguard" not in off and "NFQWS2_PORTS_UDP=443,596" not in off
    assert "--filter-l7=stun,discord,wireguard" in on and "repeats=6" in on and "NFQWS2_PORTS_UDP=443,596-599,1024-65535" in on
    assert calls_state(off) is None and calls_state(on) == "c3"
    assert on.count("--new") == off.count("--new") + 1
    try:
        render_config("A=1\n", cat, "/z/ipset", calls="nope")
        assert False
    except ValueError:
        pass
    z = tmp_path / "z"
    (z / "binaries" / "my").mkdir(parents=True)
    (z / "binaries" / "my" / "nfqws2").write_text("x")
    (z / "config").write_text(on)
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), zapret_dir=str(z))
    be = real.RealBackend(s)
    assert asyncio.run(be.zapret_calls()) == "c3"
    cmds = []

    async def fake_run(*a, **k):
        cmds.append(a)
        return (1, "!! nfqws2 не запустился") if a[-1] == "c4" else (0, "")
    monkeypatch.setattr(real, "_run", fake_run)
    monkeypatch.setattr(real.RealBackend, "CALLS_HELPER", str(tmp_path / "nohelper"))
    try:
        asyncio.run(be.zapret_set_calls("c1"))
        assert False
    except real.NotAvailable as e:
        assert "setup-services.sh" in str(e)
    helper = tmp_path / "helper"
    helper.write_text("x")
    monkeypatch.setattr(real.RealBackend, "CALLS_HELPER", str(helper))
    asyncio.run(be.zapret_set_calls("c1"))
    asyncio.run(be.zapret_set_calls(None))
    assert [c[3] for c in cmds] == ["c1", "off"] and cmds[0][:3] == ("sudo", "-n", str(helper))
    try:
        asyncio.run(be.zapret_set_calls("c4"))
        assert False
    except real.NotAvailable as e:
        assert "не запустился" in str(e)
    assert len(load_calls()) >= 4


import os as _os
import shutil as _sh
import subprocess as _sp
from pathlib import Path as _P

_NFQ = _sh.which("nfqws2") or _os.getenv("NFQWS2_BIN") or "/tmp/zt/nfqws2"


import pytest as _pytest


@_pytest.mark.skipif(not _P(_NFQ).exists() or not _P("/tmp/zt/lua").exists(), reason="нет собранного nfqws2")
def test_every_calls_strategy_parses_with_real_nfqws2():
    import tempfile
    from app.zapret2 import load_calls, load_catalog, render_nfqws2_opt, write_lists
    lua = _P("/tmp/zt/lua")
    d = tempfile.mkdtemp(prefix="z2lists")
    _os.chmod(d, 0o755)
    write_lists(d, load_catalog(), {})
    init = [f"--lua-init=@{lua}/{n}.lua" for n in ("zapret-lib", "zapret-antidpi", "zapret-auto")]
    for c in load_calls():
        opt = render_nfqws2_opt(load_catalog(), d, c["args"]).split()
        r = _sp.run([_NFQ, "--dry-run", "--qnum=200", *init, *opt], capture_output=True, text=True, cwd=lua.parent)
        assert r.returncode == 0, (c["id"], r.stdout + r.stderr)
        assert f"we have {len(load_catalog()) + 3} user defined desync profile" in r.stdout, r.stdout


# ---- резолвер опрашивает все DNS сразу ----
def _fake_dns_servers(behaviours, tcp_only=()):
    """behaviours: {ip: список A-адресов | None (молчит)}. UDP и TCP на одном порту; возвращает порт."""
    import socket
    import struct
    import threading

    def answer(data, ips):
        q = data[12:]
        question = q[:q.index(b"\x00") + 5]
        rr = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(x) for x in ip.split(".")) for ip in ips)
        return data[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, len(ips), 0, 0) + question + rr

    first = next(iter(behaviours))
    u0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u0.bind((first, 0))
    port = u0.getsockname()[1]
    socks = {first: u0}
    for ip in list(behaviours)[1:]:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((ip, port))
        socks[ip] = u
    keep = []

    def udp_loop(ip, sock):
        while True:
            try:
                data, addr = sock.recvfrom(512)
            except OSError:
                return
            if behaviours[ip] is not None and ip not in tcp_only:
                try:
                    sock.sendto(answer(data, behaviours[ip]), addr)
                except OSError:
                    return

    def tcp_loop(ip):
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((ip, port))
        t.listen(4)
        keep.append(t)
        while True:
            try:
                c, _ = t.accept()
            except OSError:
                return
            n = struct.unpack(">H", c.recv(2))[0]
            data = c.recv(n)
            ips = behaviours[ip]
            if ips is not None:
                r = answer(data, ips)
                c.sendall(struct.pack(">H", len(r)) + r)
            c.close()

    for ip, sock in socks.items():
        threading.Thread(target=udp_loop, args=(ip, sock), daemon=True).start()
        threading.Thread(target=tcp_loop, args=(ip,), daemon=True).start()
    keep.extend(socks.values())
    return port, keep


def test_resolve_v4_asks_all_dns_when_local_is_empty(monkeypatch):
    import time
    from app import probe
    port, keep = _fake_dns_servers({
        "127.0.0.2": [],                   # dnsmasq роутера: пустой ответ (перехват)
        "127.0.0.3": None,                 # публичный DNS молчит
        "127.0.0.4": ["93.184.216.34"],    # 9.9.9.9-подобный: отвечает честно
        "127.0.0.5": ["93.184.216.34", "127.0.0.1", "10.1.2.3"],   # ещё один: мусор в ответе не берём
    })
    monkeypatch.setattr(probe, "DNS_PORT", port)
    t0 = time.monotonic()
    ips = probe.resolve_v4("example.com", "127.0.0.2", extra=["127.0.0.3", "127.0.0.4", "127.0.0.5"], timeout=1.0)
    assert ips == ["93.184.216.34"]
    assert time.monotonic() - t0 < 2.0     # молчащий сервер не задерживает ответ дольше таймаута
    [k.close() for k in keep]


def test_resolve_v4_local_answer_wins_and_is_not_delayed(monkeypatch):
    import time
    from app import probe
    port, keep = _fake_dns_servers({"127.0.0.2": ["1.2.3.4"], "127.0.0.3": None, "127.0.0.4": ["5.6.7.8"]})
    monkeypatch.setattr(probe, "DNS_PORT", port)
    t0 = time.monotonic()
    ips = probe.resolve_v4("example.com", "127.0.0.2", extra=["127.0.0.3", "127.0.0.4"], timeout=1.0)
    assert ips[0] == "1.2.3.4"             # клиенты сети видят именно ответ dnsmasq
    assert time.monotonic() - t0 < 0.8     # не ждём молчащего
    [k.close() for k in keep]


def test_resolve_v4_prefers_addresses_many_servers_agree_on(monkeypatch):
    from app import probe
    port, keep = _fake_dns_servers({"127.0.0.2": [], "127.0.0.3": ["6.6.6.6"], "127.0.0.4": ["7.7.7.7"], "127.0.0.5": ["7.7.7.7"]})
    monkeypatch.setattr(probe, "DNS_PORT", port)
    ips = probe.resolve_v4("example.com", "127.0.0.2", extra=["127.0.0.3", "127.0.0.4", "127.0.0.5"], timeout=1.0)
    assert ips[0] == "7.7.7.7" and set(ips) == {"6.6.6.6", "7.7.7.7"}
    [k.close() for k in keep]


def test_resolve_v4_falls_back_to_tcp_when_udp_is_intercepted(monkeypatch):
    from app import probe
    # UDP-ответов нет совсем (перехват), по TCP сервер отвечает
    port, keep = _fake_dns_servers({"127.0.0.2": None, "127.0.0.3": ["8.8.4.4"]}, tcp_only=("127.0.0.3",))
    monkeypatch.setattr(probe, "DNS_PORT", port)
    ips = probe.resolve_v4("example.com", "127.0.0.2", extra=["127.0.0.3"], timeout=0.6)
    assert ips == ["8.8.4.4"]
    [k.close() for k in keep]


def test_resolve_v4_nothing_anywhere_is_empty(monkeypatch):
    from app import probe
    port, keep = _fake_dns_servers({"127.0.0.2": [], "127.0.0.3": []})
    monkeypatch.setattr(probe, "DNS_PORT", port)
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *a, **k: [])
    assert probe.resolve_v4("example.com", "127.0.0.2", extra=["127.0.0.3"], timeout=0.5) == []
    [k.close() for k in keep]


def test_dnsmasq_dns_per_domain():
    from app import vpn
    from app.models import Route, default_dns
    cfg = default_dns()
    routes = [Route(domain="googlevideo.com", mode="direct", dns="doh-quad9"),
              Route(domain="ya.ru", mode="direct", dns="provider"),
              Route(domain="x.org", mode="direct"),
              Route(domain="1.2.3.0/24", mode="direct", dns="doh-quad9")]
    out = vpn.render_dnsmasq_dns(routes, cfg)
    assert "server=/googlevideo.com/9.9.9.9" in out and "server=/googlevideo.com/149.112.112.112" in out
    assert "ya.ru" not in out and "x.org" not in out and "1.2.3.0" not in out
    assert vpn.render_dnsmasq_dns([], cfg) == ""
    assert vpn.plain_dns("https://dns.quad9.net/dns-query") == ("9.9.9.9", "149.112.112.112")
    assert vpn.plain_dns("dhcp") == () and vpn.plain_dns("tls://unknown.example") == ()

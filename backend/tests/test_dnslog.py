import time

from fastapi.testclient import TestClient

from app.config import Settings
from app.dnslog import parse
from app.main import create_app

H = {"Authorization": "Bearer t"}
NOW = time.mktime((2026, 12, 2, 2, 31, 0, 0, 0, -1))

SAMPLE = """\
Dec  2 02:30:10 dnsmasq[812]: 1 192.168.50.10/5001 query[A] Example.com from 192.168.50.10
Dec  2 02:30:10 dnsmasq[812]: 1 192.168.50.10/5001 forwarded Example.com to 1.1.1.1
Dec  2 02:30:10 dnsmasq[812]: 1 192.168.50.10/5001 reply Example.com is 93.184.216.34
Dec  2 02:30:11 dnsmasq[812]: 2 192.168.50.10/5002 query[A] example.com from 192.168.50.10
Dec  2 02:30:11 dnsmasq[812]: 2 192.168.50.10/5002 cached example.com is 93.184.216.34
Dec  2 02:30:12 dnsmasq[812]: 3 192.168.60.10/5003 query[AAAA] nope.invalid from 192.168.60.10
Dec  2 02:30:12 dnsmasq[812]: 3 192.168.60.10/5003 forwarded nope.invalid to 77.88.8.8
Dec  2 02:30:12 dnsmasq[812]: 3 192.168.60.10/5003 reply nope.invalid is NXDOMAIN
Dec  2 02:30:13 dnsmasq[812]: 4 192.168.50.10/5004 query[A] www.cdn.test from 192.168.50.10
Dec  2 02:30:13 dnsmasq[812]: 4 192.168.50.10/5004 forwarded www.cdn.test to 1.1.1.1
Dec  2 02:30:13 dnsmasq[812]: 4 192.168.50.10/5004 reply www.cdn.test is <CNAME>
Dec  2 02:30:13 dnsmasq[812]: 4 192.168.50.10/5004 reply edge.cdn.test is 10.0.0.1
Dec  2 02:30:13 dnsmasq[812]: 4 192.168.50.10/5004 reply edge.cdn.test is 10.0.0.2
Dec  2 02:30:14 dnsmasq[812]: 5 192.168.50.10/5005 query[A] slow.test from 192.168.50.10
Dec  2 02:30:14 dnsmasq[812]: 5 192.168.50.10/5005 forwarded slow.test to 1.1.1.1
Dec  2 02:30:55 dnsmasq[812]: 6 192.168.50.10/5006 query[A] fresh.test from 192.168.50.10
Dec  2 02:30:55 dnsmasq[812]: 6 192.168.50.10/5006 forwarded fresh.test to 1.1.1.1
garbage line
"""


def test_parse():
    q = parse(SAMPLE.splitlines(), now=NOW, names={"192.168.60.10": "Cudy"}, upstream_names={"1.1.1.1": "cloudflare"})
    by = {(x.domain, x.qtype): x for x in q}
    a = by[("example.com", "A")]
    assert a.status == "ok" and a.upstream in ("cloudflare", "cache") and a.ms is None
    assert any(x.cached and x.upstream == "cache" for x in q)
    nx = by[("nope.invalid", "AAAA")]
    assert nx.status == "nxdomain" and nx.client_name == "Cudy" and nx.upstream == "77.88.8.8"
    cn = by[("www.cdn.test", "A")]
    assert cn.status == "ok" and "10.0.0.1" in cn.answer and "10.0.0.2" in cn.answer
    assert by[("slow.test", "A")].status == "timeout"  # >8 c без ответа
    assert ("fresh.test", "A") not in by  # ещё ждём ответ
    assert [x.time for x in q] == sorted((x.time for x in q), reverse=True)


def test_adapter_and_api(tmp_path):
    log = tmp_path / "dnsmasq.log"
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), dns_log=str(log))
    with TestClient(create_app(s)) as c:
        st = c.get("/api/dns/stats", headers=H).json()
        assert "enable-dns-log" in st["note"] and st["total"] == 0
        log.write_text(SAMPLE.replace("Dec  2", time.strftime("%b %e")))
        st = c.get("/api/dns/stats", headers=H).json()
        assert st["note"] is None and st["total"] >= 4
        assert st["by_status"].get("nxdomain") == 1
        r = c.get("/api/dns/queries?errors=true", headers=H).json()
        assert {x["domain"] for x in r} >= {"nope.invalid"}
        assert c.get("/api/overview", headers=H).status_code == 200

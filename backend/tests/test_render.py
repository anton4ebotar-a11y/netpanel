import json

from app.models import Route
from app.render import render_all


def R(d, m, t=None, dns=None):
    return Route(domain=d, mode=m, target=t, dns=dns)


def test_render():
    f = render_all([R("a.com", "vpn", "finland"), R("b.com", "zapret", "yt-split"),
                    R("c.com", "block"), R("d.com", "direct", dns="doh-quad9"), R("e.com", "vpn", "finland")])
    assert json.loads(f["singbox/vpn-finland.json"])["rules"][0]["domain_suffix"] == ["a.com", "e.com"]
    assert json.loads(f["singbox/block.json"])["rules"][0]["domain_suffix"] == ["c.com"]
    assert f["zapret/hostlist-yt-split.txt"] == "b.com\n"
    assert "a.com" in f["zapret/exclude.txt"] and "b.com" not in f["zapret/exclude.txt"]
    assert f["adguard/upstreams.txt"] == "[/d.com/]doh-quad9\n"  # без конфига имя остаётся как есть  # без конфига — имя как есть


def test_empty():
    f = render_all([])
    assert f["zapret/exclude.txt"] == "" and f["adguard/upstreams.txt"] == ""


def test_adguard_config_and_policy():
    import json
    from app.models import default_dns
    cfg = default_dns()
    f = render_all([R("d.com", "direct", dns="doh-quad9"), R("p.com", "direct", dns="provider"), R("x.com", "direct", dns="dot-yandex")],
                   cfg, ["192.168.1.30"], "direct")
    assert "[/d.com/]https://dns.quad9.net/dns-query" in f["adguard/upstreams.txt"]
    assert "[/p.com/]" not in f["adguard/upstreams.txt"] and "x.com/]" not in f["adguard/upstreams.txt"]
    d = json.loads(f["adguard/dns.json"])
    assert d["upstream_mode"] == "parallel" and "dhcp" not in d["upstream_dns"] and len(d["upstream_dns"]) == 2
    assert f["policy/direct-devices.txt"] == "192.168.1.30\n" and f["policy/mode"] == "direct\n"

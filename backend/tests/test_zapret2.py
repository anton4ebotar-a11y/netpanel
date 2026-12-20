import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.adapters.base import NotAvailable  # noqa: F401
from app.config import Settings
from app.main import create_app
from app.models import Probe
from app.zapret2 import PLACEHOLDER, load_catalog, render_config, render_nfqws2_opt, write_lists

H = {"Authorization": "Bearer t"}


def test_catalog_and_opt():
    cat = load_catalog()
    assert [s["id"] for s in cat][:2] == ["s1", "s2"] and len(cat) >= 5
    opt = render_nfqws2_opt(cat, "/opt/zapret2/ipset")
    assert opt.count("--filter-tcp=443") == len(cat) and "--filter-udp=443" in opt and "--filter-tcp=80" in opt
    assert "hostlist-s3.txt" in opt and opt.count("--new") == len(cat) + 1  # последний профиль без --new


def test_render_config_overrides_last():
    cfg = render_config("NFQWS2_ENABLE=0\nNFQWS2_OPT=\"old\"\n", load_catalog(), "/x")
    assert cfg.index("NFQWS2_ENABLE=0") < cfg.rindex("NFQWS2_ENABLE=1")
    # конфиг должен читаться как shell и давать нужные значения
    out = subprocess.run(["sh", "-c", ". /dev/stdin; echo \"$NFQWS2_ENABLE|$IFACE_WAN\"; echo \"$NFQWS2_OPT\" | head -3"],
                         input=cfg, capture_output=True, text=True).stdout.splitlines()
    assert out[0] == "1|ppp0" and out[1] == "" and out[2].startswith("--filter-tcp=443")


def test_write_lists_placeholder_and_all(tmp_path):
    cat = load_catalog()
    files = {"zapret/hostlist-s1.txt": "b.com\na.com\n", "zapret/hostlist-s2.txt": "c.com\n"}
    written = write_lists(str(tmp_path), cat, files)
    assert len(written) == len(cat) + 1
    s1 = (tmp_path / "hostlist-s1.txt").read_text().splitlines()
    assert s1 == ["a.com", "b.com", PLACEHOLDER]
    assert (tmp_path / "hostlist-s3.txt").read_text().strip() == PLACEHOLDER  # пустой список не должен быть пустым
    assert set((tmp_path / "hostlist-all.txt").read_text().split()) == {"a.com", "b.com", "c.com", PLACEHOLDER}
    assert oct((tmp_path / "hostlist-s1.txt").stat().st_mode)[-3:] == "644"


NFQWS2 = shutil.which("nfqws2") or os.getenv("NFQWS2_BIN") or "/tmp/zt/nfqws2"


@pytest.mark.skipif(not Path(NFQWS2).exists(), reason="нет собранного nfqws2")
def test_all_strategies_parse_with_real_nfqws2(tmp_path):
    """Каждая стратегия и итоговая командная строка принимаются настоящим nfqws2 (--dry-run)."""
    lua = Path(os.getenv("ZAPRET2_LUA", "/tmp/zt/lua"))
    if not lua.exists():
        pytest.skip("нет lua-скриптов zapret2")
    import tempfile
    d = tempfile.mkdtemp(prefix="z2lists")  # nfqws2 сбрасывает привилегии — каталог должен быть читаем всеми
    os.chmod(d, 0o755)
    write_lists(d, load_catalog(), {})
    opt = render_nfqws2_opt(load_catalog(), d).split()
    init = [f"--lua-init=@{lua}/{n}.lua" for n in ("zapret-lib", "zapret-antidpi", "zapret-auto")]
    r = subprocess.run([NFQWS2, "--dry-run", "--qnum=200", *init, *opt], capture_output=True, text=True, cwd=lua.parent)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"we have {len(load_catalog()) + 2} user defined desync profile" in r.stdout


# ---- автоподбор ----
def _client(tmp_path):
    s = Settings(mode="mock", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), tune_settle=0)
    return TestClient(create_app(s))


def test_autotune_picks_second_strategy(tmp_path):
    with _client(tmp_path) as c:
        be = c.app.state.backend
        prof = be.zapret_profiles
        seen = []

        async def probe(domain):
            r = c.app.state.store.get(domain)
            seen.append((r.mode, r.target))
            ok = r.mode == "zapret" and r.target == prof[1]  # без обхода и первая стратегия не помогают
            return Probe(ok=ok, ms=50 if ok else None, at=1.0, method="tls+32k", kb=40 if ok else 16,
                         detail="" if ok else "данные застряли на 16 КБ")
        be.probe = probe
        r = c.post("/api/routes/blocked.example.com/autotune", headers=H).json()
        assert r["ok"] and r["mode"] == "zapret" and r["strategy"] == prof[1]
        assert seen == [("direct", None), ("zapret", prof[0]), ("zapret", prof[1])]
        assert [t["ok"] for t in r["trace"]] == [False, False, True]
        route = c.get("/api/routes?q=blocked", headers=H).json()[0]
        assert route["mode"] == "zapret" and route["target"] == prof[1] and route["probe"]["ok"]
        # следующий сайт начинает с выигравшей стратегии
        seen.clear()
        c.post("/api/routes/other.example.com/autotune", headers=H)
        assert seen[1] == ("zapret", prof[1])


def test_autotune_direct_ok_and_all_fail(tmp_path):
    with _client(tmp_path) as c:
        be = c.app.state.backend

        async def ok(domain):
            return Probe(ok=True, ms=10, at=1.0)
        be.probe = ok
        r = c.post("/api/routes/fine.example.com/autotune", headers=H).json()
        assert r["ok"] and r["mode"] == "direct" and len(r["trace"]) == 1

        async def bad(domain):
            return Probe(ok=False, at=1.0, detail="нет соединения")
        be.probe = bad
        r = c.post("/api/routes/dead.example.com/autotune", headers=H).json()
        assert not r["ok"] and "VPN" in r["message"] and len(r["trace"]) == 1 + len(be.zapret_profiles)
        assert c.get("/api/routes?q=dead", headers=H).json() == []  # правило не оставлено мусором
        assert c.post("/api/routes/bad_domain/autotune", headers=H).status_code == 422


def test_real_apply_writes_lists(tmp_path):
    z = tmp_path / "zapret2"
    (z / "binaries" / "my").mkdir(parents=True)
    (z / "binaries" / "my" / "nfqws2").write_text("x")
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), zapret_dir=str(z), tune_settle=0)
    with TestClient(create_app(s)) as c:
        prof = c.get("/api/options", headers=H).json()["zapret_profiles"]
        assert prof[0] == "s1"
        r = c.put("/api/routes/yt.example.com", headers=H, json={"mode": "zapret", "target": "s2"})
        assert r.status_code == 200
        c.post("/api/apply", headers=H)
        assert "yt.example.com" in (z / "ipset" / "hostlist-s2.txt").read_text()
        assert (z / "ipset" / "hostlist-all.txt").exists()
        assert c.get("/api/zapret", headers=H).json()["installed"] is True


@pytest.mark.skipif(not Path(NFQWS2).exists(), reason="нет собранного nfqws2")
def test_every_calls_strategy_parses_with_real_nfqws2():
    """Каждая стратегия звонков/Discord принимается настоящим nfqws2 и попадает под ограничения скрипта и sudoers."""
    import re
    from app.zapret2 import load_calls
    lua = Path(os.getenv("ZAPRET2_LUA", "/tmp/zt/lua"))
    if not lua.exists():
        pytest.skip("нет lua-скриптов zapret2")
    import tempfile
    d = tempfile.mkdtemp(prefix="z2lists")
    os.chmod(d, 0o755)
    write_lists(d, load_catalog(), {})
    init = [f"--lua-init=@{lua}/{n}.lua" for n in ("zapret-lib", "zapret-antidpi", "zapret-auto")]
    calls = load_calls()
    ids = [c["id"] for c in calls]
    assert len(set(ids)) == len(ids) and len(ids) >= 12
    helper = (Path(__file__).parents[2] / "deploy" / "zapret-calls.sh").read_text()
    sudoers = (Path(__file__).parents[2] / "deploy" / "setup-services.sh").read_text()
    for c in calls:
        assert re.fullmatch(r"c[1-9]|c1[0-9]", c["id"]), c["id"]
        assert f" {c['id']} " in sudoers, f"нет права sudo для {c['id']}"
        opt = render_nfqws2_opt(load_catalog(), d, c["args"]).split()
        r = subprocess.run([NFQWS2, "--dry-run", "--qnum=200", *init, *opt], capture_output=True, text=True, cwd=lua.parent)
        assert r.returncode == 0, f"{c['id']}: " + r.stdout + r.stderr
    assert "c1[0-9]" in helper

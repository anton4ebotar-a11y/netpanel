import base64
import hashlib
import http.server
import io
import json
import tarfile
import threading
import time
from functools import partial
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

H = {"Authorization": "Bearer t"}


def make_tar(path: Path, version: str, req="fastapi\n", extra=None, evil=None):
    with tarfile.open(path, "w:gz") as t:
        files = {"VERSION": version + "\n", "backend/run.py": "print('hi')\n", "backend/requirements.txt": req}
        files.update(extra or {})
        for n, c in files.items():
            b = c.encode()
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
        if evil:
            ti = tarfile.TarInfo(evil)
            ti.size = 1
            t.addfile(ti, io.BytesIO(b"x"))


class Env:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.base = tmp / "base"
        self.srv = tmp / "srv"
        self.var = tmp / "var"
        for d in (self.base / "releases", self.srv, self.var):
            d.mkdir(parents=True)
        r = self.base / "releases" / "0.3.0"
        (r / "backend").mkdir(parents=True)
        (r / "VERSION").write_text("0.3.0\n")
        (r / "backend/requirements.txt").write_text("fastapi\n")
        (self.base / "current").symlink_to("releases/0.3.0")
        h = http.server.ThreadingHTTPServer(("127.0.0.1", 0), partial(http.server.SimpleHTTPRequestHandler, directory=str(self.srv)))
        h.RequestHandlerClass.log_message = lambda *a: None
        threading.Thread(target=h.serve_forever, daemon=True).start()
        self.http = h
        self.url = f"http://127.0.0.1:{h.server_port}"

    def publish(self, version, *, sha=None, sig_key=None, req="fastapi\n", evil=None, notes="n"):
        tar = self.srv / f"np-{version}.tar.gz"
        make_tar(tar, version, req, evil=evil)
        sha = sha or hashlib.sha256(tar.read_bytes()).hexdigest()
        m = {"version": version, "notes": notes, "url": f"{self.url}/{tar.name}", "sha256": sha}
        if sig_key:
            m["signature"] = base64.b64encode(sig_key.sign(f"{version}:{sha}".encode())).decode()
        (self.srv / "latest.json").write_text(json.dumps(m))

    def settings(self, **kw):
        return Settings(mode="mock", token="t", db_path=str(self.tmp / "t.db"), out_dir=str(self.tmp / "out"),
                        release_root=str(self.base / "releases/0.3.0"), base_dir=str(self.base), var_dir=str(self.var),
                        update_url=self.url + "/latest.json", update_allow_http=True, self_restart=False,
                        watch_interval=0.05, **kw)


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.http.shutdown()


def client(s):
    return TestClient(create_app(s))


def pub(k):
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def test_check_and_apply(env):
    env.publish("0.4.0", notes="новое")
    with client(env.settings()) as c:
        st = c.get("/api/update/status", headers=H).json()
        assert st["current"] == "0.3.0" and st["configured"]
        r = c.post("/api/update/check", headers=H).json()
        assert r["available"] and r["latest"] == "0.4.0" and r["notes"] == "новое"
        r = c.post("/api/update/apply", headers=H)
        assert r.status_code == 200 and r.json()["version"] == "0.4.0"
    assert (env.base / "current").readlink() == Path("releases/0.4.0")
    assert (env.base / "previous").readlink() == Path("releases/0.3.0")
    assert (env.var / "update-pending").read_text().split() == ["0.3.0", "0.4.0"]
    assert (env.base / "releases/0.4.0/VERSION").read_text().strip() == "0.4.0"


def test_not_newer_rejected(env):
    env.publish("0.3.0")
    with client(env.settings()) as c:
        r = c.post("/api/update/apply", headers=H)
        assert r.status_code == 400
        assert not c.post("/api/update/check", headers=H).json()["available"]


def test_bad_hash_rejected(env):
    env.publish("0.4.0", sha="0" * 64)
    with client(env.settings()) as c:
        r = c.post("/api/update/apply", headers=H)
    assert r.status_code == 400 and "сумма" in r.json()["detail"]
    assert (env.base / "current").readlink() == Path("releases/0.3.0")
    assert not (env.base / "releases/0.4.0").exists()


def test_path_traversal_rejected(env):
    env.publish("0.4.0", evil="../../evil.txt")
    with client(env.settings()) as c:
        r = c.post("/api/update/apply", headers=H)
    assert r.status_code == 400
    assert not (env.base / "evil.txt").exists() and not (env.tmp / "evil.txt").exists()
    assert (env.base / "current").readlink() == Path("releases/0.3.0")


def test_signature(env):
    key = Ed25519PrivateKey.generate()
    env.publish("0.4.0", sig_key=key)
    with client(env.settings(update_pubkey=pub(key))) as c:
        assert c.post("/api/update/apply", headers=H).status_code == 200


def test_signature_wrong_key_and_missing(env):
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    env.publish("0.4.0", sig_key=other)
    with client(env.settings(update_pubkey=pub(key))) as c:
        r = c.post("/api/update/apply", headers=H)
        assert r.status_code == 400 and "Подпись" in r.json()["detail"]
    env.publish("0.4.0")  # без подписи
    with client(env.settings(update_pubkey=pub(key))) as c:
        r = c.post("/api/update/apply", headers=H)
        assert r.status_code == 400 and "не подписан" in r.json()["detail"]
    assert (env.base / "current").readlink() == Path("releases/0.3.0")


def test_tampered_manifest_signature(env):
    """Подмена sha256 в манифесте при валидной подписи старого sha должна падать."""
    key = Ed25519PrivateKey.generate()
    env.publish("0.4.0", sig_key=key)
    m = json.loads((env.srv / "latest.json").read_text())
    m["version"] = "0.9.0"
    (env.srv / "latest.json").write_text(json.dumps(m))
    with client(env.settings(update_pubkey=pub(key))) as c:
        assert c.post("/api/update/apply", headers=H).status_code == 400


def test_rollback(env):
    env.publish("0.4.0")
    with client(env.settings()) as c:
        c.post("/api/update/apply", headers=H)
        assert c.get("/api/update/status", headers=H).json()["previous"] == "0.3.0"
        r = c.post("/api/update/rollback", headers=H)
        assert r.status_code == 200 and r.json()["version"] == "0.3.0"
    assert (env.base / "current").readlink() == Path("releases/0.3.0")
    assert not (env.var / "update-pending").exists()


def test_rollback_without_previous(env):
    with client(env.settings()) as c:
        assert c.post("/api/update/rollback", headers=H).status_code == 400


def test_prune_keeps_three(env):
    with client(env.settings()) as c:
        for v in ("0.4.0", "0.5.0", "0.6.0", "0.7.0"):
            env.publish(v)
            assert c.post("/api/update/apply", headers=H).status_code == 200
            time.sleep(0.02)
    names = sorted(p.name for p in (env.base / "releases").iterdir())
    assert len(names) == 3 and "0.7.0" in names and "0.6.0" in names


def test_unconfigured(tmp_path):
    s = Settings(mode="mock", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"))
    with client(s) as c:
        st = c.get("/api/update/status", headers=H).json()
        assert not st["configured"] and st["reason"]
        assert c.post("/api/update/check", headers=H).status_code == 400


def test_https_required(env):
    s = env.settings()
    s.update_allow_http = False
    with client(s) as c:
        r = c.post("/api/update/check", headers=H)
        assert r.status_code == 400 and "https" in r.json()["detail"]


def test_requires_auth(env):
    with client(env.settings()) as c:
        assert c.post("/api/update/apply").status_code == 401


# ---- отключение обхода ----
def test_bypass_off_and_on(client):
    be = client.app.state.backend
    client.put("/api/mode", headers=H, json={"mode": "direct", "minutes": None})
    assert be.bypass is False
    m = client.get("/api/mode", headers=H).json()
    assert m["bypass_on"] is False and m["applied"] is False
    client.put("/api/mode", headers=H, json={"mode": "smart"})
    assert be.bypass is True and client.get("/api/mode", headers=H).json()["applied"] is True


def test_auto_return_enforced_by_watcher(tmp_path):
    s = Settings(mode="mock", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), watch_interval=0.05)
    with TestClient(create_app(s)) as c:
        be = c.app.state.backend
        c.put("/api/mode", headers=H, json={"mode": "direct", "minutes": 1})
        assert be.bypass is False
        c.app.state.store.set_setting("mode", {"mode": "direct", "until": time.time() - 1})  # время вышло
        for _ in range(40):
            if be.bypass:
                break
            time.sleep(0.05)
        assert be.bypass is True
        assert c.get("/api/mode", headers=H).json()["mode"] == "smart"


def test_real_backend_not_available_is_501(tmp_path):
    s = Settings(mode="real", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "o"), bypass_services="nonexistent-svc")
    with TestClient(create_app(s)) as c:
        assert c.get("/api/system", headers=H).json()["ram"]["total"] > 0
        assert c.get("/api/zapret", headers=H).json()["installed"] is False
        assert c.post("/api/zapret/check", headers=H).status_code == 501
        r = c.put("/api/mode", headers=H, json={"mode": "direct", "minutes": None})
        assert r.status_code == 200
        assert r.json()["bypass"]["services"] == {"nonexistent-svc": "не установлена"}


def test_confirm_healthy_only_for_own_version(env):
    from app.updater import Updater
    u = Updater(env.settings())
    env.var.joinpath("update-pending").write_text("0.2.0\n0.4.0\n")
    env.var.joinpath("update-starts").write_text("1")
    u.confirm_healthy()  # запущены как 0.3.0, метка про 0.4.0 — не трогаем
    assert (env.var / "update-pending").exists()
    env.var.joinpath("update-pending").write_text("0.2.0\n0.3.0\n")
    u.confirm_healthy()
    assert not (env.var / "update-pending").exists() and not (env.var / "update-starts").exists()

"""Обновление панели одной кнопкой.

Схема на диске (создаёт install.sh):
  <base>/releases/<версия>/   распакованные релизы
  <base>/current  -> releases/<версия>   (атомарно переключаемая ссылка)
  <base>/previous -> releases/<версия>   (для отката)
  <base>/venv                           общее окружение Python
  <var>/update-pending, update-starts   страховка: если новая версия не стартует — start.sh вернёт старую

Манифест (latest.json): {"version","notes","url","sha256","signature"}.
Подпись Ed25519 считается над строкой "<version>:<sha256>".
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import httpx

from .config import Settings
from .version import parse, read_version

MAX_BYTES = 150 * 1024 * 1024
REQUIRED = ("backend/run.py", "backend/requirements.txt", "VERSION")
KEEP_RELEASES = 3


class UpdateError(Exception):
    pass


class Updater:
    def __init__(self, s: Settings):
        self.s = s
        self.base = Path(s.base_dir) if s.base_dir else None
        self.var = Path(s.var_dir)
        self.lock = asyncio.Lock()
        self.last: dict | None = None  # результат последней проверки
        self.restart_hook = self._restart

    # ---- состояние ----
    @property
    def current_version(self) -> str:
        return read_version(self.s.release_root)

    @property
    def configured(self) -> bool:
        return bool(self.s.update_url and self.base and (self.base / "releases").is_dir())

    def reason_unconfigured(self) -> str | None:
        if not self.base or not (self.base / "releases").is_dir():
            return "Панель запущена не из установщика — обновление недоступно."
        if not self.s.update_url:
            return "Не задан адрес обновлений (PANEL_UPDATE_URL в /etc/netpanel.env)."
        return None

    def _link_target(self, name: str) -> str | None:
        if not self.base:
            return None
        p = self.base / name
        try:
            return os.readlink(p) if p.is_symlink() else None
        except OSError:
            return None

    def previous_version(self) -> str | None:
        t = self._link_target("previous")
        cur = self._link_target("current")
        if not t or (cur and Path(t).name == Path(cur).name):  # после автоотката previous == current
            return None
        v = read_version(self.base / t) if (self.base / t).is_dir() else None
        return v if v and v != "0.0.0" else None

    def status(self) -> dict:
        return {"current": self.current_version, "previous": self.previous_version(),
                "configured": self.configured, "reason": self.reason_unconfigured(),
                "signed": bool(self.s.update_pubkey), "pending": (self.var / "update-pending").exists(),
                "last": self.last}

    # ---- манифест ----
    def _check_url(self, url: str):
        if url.startswith("https://") or (self.s.update_allow_http and url.startswith("http://")):
            return
        raise UpdateError("Адрес обновлений должен быть https://")

    async def _get_manifest(self) -> dict:
        reason = self.reason_unconfigured()
        if reason:
            raise UpdateError(reason)
        self._check_url(self.s.update_url)
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=20) as c:
                r = await c.get(self.s.update_url)
                r.raise_for_status()
                m = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise UpdateError(f"Не удалось получить список обновлений: {e}") from e
        for k in ("version", "url", "sha256"):
            if not isinstance(m.get(k), str) or not m[k]:
                raise UpdateError(f"В latest.json нет поля {k}")
        try:
            parse(m["version"])
        except ValueError as e:
            raise UpdateError(str(e)) from e
        return m

    async def check(self) -> dict:
        m = await self._get_manifest()
        cur = self.current_version
        res = {"current": cur, "latest": m["version"], "available": parse(m["version"]) > parse(cur),
               "notes": m.get("notes", ""), "signed": bool(m.get("signature"))}
        self.last = res
        return res

    # ---- подпись ----
    def _verify_signature(self, m: dict):
        if not self.s.update_pubkey:
            return
        sig = m.get("signature")
        if not sig:
            raise UpdateError("Релиз не подписан, а ключ проверки задан — отказ.")
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(self.s.update_pubkey))
            key.verify(base64.b64decode(sig), f"{m['version']}:{m['sha256'].lower()}".encode())
        except InvalidSignature as e:
            raise UpdateError("Подпись релиза неверна — обновление отклонено.") from e
        except Exception as e:  # битый ключ/подпись
            raise UpdateError(f"Не удалось проверить подпись: {e}") from e

    # ---- загрузка ----
    async def _download(self, url: str, dest: Path) -> str:
        self._check_url(url)
        h = hashlib.sha256()
        size = 0
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=60) as c:
                async with c.stream("GET", url) as r:
                    r.raise_for_status()
                    if not (str(r.url).startswith("https://") or self.s.update_allow_http):
                        raise UpdateError("Перенаправление на небезопасный адрес.")
                    with open(dest, "wb") as f:
                        async for chunk in r.aiter_bytes(65536):
                            size += len(chunk)
                            if size > MAX_BYTES:
                                raise UpdateError("Файл обновления слишком большой.")
                            h.update(chunk)
                            f.write(chunk)
        except httpx.HTTPError as e:
            raise UpdateError(f"Ошибка загрузки: {e}") from e
        return h.hexdigest()

    # ---- распаковка ----
    @staticmethod
    def _extract(archive: Path, dest: Path):
        dest.mkdir(parents=True)
        try:
            with tarfile.open(archive, "r:gz") as t:
                t.extractall(dest, filter="data")
        except (tarfile.TarError, OSError) as e:
            shutil.rmtree(dest, ignore_errors=True)
            raise UpdateError(f"Архив повреждён или небезопасен: {e}") from e
        for rel in REQUIRED:
            if not (dest / rel).is_file():
                shutil.rmtree(dest, ignore_errors=True)
                raise UpdateError(f"В архиве нет {rel}")

    def _pip(self, req: Path):
        py = (self.base / "venv" / "bin" / "python") if self.base else Path(sys.executable)
        if not py.exists():
            py = Path(sys.executable)
        p = subprocess.run([str(py), "-m", "pip", "install", "-q", "-r", str(req)],
                           capture_output=True, text=True, timeout=600)
        if p.returncode != 0:
            raise UpdateError("Не удалось поставить зависимости: " + p.stderr.strip()[-300:])

    def _switch(self, name: str, target: str):
        tmp = self.base / f".{name}.new"
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        os.symlink(target, tmp)
        os.replace(tmp, self.base / name)

    def _prune(self):
        rel = self.base / "releases"
        keep = {self._link_target("current"), self._link_target("previous")}
        keep = {Path(k).name for k in keep if k}
        dirs = sorted((d for d in rel.iterdir() if d.is_dir()), key=lambda d: d.stat().st_mtime, reverse=True)
        for d in dirs[KEEP_RELEASES:]:
            if d.name not in keep:
                shutil.rmtree(d, ignore_errors=True)

    # ---- применение ----
    async def apply(self) -> dict:
        async with self.lock:
            m = await self._get_manifest()
            ver = m["version"]
            if parse(ver) <= parse(self.current_version):
                raise UpdateError("Установлена актуальная версия.")
            self._verify_signature(m)
            if "/" in ver or ver.startswith("."):
                raise UpdateError("Недопустимый номер версии.")
            rel = self.base / "releases"
            target = rel / ver
            with tempfile.TemporaryDirectory(dir=rel, prefix=".dl-") as tmp:
                tmpd = Path(tmp)
                archive = tmpd / "release.tar.gz"
                digest = await self._download(m["url"], archive)
                if digest != m["sha256"].lower():
                    raise UpdateError("Контрольная сумма не совпала — файл не принят.")
                staging = tmpd / "x"
                await asyncio.to_thread(self._extract, archive, staging)
                if read_version(staging) != ver:
                    raise UpdateError("Версия внутри архива не совпадает с заявленной.")
                old_req = Path(self.s.release_root) / "backend" / "requirements.txt"
                if not old_req.exists() or old_req.read_bytes() != (staging / "backend/requirements.txt").read_bytes():
                    await asyncio.to_thread(self._pip, staging / "backend/requirements.txt")
                if target.exists():
                    shutil.rmtree(target)
                os.replace(staging, target)
            cur = self._link_target("current")
            self.var.mkdir(parents=True, exist_ok=True)
            if cur:
                (self.var / "update-pending").write_text(f"{Path(cur).name}\n{ver}\n")
                (self.var / "update-starts").write_text("0")
                self._switch("previous", cur)
            self._switch("current", f"releases/{ver}")
            self._prune()
            self.last = {"current": ver, "latest": ver, "available": False, "notes": m.get("notes", ""), "signed": bool(m.get("signature"))}
            self._schedule_restart()
            return {"ok": True, "version": ver, "restarting": self.s.self_restart}

    async def rollback(self) -> dict:
        async with self.lock:
            prev, cur = self._link_target("previous"), self._link_target("current")
            if not self.base or not prev or not (self.base / prev).is_dir():
                raise UpdateError("Нет предыдущей версии для отката.")
            self._switch("previous", cur)
            self._switch("current", prev)
            for f in ("update-pending", "update-starts"):
                (self.var / f).unlink(missing_ok=True)
            self._schedule_restart()
            return {"ok": True, "version": read_version(self.base / prev), "restarting": self.s.self_restart}

    def confirm_healthy(self):
        """Снимает метку проверки запуска, но только если её поставили для ЭТОЙ версии
        (иначе таймер старого процесса мог бы стереть метку только что установленной версии)."""
        try:
            lines = (self.var / "update-pending").read_text().split()
        except OSError:
            return
        if len(lines) >= 2 and lines[1] == self.current_version:
            for f in ("update-pending", "update-starts"):
                (self.var / f).unlink(missing_ok=True)

    # ---- перезапуск ----
    def _restart(self):
        os.kill(os.getpid(), signal.SIGTERM)  # systemd поднимет службу уже из новой current

    def _schedule_restart(self):
        if self.s.self_restart:
            asyncio.get_running_loop().call_later(1.0, self.restart_hook)

#!/usr/bin/env python3
"""Собирает релиз: интерфейс, архив netpanel-<версия>.tar.gz и latest.json (с подписью).

  python tools/release.py --repo OWNER/REPO --key release.key
Результат в dist/. Затем на GitHub: создайте Release с тегом v<версия> и приложите ОБА файла
(netpanel-<версия>.tar.gz и latest.json). Мини-ПК читает
  https://github.com/OWNER/REPO/releases/latest/download/latest.json
"""
import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {".venv", "__pycache__", "tests", ".pytest_cache", "generated"}


def skip(path: Path) -> bool:
    return any(p in SKIP for p in path.parts) or path.suffix in (".pyc", ".db")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", help="OWNER/REPO на GitHub (для адреса архива в latest.json)")
    ap.add_argument("--base-url", help="вместо --repo: адрес папки, откуда будет скачиваться архив (https://…/)")
    ap.add_argument("--key", help="файл приватного ключа (tools/genkey.py); без него релиз будет без подписи")
    ap.add_argument("--notes", default="", help="описание изменений (или @файл.txt)")
    ap.add_argument("--skip-ui", action="store_true", help="не пересобирать интерфейс")
    a = ap.parse_args()

    ver = (ROOT / "VERSION").read_text().strip()
    notes = Path(a.notes[1:]).read_text() if a.notes.startswith("@") else a.notes
    if a.repo:
        base = f"https://github.com/{a.repo}/releases/download/v{ver}/"
    elif a.base_url:
        base = a.base_url.rstrip("/") + "/"
    else:
        sys.exit("Нужен --repo OWNER/REPO или --base-url")

    app = ROOT / "app"
    if not a.skip_ui:
        npm = shutil.which("npm") or shutil.which("npm.cmd")
        if not npm:
            sys.exit("Не найден npm (Node.js). Установите Node.js или используйте --skip-ui после ручной сборки.")
        subprocess.run([npm, "run", "build"], cwd=app, check=True)
    dist_ui = app / "dist"
    if not (dist_ui / "index.html").is_file():
        sys.exit("Нет app/dist — соберите интерфейс (npm run build)")

    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    name = f"netpanel-{ver}.tar.gz"
    tar = out / name
    with tarfile.open(tar, "w:gz") as t:
        def add(src: Path, arc: str):
            ti = t.gettarinfo(str(src), arc)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mode = 0o755 if (src.is_dir() or arc in ("install.sh", "bin/start.sh")) else 0o644  # не зависим от прав в Windows
            if src.is_file():
                with open(src, "rb") as f:
                    t.addfile(ti, f)
            else:
                t.addfile(ti)
        for rel in ("VERSION", "install.sh", "README.md", "bin/start.sh"):
            add(ROOT / rel, rel)
        for d, arc in ((ROOT / "backend", "backend"), (ROOT / "deploy", "deploy"), (ROOT / "vendor", "vendor"), (dist_ui, "web")):
            for p in sorted(d.rglob("*")):
                if not skip(p.relative_to(d)):
                    add(p, f"{arc}/{p.relative_to(d).as_posix()}")
    sha = hashlib.sha256(tar.read_bytes()).hexdigest()
    m = {"version": ver, "notes": notes, "url": base + name, "sha256": sha}
    if a.key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.from_private_bytes(base64.b64decode(Path(a.key).read_text().strip()))
        m["signature"] = base64.b64encode(k.sign(f"{ver}:{sha}".encode())).decode()
    (out / "latest.json").write_text(json.dumps(m, ensure_ascii=False, indent=2) + "\n")
    print(f"Готово: {tar} ({tar.stat().st_size // 1024} КБ), {out / 'latest.json'}")
    print("подпись:", "есть" if a.key else "НЕТ (на мини-ПК не задавайте PANEL_UPDATE_PUBKEY)")


if __name__ == "__main__":
    main()

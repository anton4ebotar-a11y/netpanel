#!/usr/bin/env python3
"""Создаёт пару ключей для подписи релизов. Запускать на СВОЁМ компьютере.

Приватный ключ (release.key) хранится только у вас и никому не передаётся.
Публичный ключ вписывается в /etc/netpanel.env на мини-ПК как PANEL_UPDATE_PUBKEY.
"""
import base64
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

path = sys.argv[1] if len(sys.argv) > 1 else "release.key"
if os.path.exists(path):
    sys.exit(f"{path} уже существует — не перезаписываю (потеряете возможность подписывать для старого ключа).")
k = Ed25519PrivateKey.generate()
raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(base64.b64encode(raw).decode() + "\n")
pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
print(f"Приватный ключ сохранён в {path} (никому не показывайте, сделайте резервную копию).")
print("Публичный ключ — вставьте в /etc/netpanel.env на мини-ПК:")
print(f"PANEL_UPDATE_PUBKEY={pub}")

"""Telegram через VPN: приложение ходит на IP дата-центров напрямую (без DNS и SNI), поэтому правил по доменам мало.
Заворачиваем в VPN официальные подсети Telegram (core.telegram.org/resources/cidr.txt, только IPv4) и сайтовые домены."""
from __future__ import annotations

TG_CIDRS = [
    "91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
    "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "185.76.151.0/24",
]
TG_DOMAINS = ["telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "tg.dev", "telegram-cdn.org", "cdn-telegram.org"]

"""Проверка доступности сайта с тестом «16–32 КБ».

Часть блокировок пропускает рукопожатие TLS и первые килобайты, а потом «замораживает» соединение
(типично на ~16 КБ). Поэтому после рукопожатия мы реально скачиваем данные и смотрим, не застряли ли они.
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass

TARGET = 32 * 1024  # столько байт считаем достаточным


@dataclass
class ProbeResult:
    ok: bool
    ms: int | None
    kb: int  # сколько КБ получили
    detail: str
    method: str


def deep_probe(host: str, port: int = 443, ctx: ssl.SSLContext | None = None,
               connect_timeout: float = 5, stall_s: float = 4, path: str = "/") -> ProbeResult:
    t0 = time.time()
    ctx = ctx or ssl.create_default_context()
    try:
        raw = socket.create_connection((host, port), timeout=connect_timeout)
    except OSError:
        return ProbeResult(False, None, 0, "нет соединения", "tcp")
    try:
        try:
            s = ctx.wrap_socket(raw, server_hostname=host)
        except (OSError, ssl.SSLError) as e:
            return ProbeResult(False, None, 0, "обрыв при рукопожатии TLS" if not isinstance(e, ssl.SSLCertVerificationError) else "сертификат не прошёл проверку", "tls")
        hs_ms = int((time.time() - t0) * 1000)
        with s:
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) NetPanel/probe\r\n"
                   "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
            try:
                s.sendall(req.encode())
            except OSError:
                return ProbeResult(False, hs_ms, 0, "обрыв при отправке запроса", "tls+data")
            s.settimeout(stall_s)
            got = 0
            while got < TARGET:
                try:
                    chunk = s.recv(16384)
                except socket.timeout:
                    kb = got // 1024
                    return ProbeResult(False, hs_ms, kb, f"данные застряли на {kb} КБ" if got else "сайт не отвечает после рукопожатия", "tls+data")
                except (OSError, ssl.SSLError):
                    kb = got // 1024
                    return ProbeResult(False, hs_ms, kb, f"соединение оборвано на {kb} КБ", "tls+data")
                if not chunk:  # сервер закончил ответ сам
                    kb = got // 1024
                    if got == 0:
                        return ProbeResult(False, hs_ms, 0, "пустой ответ", "tls+data")
                    return ProbeResult(True, hs_ms, kb, f"ответ короткий ({kb} КБ): 32 КБ не проверено" if got < TARGET else "", "tls" if got < TARGET else "tls+32k")
                got += len(chunk)
        return ProbeResult(True, hs_ms, got // 1024, "", "tls+32k")
    finally:
        try:
            raw.close()
        except OSError:
            pass

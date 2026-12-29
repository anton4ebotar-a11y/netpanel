"""Проверка доступности сайта с тестом «16–32 КБ».

Часть блокировок пропускает рукопожатие TLS и первые килобайты, а потом «замораживает» соединение
(типично на ~16 КБ). Поэтому после рукопожатия мы реально скачиваем данные и смотрим, не застряли ли они.
"""
from __future__ import annotations

import errno
import ipaddress
import queue
import socket
import ssl
import struct
import threading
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


# У многих «корневых» доменов нет сайта (ytimg.com, googlevideo.com…) — для проверки берём настоящий хост того же сервиса.
ALT_HOSTS = {
    "ytimg.com": "i.ytimg.com", "googlevideo.com": "redirector.googlevideo.com", "ggpht.com": "yt3.ggpht.com",
    "youtube.com": "www.youtube.com", "youtu.be": "www.youtube.com", "googleapis.com": "www.googleapis.com",
    "gstatic.com": "www.gstatic.com", "telegram.org": "web.telegram.org", "t.me": "t.me",
    "discord.com": "discord.com", "discord.gg": "discord.com", "discordapp.com": "cdn.discordapp.com",
}


DNS_PORT = 53
# Публичные DNS, которые опрашиваем параллельно с dnsmasq роутера. Часть из них провайдер/РКН перехватывает (ответ пустой
# или подменён), а 9.9.9.9 пока отвечает честно — поэтому спрашиваем всех сразу и берём то, что вернулось.
PUBLIC_DNS = ("9.9.9.9", "149.112.112.112", "1.1.1.1", "8.8.8.8", "77.88.8.8", "94.140.14.14")
DNS_GRACE = 0.25  # после первого содержательного ответа ждём остальных ещё столько секунд


def _query(host: str) -> tuple[int, bytes]:
    qid = int(time.time() * 1000) & 0xFFFF
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in host.strip(".").split("."):
        q += bytes([len(part)]) + part.encode("idna")
    return qid, q + b"\x00" + struct.pack(">HH", 1, 1)


def _parse_a(data: bytes, qid: int) -> list[str]:
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
        return []
    an = struct.unpack(">H", data[6:8])[0]
    def skip_name(pos: int) -> int:
        while pos < len(data):
            if data[pos] & 0xC0 == 0xC0:
                return pos + 2
            if data[pos] == 0:
                return pos + 1
            pos += data[pos] + 1
        return pos
    pos = skip_name(12) + 4  # вопрос: имя + тип + класс
    out: list[str] = []
    for _ in range(an):
        if pos >= len(data):
            break
        pos = skip_name(pos)
        if pos + 10 > len(data):
            break
        typ, _cls, _ttl, ln = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        if typ == 1 and ln == 4:
            out.append(".".join(str(b) for b in data[pos:pos + 4]))
        pos += ln
    return out


def dns_a_tcp(host: str, server: str, timeout: float = 2.5) -> list[str]:
    """То же по TCP: перехватчики чаще трогают UDP/53, а TCP/53 нередко проходит."""
    qid, q = _query(host)
    with socket.create_connection((server, DNS_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">H", len(q)) + q)
        head = b""
        while len(head) < 2:
            part = s.recv(2 - len(head))
            if not part:
                return []
            head += part
        need, data = struct.unpack(">H", head)[0], b""
        while len(data) < need:
            part = s.recv(need - len(data))
            if not part:
                break
            data += part
    return _parse_a(data, qid)


def _good_ip(ip: str) -> bool:
    """Отбрасываем заведомо негодные адреса из ответов (заглушки 0.0.0.0/127.0.0.1, частные, мультикаст)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast and not a.is_reserved


def _ask(host: str, server: str, timeout: float) -> list[str]:
    """Один сервер: сначала UDP, при тишине или пустом ответе — TCP."""
    try:
        ips = dns_a(host, server, timeout)
        if ips:
            return ips
    except OSError:
        pass
    try:
        return dns_a_tcp(host, server, timeout)
    except OSError:
        return []


def dns_a(host: str, server: str = "127.0.0.1", timeout: float = 2.5) -> list[str]:
    """A-записи через конкретный DNS-сервер по UDP. Бросает OSError при тишине."""
    qid, q = _query(host)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, DNS_PORT))
        data = s.recv(4096)
    return _parse_a(data, qid)


def _err_name(e: OSError) -> str:
    if isinstance(e, socket.timeout) or isinstance(e, TimeoutError):
        return "таймаут"
    return {errno.ECONNREFUSED: "отказ", errno.ENETUNREACH: "сеть недоступна", errno.EHOSTUNREACH: "хост недоступен",
            errno.ECONNRESET: "сброс"}.get(e.errno, e.strerror or "ошибка")


def resolve_v4(host: str, dns_server: str | None = "127.0.0.1", extra: tuple[str, ...] | list[str] | None = None,
               timeout: float = 2.5) -> list[str]:
    """IPv4-адреса хоста: спрашиваем ВСЕ DNS сразу (dnsmasq роутера и публичные) и берём то, что вернулось.
    Первыми идут адреса dnsmasq (их видят клиенты сети), дальше — найденные у остальных: чем больше серверов
    согласны с адресом, тем он раньше. Если dnsmasq ответил, не ждём остальных; если нет — ждём первого
    содержательного ответа и ещё чуть-чуть, чтобы собрать согласие."""
    servers = ([dns_server] if dns_server else []) + [x for x in (PUBLIC_DNS if extra is None else extra) if x != dns_server]
    answers: dict[str, list[str]] = {}
    if servers:
        q: queue.Queue = queue.Queue()
        for srv in servers:
            threading.Thread(target=lambda srv=srv: q.put((srv, _ask(host, srv, timeout))), daemon=True).start()
        deadline = time.monotonic() + 2 * timeout + 0.5   # UDP, затем TCP
        stop_at: float | None = None
        for _ in servers:
            wait = (deadline if stop_at is None else min(deadline, stop_at)) - time.monotonic()
            if wait <= 0:
                break
            try:
                srv, ips = q.get(timeout=wait)
            except queue.Empty:
                break
            ips = [i for i in ips if _good_ip(i)]
            answers[srv] = ips
            if ips and srv == dns_server:
                break
            if ips and stop_at is None:
                stop_at = time.monotonic() + DNS_GRACE
    out: list[str] = list(answers.get(dns_server or "", []))
    votes: dict[str, int] = {}
    for ips in answers.values():
        for ip in dict.fromkeys(ips):
            votes[ip] = votes.get(ip, 0) + 1
    out += [ip for ip, _ in sorted(votes.items(), key=lambda kv: -kv[1]) if ip not in out]
    if not out:
        try:  # системный резолвер — запасной путь; только IPv4 (zapret IPv6 не обрабатывает)
            for ai in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
                if _good_ip(ai[4][0]) and ai[4][0] not in out:
                    out.append(ai[4][0])
        except OSError:
            pass
    return out


class SocksError(OSError):
    pass


def socks5_connect(proxy: tuple[str, int], host: str, port: int, timeout: float = 8) -> socket.socket:
    """TCP-соединение к host:port через SOCKS5 без авторизации (имя хоста резолвит прокси)."""
    s = socket.create_connection(proxy, timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise SocksError("SOCKS5: прокси не принял метод без авторизации")
        h = host.encode("idna")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
        hdr = s.recv(4)
        if len(hdr) < 4 or hdr[0] != 5:
            raise SocksError("SOCKS5: неверный ответ")
        if hdr[1] != 0:
            raise SocksError(f"узел не смог подключиться (код {hdr[1]})")
        rest = {1: 4, 4: 16}.get(hdr[3])
        if rest is None:
            rest = s.recv(1)[0]
        need = rest + 2
        while need > 0:
            chunk = s.recv(need)
            if not chunk:
                raise SocksError("SOCKS5: ответ оборван")
            need -= len(chunk)
        return s
    except BaseException:
        s.close()
        raise


def deep_probe(host: str, port: int = 443, ctx: ssl.SSLContext | None = None,
               connect_timeout: float = 5, stall_s: float = 4, path: str = "/", ip: str | None = None,
               via_socks: tuple[str, int] | None = None) -> ProbeResult:
    """ip — если задан, подключаемся именно к нему (SNI всё равно host). via_socks — через SOCKS5 (проверка узла VPN)."""
    t0 = time.time()
    ctx = ctx or ssl.create_default_context()
    try:
        raw = socks5_connect(via_socks, host, port, connect_timeout) if via_socks else socket.create_connection((ip or host, port), timeout=connect_timeout)
    except OSError as e:
        return ProbeResult(False, None, 0, f"{'узел не отвечает' if via_socks else 'нет соединения'}{f' с {ip}' if ip else ''} ({_err_name(e) if not isinstance(e, SocksError) else e})", "tcp")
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


def smart_probe(domain: str, dns_server: str | None = "127.0.0.1", max_ips: int = 3) -> ProbeResult:
    """Проверка как у клиента сети: адреса берём у dnsmasq роутера, пробуем несколько IP и «настоящий» хост сервиса.
    Успех любого варианта = сайт открывается (сайт/CDN может быть недоступен по одному IP, но это не блокировка)."""
    hosts = [domain]
    alt = ALT_HOSTS.get(domain) or (f"www.{domain}" if domain.count(".") == 1 else None)
    if alt and alt != domain:
        hosts.append(alt)
    last: ProbeResult | None = None
    for h in hosts:
        ips = resolve_v4(h, dns_server)
        if not ips:
            last = last if last and last.method != "dns" else ProbeResult(False, None, 0, f"{h}: ни один DNS не вернул IPv4-адрес", "dns")
            continue
        for ip in ips[:max_ips]:
            r = deep_probe(h, ip=ip, connect_timeout=3.5)
            if r.ok:
                if h != domain:
                    r.detail = (r.detail + "; " if r.detail else "") + f"проверено на {h}"
                return r
            last = r
            if r.method != "tcp":  # TLS/данные: другой IP того же сервиса тот же результат не изменит
                break
    return last or ProbeResult(False, None, 0, "нет данных", "dns")


# ---- проверка VPN-узла ----
DEFAULT_TEST_TARGETS = [("speed.cloudflare.com", "/__down?bytes=65536"), ("proof.ovh.net", "/files/1Mb.dat")]


def tcp_check(server: str, port: int, dns_server: str | None = "127.0.0.1", timeout: float = 4) -> tuple[bool, int | None, str]:
    """Достижим ли адрес узла с роутера напрямую (блокировка по IP/порту). (ok, мс, пояснение)"""
    try:
        ips = [server] if all(c.isdigit() or c == "." for c in server) else resolve_v4(server, dns_server)
    except OSError:
        ips = []
    if not ips:
        return False, None, "DNS не вернул адрес узла"
    last = ""
    for ip in ips[:3]:
        t0 = time.time()
        try:
            socket.create_connection((ip, port), timeout=timeout).close()
            return True, int((time.time() - t0) * 1000), ""
        except OSError as e:
            last = f"{ip}:{port} — {_err_name(e)}"
    return False, None, last


def tunnel_check(proxy: tuple[str, int], targets: list[tuple[str, str]] | None = None) -> dict:
    """Скачиваем ≥32 КБ через узел (он уже выбран в selector «probe»). Возвращает {"state","ms","kb","detail"}:
    ok — данные дошли; cut — рукопожатие прошло, но поток оборвался/застрял (блок на 16–32 КБ); down — узел не работает."""
    last: ProbeResult | None = None
    for host, path in targets or DEFAULT_TEST_TARGETS:
        r = deep_probe(host, via_socks=proxy, path=path, connect_timeout=8, stall_s=5)
        if r.ok:
            return {"state": "ok", "ms": r.ms, "kb": r.kb, "detail": "" if r.method == "tls+32k" else r.detail}
        last = r
        if r.method == "tcp":  # узел не смог даже установить соединение — смысла пробовать другой хост мало, но один повтор делаем
            continue
    assert last is not None
    if last.method == "tls+data" and last.kb >= 1:
        return {"state": "cut", "ms": last.ms, "kb": last.kb, "detail": f"поток оборвался на {last.kb} КБ (блок 16–32 КБ)"}
    return {"state": "down", "ms": None, "kb": last.kb, "detail": last.detail}


# ---- замер скорости узла ----
SPEED_TARGETS = [("speed.cloudflare.com", "/__down?bytes=30000000"), ("proof.ovh.net", "/files/10Mb.dat")]


def speed_check(proxy: tuple[str, int], targets: list[tuple[str, str]] | None = None, seconds: float = 8.0, max_bytes: int = 30_000_000) -> dict:
    """Скорость загрузки через SOCKS5-вход sing-box: до `seconds` секунд или `max_bytes` байт.
    Возвращает {"mbps": float|None, "mb": float, "detail": str}. Мбит/с считаются по телу ответа, без рукопожатия."""
    last = "нет данных"
    for host, path in targets or SPEED_TARGETS:
        try:
            raw = socks5_connect(proxy, host, 443, 6)
        except OSError as e:
            last = f"узел не отвечает ({e if isinstance(e, SocksError) else _err_name(e)})"
            continue
        try:
            try:
                s = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            except (OSError, ssl.SSLError):
                last = "обрыв при рукопожатии TLS"
                continue
            with s:
                s.settimeout(6)
                try:
                    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 NetPanel/speed\r\n"
                               "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = s.recv(16384)
                        if not chunk:
                            raise OSError("пустой ответ")
                        buf += chunk
                        if len(buf) > 65536:
                            raise OSError("слишком длинный заголовок")
                except (OSError, ssl.SSLError) as e:
                    last = f"нет ответа ({e})" if not isinstance(e, socket.timeout) else "сайт не отвечает"
                    continue
                head, _, first = buf.partition(b"\r\n\r\n")
                if b" 200" not in head.split(b"\r\n", 1)[0]:
                    status_line = head.split(b"\r\n", 1)[0].decode("latin1")[:40]
                    last = f"сервер ответил: {status_line}"
                    continue
                t0, got = time.time(), 0
                while got + len(first) < max_bytes and time.time() - t0 < seconds:
                    try:
                        chunk = s.recv(65536)
                    except (OSError, ssl.SSLError):
                        break
                    if not chunk:
                        break
                    got += len(chunk)
                dt = time.time() - t0
                total = got + len(first)
                if total < 65536:
                    last = f"получено только {total // 1024} КБ (обрыв)"
                    continue
                return {"mbps": round(got * 8 / max(dt, 0.05) / 1e6, 1), "mb": round(total / 1e6, 1), "detail": ""}
        finally:
            try:
                raw.close()
            except OSError:
                pass
    return {"mbps": None, "mb": 0.0, "detail": last}

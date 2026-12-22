#!/usr/bin/env python3
"""NetPanel: эхо-сервис потерь и спидтест для клиентов WireGuard (только stdlib, слушает 10.66.0.1).

UDP 51821 — эхо с нумерацией. Клиент шлёт пронумерованные пакеты, сервер на каждый отвечает и сообщает, сколько
разных пакетов сессии он уже получил. Отсюда клиент отдельно считает потери «к дому» (клиент → сервер) и «от дома»
(сервер → клиент), задержку и джиттер.

TCP 51822 — спидтест до мини-ПК через туннель:
  клиент → b"NPS1" + режим (D — скачивание, U — выгрузка) + секунды (1..20) + 2 байта запаса;
  D: сервер шлёт данные ровно столько секунд и закрывает соединение;
  U: клиент шлёт данные и закрывает свою сторону на запись; сервер отвечает 32 байтами:
     всего байт, время (нс), байт к отметке «прогрев» (1 с), время к этой отметке.

Доступ только из подсети WireGuard. Ответ эха меньше запроса, поэтому усиления трафика нет.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import signal
import socket
import struct
import sys
import threading
import time

UDP_PORT = 51821
TCP_PORT = 51822
MAGIC_Q = b"NPQ1"
MAGIC_R = b"NPR1"
MAGIC_S = b"NPS1"
REQ = struct.Struct(">4sIIQ")        # магия, сессия, номер, метка клиента (нс)
REP = struct.Struct(">4sIIQI")       # магия, сессия, номер, метка клиента, сколько разных пакетов получено
UP_REPORT = struct.Struct(">QQQQ")
REQ_MIN = 48                         # короче — игнорируем, ответ (24 байта) всегда заметно меньше запроса
MAX_SEQ = 1_000_000                  # клиент меняет сессию раньше (каждые 500 000 пакетов)
MAX_SESSIONS = 64
SESSION_TTL = 300.0
MAX_CONN = 8
MAX_SECS = 20
WARMUP_NS = 1_000_000_000
IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)  # можно слушать адрес, которого ещё нет (wg0 поднимается позже)
CHUNK = os.urandom(65536)


class Sessions:
    """Таблица сессий эха: (адрес, номер сессии) → битовая карта полученных номеров."""

    def __init__(self, max_sessions: int = MAX_SESSIONS, ttl: float = SESSION_TTL):
        self.max, self.ttl = max_sessions, ttl
        self.items: dict[tuple[str, int], list] = {}  # ключ → [bitmap, count, last_seen]

    def hit(self, ip: str, session: int, seq: int, now: float) -> int | None:
        """Учитывает пакет. Возвращает число разных полученных пакетов сессии (None — пакет отброшен)."""
        if seq >= MAX_SEQ:
            return None
        key = (ip, session)
        s = self.items.get(key)
        if s is None:
            if len(self.items) >= self.max:
                self.purge(now)
                if len(self.items) >= self.max:
                    return None
            s = self.items[key] = [bytearray(MAX_SEQ // 8), 0, now]
        s[2] = now
        byte, bit = divmod(seq, 8)
        if not s[0][byte] >> bit & 1:
            s[0][byte] |= 1 << bit
            s[1] += 1
        return s[1]

    def purge(self, now: float) -> None:
        for k in [k for k, v in self.items.items() if now - v[2] > self.ttl]:
            del self.items[k]


def make_reply(data: bytes, ip: str, sessions: Sessions, now: float) -> bytes | None:
    if len(data) < REQ_MIN:
        return None
    magic, session, seq, ts = REQ.unpack_from(data)
    if magic != MAGIC_Q:
        return None
    cnt = sessions.hit(ip, session, seq, now)
    if cnt is None:
        return None
    return REP.pack(MAGIC_R, session, seq, ts, cnt)


class ProbeServer:
    def __init__(self, bind: str = "10.66.0.1", udp_port: int = UDP_PORT, tcp_port: int = TCP_PORT,
                 allow: list[str] | None = None):
        self.bind = bind
        self.allow = [ipaddress.ip_network(a) for a in (allow or ["10.66.0.0/24"])]
        self.sessions = Sessions()
        self._stop = threading.Event()
        self._conns = 0
        self._lock = threading.Lock()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        for s in (self.udp, self.tcp):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)
            except OSError:
                pass
        self.udp.bind((bind, udp_port))
        self.tcp.bind((bind, tcp_port))
        self.tcp.listen(16)
        self.udp.settimeout(0.5)
        self.tcp.settimeout(0.5)
        self.udp_port = self.udp.getsockname()[1]
        self.tcp_port = self.tcp.getsockname()[1]
        self.threads: list[threading.Thread] = []

    def allowed(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.allow)

    def start(self) -> None:
        for fn in (self._udp_loop, self._tcp_loop):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self.threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self.threads:
            t.join(2)
        self.udp.close()
        self.tcp.close()

    # --- UDP-эхо ---
    def _udp_loop(self) -> None:
        last_purge = time.monotonic()
        while not self._stop.is_set():
            try:
                data, (ip, port) = self.udp.recvfrom(2048)
            except socket.timeout:
                data = None
            except OSError:
                return
            now = time.monotonic()
            if now - last_purge > 30:
                self.sessions.purge(now)
                last_purge = now
            if data is None or not self.allowed(ip):
                continue
            rep = make_reply(data, ip, self.sessions, now)
            if rep:
                try:
                    self.udp.sendto(rep, (ip, port))
                except OSError:
                    pass

    # --- TCP-спидтест ---
    def _tcp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, (ip, _) = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.allowed(ip):
                conn.close()
                continue
            with self._lock:
                busy = self._conns >= MAX_CONN
                if not busy:
                    self._conns += 1
            if busy:
                conn.close()
                continue
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            head = b""
            while len(head) < 8:
                part = conn.recv(8 - len(head))
                if not part:
                    return
                head += part
            if head[:4] != MAGIC_S or head[4:5] not in (b"D", b"U") or not 1 <= head[5] <= MAX_SECS:
                return
            secs = head[5]
            if head[4:5] == b"D":
                self._download(conn, secs)
            else:
                self._upload(conn, secs)
        except OSError:
            pass
        finally:
            conn.close()
            with self._lock:
                self._conns -= 1

    def _download(self, conn: socket.socket, secs: int) -> None:
        end = time.monotonic() + secs
        while time.monotonic() < end and not self._stop.is_set():
            conn.sendall(CHUNK)
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _upload(self, conn: socket.socket, secs: int) -> None:
        conn.settimeout(secs + 5)
        total = warm_b = warm_t = 0
        t0 = last = 0
        deadline = time.monotonic() + secs + 5
        while time.monotonic() < deadline:
            data = conn.recv(262144)
            if not data:
                break
            now = time.monotonic_ns()
            if not t0:
                t0 = now
            total += len(data)
            last = now
            if not warm_t and now - t0 >= WARMUP_NS:
                warm_b, warm_t = total, now - t0
        conn.sendall(UP_REPORT.pack(total, (last - t0) if t0 else 0, warm_b, warm_t))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bind", default="10.66.0.1")
    ap.add_argument("--udp-port", type=int, default=UDP_PORT)
    ap.add_argument("--tcp-port", type=int, default=TCP_PORT)
    ap.add_argument("--allow", action="append", help="разрешённая подсеть клиентов (по умолчанию 10.66.0.0/24)")
    a = ap.parse_args(argv)
    srv = ProbeServer(a.bind, a.udp_port, a.tcp_port, a.allow)
    srv.start()
    print(f"wg-probe: UDP {a.bind}:{srv.udp_port}, TCP {a.bind}:{srv.tcp_port}", flush=True)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

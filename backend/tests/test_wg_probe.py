import importlib.util
import socket
import struct
import time
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("wg_probe", Path(__file__).parents[2] / "deploy" / "wg-probe.py")
wp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wp)


def req(session=1, seq=0, ts=123, size=64):
    return (wp.REQ.pack(wp.MAGIC_Q, session, seq, ts)).ljust(size, b"\0")


@pytest.fixture()
def srv():
    s = wp.ProbeServer("127.0.0.1", 0, 0, ["127.0.0.0/8"])
    s.start()
    yield s
    s.stop()


def is_closed(c):
    """Сервер закрыл соединение: пустое чтение или RST (если мы успели отправить непрочитанные данные)."""
    try:
        return c.recv(10) == b""
    except ConnectionResetError:
        return True


def udp_ask(srv, data, timeout=0.5):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(timeout)
    try:
        c.sendto(data, ("127.0.0.1", srv.udp_port))
        return c.recvfrom(2048)[0]
    except socket.timeout:
        return None
    finally:
        c.close()


def test_reply_counts_distinct_packets_and_echoes_timestamp():
    sess = wp.Sessions()
    r = wp.make_reply(req(7, 0, 999), "10.66.0.2", sess, 1.0)
    assert wp.REP.unpack(r) == (wp.MAGIC_R, 7, 0, 999, 1)
    assert wp.REP.unpack(wp.make_reply(req(7, 5), "10.66.0.2", sess, 1.1))[4] == 2   # 1-4 потеряны
    assert wp.REP.unpack(wp.make_reply(req(7, 5), "10.66.0.2", sess, 1.2))[4] == 2   # повтор не считается
    assert wp.REP.unpack(wp.make_reply(req(7, 3), "10.66.0.2", sess, 1.3))[4] == 3   # запоздавший
    assert wp.REP.unpack(wp.make_reply(req(8, 0), "10.66.0.2", sess, 1.3))[4] == 1   # другая сессия — свой счётчик
    assert wp.REP.unpack(wp.make_reply(req(7, 0), "10.66.0.3", sess, 1.3))[4] == 1   # другой клиент — свой счётчик


def test_reply_is_smaller_than_request_and_junk_is_ignored():
    sess = wp.Sessions()
    r = wp.make_reply(req(1, 0, size=64), "10.66.0.2", sess, 1.0)
    assert len(r) < 48
    assert wp.make_reply(req(1, 0, size=47), "10.66.0.2", sess, 1.0) is None   # короткий запрос: усиления не даём
    assert wp.make_reply(b"XXXX" + req()[4:], "10.66.0.2", sess, 1.0) is None  # чужая магия
    assert wp.make_reply(req(1, wp.MAX_SEQ), "10.66.0.2", sess, 1.0) is None   # номер за пределом карты


def test_sessions_are_capped_and_expire():
    sess = wp.Sessions(max_sessions=2, ttl=10)
    assert sess.hit("a", 1, 0, 0) == 1
    assert sess.hit("a", 2, 0, 1) == 1
    assert sess.hit("a", 3, 0, 2) is None          # таблица полна
    assert sess.hit("a", 3, 0, 20) == 1            # старые сессии протухли и освободили место
    assert len(sess.items) <= 2


def test_udp_end_to_end(srv):
    r = udp_ask(srv, req(5, 0, 42))
    assert wp.REP.unpack(r) == (wp.MAGIC_R, 5, 0, 42, 1)
    assert udp_ask(srv, b"hello" * 20) is None


def test_udp_from_foreign_network_is_ignored():
    s = wp.ProbeServer("127.0.0.1", 0, 0, ["10.66.0.0/24"])
    s.start()
    try:
        assert udp_ask(s, req()) is None
        c = socket.create_connection(("127.0.0.1", s.tcp_port), timeout=2)
        c.sendall(wp.MAGIC_S + b"D\x01\0\0")
        assert is_closed(c)                        # соединение сразу закрыто
        c.close()
    finally:
        s.stop()


def test_tcp_download_streams_for_requested_time(srv):
    c = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=5)
    c.sendall(wp.MAGIC_S + b"D\x01\0\0")
    t0 = time.monotonic()
    got = 0
    while True:
        d = c.recv(65536)
        if not d:
            break
        got += len(d)
    dt = time.monotonic() - t0
    c.close()
    assert 0.8 < dt < 3 and got > 1_000_000


def test_tcp_upload_reports_bytes_and_time(srv):
    c = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=10)
    c.sendall(wp.MAGIC_S + b"U\x02\0\0")
    end = time.monotonic() + 1.5
    sent = 0
    while time.monotonic() < end:
        c.sendall(wp.CHUNK)
        sent += len(wp.CHUNK)
    c.shutdown(socket.SHUT_WR)
    rep = b""
    while len(rep) < 32:
        d = c.recv(32 - len(rep))
        if not d:
            break
        rep += d
    c.close()
    total, ns, warm_b, warm_t = wp.UP_REPORT.unpack(rep)
    assert total == sent
    assert 1.2e9 < ns < 3e9
    assert 0 < warm_b < total and warm_t >= wp.WARMUP_NS     # отметка «прогрев» зафиксирована


def test_tcp_rejects_bad_header_and_limits_connections(srv):
    for head in (b"XXXX" + b"D\x01\0\0", wp.MAGIC_S + b"X\x01\0\0", wp.MAGIC_S + b"D\x00\0\0", wp.MAGIC_S + b"D\x63\0\0"):
        c = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=3)
        c.sendall(head)
        assert is_closed(c)
        c.close()
    conns = []
    for _ in range(wp.MAX_CONN):
        c = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=3)
        c.sendall(wp.MAGIC_S + b"D\x05\0\0")
        conns.append(c)
    time.sleep(0.3)
    extra = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=3)
    extra.sendall(wp.MAGIC_S + b"D\x01\0\0")
    assert is_closed(extra)                    # девятое соединение отклонено
    extra.close()
    for c in conns:
        c.close()


def test_can_bind_address_that_does_not_exist_yet():
    # IP_FREEBIND: сервис стартует до того, как поднят wg0 с адресом 10.66.0.1
    s = wp.ProbeServer("10.66.0.1", 0, 0)
    assert s.udp_port > 0
    s.udp.close()
    s.tcp.close()

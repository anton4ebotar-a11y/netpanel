import importlib.util
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("voice_loss", Path(__file__).parents[2] / "deploy" / "voice-loss.py")
vl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vl)


def rtp(seq, ssrc=0xAABBCCDD, pt=120, marker=False):
    return bytes([0x80, (0x80 if marker else 0) | pt]) + struct.pack("!HII", seq & 0xFFFF, seq * 960, ssrc) + b"\x01" * 40


def ip_udp(payload, src="10.0.0.1", dst="10.0.0.2", sport=50001, dport=50002):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + udp


def test_parse_udp_and_rtp():
    u = vl.parse_udp(ip_udp(rtp(7)))
    assert u[:4] == ("10.0.0.1", "10.0.0.2", 50001, 50002)
    assert vl.parse_rtp(u[4]) == (0xAABBCCDD, 7, 120)
    assert vl.parse_rtp(rtp(7, marker=True))[2] == 120   # бит marker не мешает
    assert vl.parse_rtp(bytes([0x80, 200]) + b"\0" * 30) is None  # RTCP Sender Report
    assert vl.parse_rtp(b"\x00\x01\x00\x00" * 8) is None          # STUN/мусор: версия не 2
    assert vl.parse_udp(b"\x45" + b"\0" * 8) is None
    tcp = bytearray(ip_udp(b"x" * 20))
    tcp[9] = 6
    assert vl.parse_udp(bytes(tcp)) is None


def test_stream_counts_losses_reorder_wrap_and_reset():
    s = vl.Stream()
    for q in (1, 2, 3, 6, 7, 5, 8):  # пропущено 4 и 5, но 5 пришёл позже → считаем 2 потери и 1 «поздний»
        s.add(q)
    assert (s.n, s.lost, s.reorder) == (7, 2, 1)
    w = vl.Stream()
    for q in (65534, 65535, 0, 1, 3):  # переход через 65535 и один пропуск
        w.add(q)
    assert w.lost == 1 and w.reorder == 0
    r = vl.Stream()
    for q in (10, 11, 5000, 5001):  # большой скачок = перезапуск потока, а не 4988 потерь
        r.add(q)
    assert r.lost == 0
    d = vl.Stream()
    for q in (1, 1, 2):
        d.add(q)
    assert d.reorder == 1 and d.lost == 0


def _feed(stats, spot, seqs, ssrc=1):
    for q in seqs:
        stats[(spot, ssrc)].add(q)


def test_report_and_verdict_directions():
    from collections import defaultdict
    # входящие потери в интернете: на WAN-входе дыры, роутер отдаёт всё, что получил
    st = defaultdict(vl.Stream)
    full = list(range(1, 301))
    got = [q for q in full if q % 10 != 0]  # 10% потерь до роутера
    _feed(st, "lan_in", full); _feed(st, "wan_out", full); _feed(st, "wan_in", got); _feed(st, "lan_out", got)
    text = "\n".join(vl.report(st, 50) + vl.verdict(st, 50))
    assert "пропусков seq 29 (9.7%)" in text and "ПРОБЛЕМА ВХОДЯЩЕГО" in text
    assert "потеряно на роутере 0" in text
    # потери на роутере вверх: от ПК 300, ушло 270
    st = defaultdict(vl.Stream)
    _feed(st, "lan_in", full); _feed(st, "wan_out", got); _feed(st, "wan_in", full); _feed(st, "lan_out", full)
    out = vl.report(st, 50)
    assert any("потеряно на роутере 30" in ln for ln in out if "вверх" in ln)
    v = "\n".join(vl.verdict(st, 50))
    assert "вверх 30" in v and "смотрите zapret" in v and "ПРОБЛЕМА ВХОДЯЩЕГО" not in v
    # тихо: мало пакетов → подсказка говорить
    st = defaultdict(vl.Stream)
    _feed(st, "lan_in", range(1, 10))
    assert "говорите" in vl.verdict(st, 50)[0]
    assert vl.report(st, 50) == []


def test_capture_smoke_on_loopback():
    """Живой захват: отправляем RTP на loopback и убеждаемся, что скрипт видит поток (нужен root и AF_PACKET)."""
    try:
        probe = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        probe.close()
    except (OSError, PermissionError):
        pytest.skip("нет AF_PACKET")
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    port = rx.getsockname()[1]

    def send():
        time.sleep(0.5)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for q in range(1, 201):
            if q % 20:  # каждый 20-й пакет «потерян» при отправке
                tx.sendto(rtp(q), ("127.0.0.1", port))
            time.sleep(0.002)
    t = threading.Thread(target=send)
    t.start()
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = vl.main(["--seconds", "2", "--lan", "lo", "--wan", "lo", "--min", "20"])
    t.join()
    out = buf.getvalue()
    assert rc == 0 and "SSRC aabbccdd" in out
    assert "пропусков seq" in out

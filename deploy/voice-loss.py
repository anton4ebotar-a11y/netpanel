#!/usr/bin/env python3
"""Где теряются пакеты голоса (Discord и другие RTP по UDP): в какую сторону и на каком участке.

Запуск на роутере (во время разговора, нужно говорить и слушать собеседника):
    sudo python3 /opt/netpanel/current/deploy/voice-loss.py [--seconds 30] [--lan enp2s0] [--wan ppp0]

Роутер видит пакет дважды — на LAN- и на WAN-интерфейсе. У RTP есть порядковый номер (seq), поэтому по пропускам в нём считаем потери:
  вверх (вы → сервер):  LAN-вход (от ПК)  →  WAN-выход (ушло к провайдеру)
        расхождение = потеряно на самом роутере (zapret, nftables, ppp);  дальше провайдера роутер не видит.
  вниз  (сервер → вы):  WAN-вход (пришло от провайдера)  →  LAN-выход (отдано ПК)
        пропуски seq на WAN-входе = потеряно по дороге от сервера до роутера (интернет, провайдер, DPI);
        расхождение WAN-вход → LAN-выход = потеряно на роутере.
Только стандартная библиотека. Ничего не меняет в сети, только слушает.
"""
import argparse
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict

ETH_P_IP = 0x0800
PACKET_OUTGOING = 4


def parse_udp(buf: bytes):
    """IPv4-пакет → (src, dst, sport, dport, payload) или None, если это не UDP."""
    if len(buf) < 28 or buf[0] >> 4 != 4 or buf[9] != 17:
        return None
    ihl = (buf[0] & 15) * 4
    if len(buf) < ihl + 8:
        return None
    sport, dport, ulen = struct.unpack("!HHH", buf[ihl:ihl + 6])
    if ulen < 8:
        return None
    return socket.inet_ntoa(buf[12:16]), socket.inet_ntoa(buf[16:20]), sport, dport, buf[ihl + 8:ihl + ulen]


def parse_rtp(payload: bytes):
    """RTP (RFC 3550): версия 2, не RTCP (PT 192–223). Возвращает (ssrc, seq, pt) или None."""
    if len(payload) < 14 or payload[0] >> 6 != 2:
        return None
    pt = payload[1] & 0x7F
    if 64 <= pt <= 95:  # RTCP (SR/RR/SDES…) после маскирования маркера выглядит как 72–79
        return None
    seq = struct.unpack("!H", payload[2:4])[0]
    ssrc = struct.unpack("!I", payload[8:12])[0]
    return ssrc, seq, pt


class Stream:
    """Счётчик пакетов и пропусков по seq для одного потока в одной точке."""
    __slots__ = ("n", "lost", "reorder", "last")

    def __init__(self):
        self.n = self.lost = self.reorder = 0
        self.last = None

    def add(self, seq: int):
        self.n += 1
        if self.last is not None:
            d = (seq - self.last) & 0xFFFF
            if d == 0 or d > 0x8000:      # повтор или пришёл позже более нового
                self.reorder += 1
                return
            if d > 1:
                self.lost += d - 1 if d < 1000 else 0   # большой скачок — перезапуск потока, не потеря
        self.last = seq


def classify(point: str, outgoing: bool):
    """(участок, направление): up/down и в какой точке сняли."""
    if point == "lan":
        return ("lan_in", "up") if not outgoing else ("lan_out", "down")
    return ("wan_out", "up") if outgoing else ("wan_in", "down")


def pct(lost: int, n: int) -> str:
    return f"{100.0 * lost / (lost + n):.1f}%" if lost + n else "—"


def report(stats: dict, minimum: int) -> list[str]:
    """stats[(spot, ssrc)] = Stream. Строки отчёта по каждому потоку, где достаточно пакетов."""
    ssrcs = sorted({s for (_, s) in stats})
    lines = []
    for ssrc in ssrcs:
        g = lambda spot: stats.get((spot, ssrc)) or Stream()  # noqa: E731
        li, wo, wi, lo = g("lan_in"), g("wan_out"), g("wan_in"), g("lan_out")
        if max(li.n, wo.n, wi.n, lo.n) < minimum:
            continue
        if li.n or wo.n:
            miss = max(0, li.n - wo.n)
            lines.append(f"  вверх  (вы → сервер) SSRC {ssrc:08x}: от ПК {li.n}, ушло к провайдеру {wo.n}"
                         f" → потеряно на роутере {miss} ({pct(miss, wo.n)}); пропусков seq на выходе {wo.lost}")
        if wi.n or lo.n:
            miss = max(0, wi.n - lo.n)
            lines.append(f"  вниз   (сервер → вы) SSRC {ssrc:08x}: пришло от провайдера {wi.n}, пропусков seq {wi.lost} ({pct(wi.lost, wi.n)}),"
                         f" отдано ПК {lo.n} → потеряно на роутере {miss}; порядок нарушен {wi.reorder}")
    return lines


def verdict(stats: dict, minimum: int) -> list[str]:
    up_router = sum(max(0, stats.get(("lan_in", s), Stream()).n - stats.get(("wan_out", s), Stream()).n) for s in {k[1] for k in stats})
    down_net = sum(v.lost for k, v in stats.items() if k[0] == "wan_in")
    down_net_n = sum(v.n for k, v in stats.items() if k[0] == "wan_in")
    down_router = sum(max(0, stats.get(("wan_in", s), Stream()).n - stats.get(("lan_out", s), Stream()).n) for s in {k[1] for k in stats})
    out = []
    if down_net_n < minimum and not any(k[0] == "lan_in" and v.n >= minimum for k, v in stats.items()):
        return ["Голосовых пакетов не видно: говорите и слушайте собеседника во время замера (RTP идёт только пока кто-то говорит)."]
    out.append("Вывод:")
    out.append(f"  • входящие потери в интернете (до роутера): {down_net} пакетов" + (" — ПРОБЛЕМА ВХОДЯЩЕГО направления" if down_net_n and down_net / (down_net + down_net_n) > 0.02 else " — норма"))
    out.append(f"  • потери на самом роутере: вверх {up_router}, вниз {down_router}" + (" — смотрите zapret/nftables" if up_router + down_router > 5 else " — норма"))
    out.append("  • исходящие потери ЗА роутером (ваш голос → сервер) отсюда не видны: в этой точке пакет уже ушёл. Если здесь всё чисто, а вас плохо слышат — потеря на пути к серверу;")
    out.append("    проверить можно iperf3 -u с VPS в обе стороны (см. подсказку в панели) или по статистике голоса в самом клиенте.")
    return out


def default_ifaces():
    wan = lan = None
    try:
        r = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout.split()
        wan = r[r.index("dev") + 1] if "dev" in r else None
        a = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True).stdout
        for ln in a.splitlines():
            p = ln.split()
            if p[3].startswith("192.168.50.1/"):
                lan = p[1]
    except OSError:
        pass
    return lan, wan


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--lan")
    ap.add_argument("--wan")
    ap.add_argument("--min", type=int, default=50, help="минимум пакетов потока для отчёта")
    a = ap.parse_args(argv)
    lan, wan = default_ifaces()
    lan, wan = a.lan or lan, a.wan or wan
    if not lan or not wan:
        print("Не удалось определить интерфейсы: укажите --lan и --wan", file=sys.stderr)
        return 2
    socks = {}
    for point, iface in (("lan", lan), ("wan", wan)):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
            s.bind((iface, ETH_P_IP))
            s.setblocking(False)
            socks[s] = point
        except OSError as e:
            print(f"Не открыть {iface}: {e} (нужен root: sudo)", file=sys.stderr)
            return 2
    print(f"Слушаю {lan} (LAN) и {wan} (WAN) {a.seconds} с. Говорите и слушайте собеседника…")
    stats: dict[tuple[str, int], Stream] = defaultdict(Stream)
    import select
    end = time.time() + a.seconds
    while time.time() < end:
        r, _, _ = select.select(list(socks), [], [], 0.5)
        for s in r:
            for _ in range(200):
                try:
                    data, addr = s.recvfrom(2048)
                except BlockingIOError:
                    break
                u = parse_udp(data)
                rtp = parse_rtp(u[4]) if u else None
                if not rtp:
                    continue
                spot, _ = classify(socks[s], addr[2] == PACKET_OUTGOING)
                stats[(spot, rtp[0])].add(rtp[1])
    lines = report(stats, a.min)
    print("\n".join(lines) if lines else "Потоков RTP с достаточным числом пакетов не найдено.")
    print("\n".join(verdict(stats, a.min)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

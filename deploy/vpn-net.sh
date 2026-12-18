#!/bin/sh
# Сетевая часть VPN: nft-набор IP VPN-доменов (его наполняет dnsmasq) и перехват этого трафика в sing-box (TPROXY).
#   base — набор и политика маршрутизации (при загрузке);  on — включить перехват;  off — выключить (трафик пойдёт напрямую)
MARK=0x233; TBL=233; PORT=7895; TGFLAG=/var/lib/netpanel/tg-vpn.flag
# Официальные IPv4-подсети Telegram (core.telegram.org/resources/cidr.txt). Приложение ходит на них по IP, без DNS и SNI.
TG='91.105.192.0/23, 91.108.4.0/22, 91.108.8.0/22, 91.108.12.0/22, 91.108.16.0/22, 91.108.20.0/22, 91.108.56.0/22, 149.154.160.0/20, 185.76.151.0/24'
case "${1:-}" in
  base)
    nft add table inet netpanel_vpn
    nft add set inet netpanel_vpn vpn4 '{ type ipv4_addr; flags timeout; timeout 4h; size 65536; }'
    nft add set inet netpanel_vpn tg4 '{ type ipv4_addr; flags interval; auto-merge; }'
    nft flush set inet netpanel_vpn tg4
    # подсети Telegram перехватываем, только когда включено «Telegram через VPN» (иначе их обрабатывает tg-ws-proxy или zapret)
    [ -f "$TGFLAG" ] && nft add element inet netpanel_vpn tg4 "{ $TG }"
    ip rule show | grep -q "fwmark $MARK" || ip rule add fwmark $MARK lookup $TBL
    ip route replace local 0.0.0.0/0 dev lo table $TBL
    ;;
  on)
    "$0" base
    nft delete chain inet netpanel_vpn pre 2>/dev/null || true
    nft -f - <<EOT
add chain inet netpanel_vpn pre { type filter hook prerouting priority mangle; policy accept; }
add rule inet netpanel_vpn pre iifname != "lo" ip daddr @vpn4 meta l4proto { tcp, udp } meta mark set $MARK tproxy ip to :$PORT accept
add rule inet netpanel_vpn pre iifname != "lo" ip daddr @tg4 meta l4proto { tcp, udp } meta mark set $MARK tproxy ip to :$PORT accept
EOT
    ;;
  off)
    nft delete chain inet netpanel_vpn pre 2>/dev/null || true
    ;;
  tg)
    case "${2:-}" in
      on)  touch "$TGFLAG"; nft flush set inet netpanel_vpn tg4 2>/dev/null; nft add element inet netpanel_vpn tg4 "{ $TG }" ;;
      off) rm -f "$TGFLAG"; nft flush set inet netpanel_vpn tg4 2>/dev/null || true ;;
      *) echo "usage: $0 tg on|off"; exit 2 ;;
    esac
    ;;
  *) echo "usage: $0 base|on|off|tg on|tg off"; exit 2 ;;
esac

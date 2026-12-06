#!/bin/sh
# Сетевая часть VPN: nft-набор IP VPN-доменов (его наполняет dnsmasq) и перехват этого трафика в sing-box (TPROXY).
#   base — набор и политика маршрутизации (при загрузке);  on — включить перехват;  off — выключить (трафик пойдёт напрямую)
MARK=0x233; TBL=233; PORT=7895
case "${1:-}" in
  base)
    nft add table inet netpanel_vpn
    nft add set inet netpanel_vpn vpn4 '{ type ipv4_addr; flags timeout; timeout 4h; size 65536; }'
    ip rule show | grep -q "fwmark $MARK" || ip rule add fwmark $MARK lookup $TBL
    ip route replace local 0.0.0.0/0 dev lo table $TBL
    ;;
  on)
    "$0" base
    nft delete chain inet netpanel_vpn pre 2>/dev/null || true
    nft -f - <<EOT
add chain inet netpanel_vpn pre { type filter hook prerouting priority mangle; policy accept; }
add rule inet netpanel_vpn pre iifname != "lo" ip daddr @vpn4 meta l4proto { tcp, udp } meta mark set $MARK tproxy ip to :$PORT accept
EOT
    ;;
  off)
    nft delete chain inet netpanel_vpn pre 2>/dev/null || true
    ;;
  *) echo "usage: $0 base|on|off"; exit 2 ;;
esac

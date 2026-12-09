#!/bin/sh
# Запуск/остановка/перечитывание WireGuard-сервера. Работает от root (из systemd). Конфиг — только в формате `wg setconf`:
# Address, MTU и маршруты задаёт этот скрипт, поэтому панель (обычный пользователь) не может подсунуть PostUp и запустить команду от root.
set -eu
CONF=/var/lib/netpanel/wg/wg0.conf
IF=wg0
SUBNET=10.66.0.0/24
ADDR=10.66.0.1/24
MTU=1380
WAN=ppp0
[ -f /etc/netpanel-wg.env ] && . /etc/netpanel-wg.env
LIB=/usr/local/lib/netpanel

check() {
  [ -f "$CONF" ] && [ ! -L "$CONF" ] || { echo "нет конфига $CONF (включите удалённый доступ в панели)"; exit 1; }
  [ "$(stat -c %U "$CONF")" = netpanel ] || { echo "$CONF должен принадлежать netpanel"; exit 1; }
  PORT=$(sed -n 's/^ListenPort *= *\([0-9]\{1,5\}\) *$/\1/p' "$CONF" | head -n1)
  [ -n "$PORT" ] || { echo "в конфиге нет ListenPort"; exit 1; }
}
nat() {
  nft delete table ip netpanel_wg_nat 2>/dev/null || true
  nft -f - <<EOT
table ip netpanel_wg_nat {
  chain post { type nat hook postrouting priority srcnat; policy accept;
    ip saddr $SUBNET oifname "$WAN" masquerade
  }
}
EOT
}
case "${1:-}" in
  up)
    check
    ip link show "$IF" >/dev/null 2>&1 || ip link add "$IF" type wireguard
    wg setconf "$IF" "$CONF"
    ip addr replace "$ADDR" dev "$IF"
    ip link set "$IF" mtu "$MTU" up
    nat
    python3 "$LIB/wg-fw.py" apply "$PORT" "$WAN"
    ;;
  reload)
    check
    wg syncconf "$IF" "$CONF"
    python3 "$LIB/wg-fw.py" apply "$PORT" "$WAN"
    ;;
  down)
    python3 "$LIB/wg-fw.py" clear || true
    nft delete table ip netpanel_wg_nat 2>/dev/null || true
    ip link del "$IF" 2>/dev/null || true
    ;;
  *) echo "usage: $0 up|reload|down"; exit 2 ;;
esac

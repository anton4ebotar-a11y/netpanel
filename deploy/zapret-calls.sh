#!/bin/sh
# Переключение стратегии для звонков (UDP/STUN) в конфиге zapret2 и перезапуск службы. Вызывается панелью через sudo.
#   zapret-calls.sh off|c1..c19
# Если после смены nfqws2 не запустился — возвращается прежний конфиг.
set -eu
[ "$(id -u)" = 0 ] || { echo "нужен root"; exit 1; }
case "${1:-}" in off|c[1-9]|c1[0-9]) ;; *) echo "usage: $0 off|c1..c19"; exit 2 ;; esac
Z=/opt/zapret2; REL=/opt/netpanel/current; PY=/opt/netpanel/venv/bin/python
[ -x "$PY" ] || PY=python3
[ -f "$Z/config" ] || { echo "zapret2 не установлен"; exit 1; }
WAN=$(sed -n 's/^IFACE_WAN=//p' "$Z/config" | tail -n1); WAN=${WAN:-ppp0}
(cd "$REL/backend" && ZAPRET_CALLS="$1" "$PY" -m app.zapret2 render-config "$Z" "$WAN" > "$Z/config.new")
cp -p "$Z/config" "$Z/config.bak"
mv "$Z/config.new" "$Z/config"
systemctl restart zapret2.service || true
sleep 2
if pgrep -x nfqws2 >/dev/null; then
  rm -f "$Z/config.bak"; echo "звонки: $1"
else
  echo "!! nfqws2 не запустился с этой стратегией — возвращаю прежний конфиг"
  mv "$Z/config.bak" "$Z/config"; systemctl restart zapret2.service || true
  exit 1
fi

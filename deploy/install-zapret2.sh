#!/bin/sh
# Установка zapret2 (из vendor/ в релизе) и настройка под NetPanel. Идемпотентно. Запуск: sudo sh install-zapret2.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REL=$(dirname "$HERE")
Z=/opt/zapret2
WAN=${WAN_IFACE:-ppp0}
PY=/opt/netpanel/venv/bin/python
[ -x "$PY" ] || PY=python3

echo "== Зависимости"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq make gcc unzip zlib1g-dev libcap-dev libnetfilter-queue-dev libmnl-dev libsystemd-dev libluajit-5.1-dev nftables >/dev/null

echo "== Исходники zapret2"
if [ ! -f "$Z/Makefile" ] && [ ! -d "$Z/nfq2" ]; then
  T=$(mktemp -d)
  unzip -q "$REL/vendor/zapret2-master.zip" -d "$T"
  SRC=$(find "$T" -maxdepth 2 -type d -name nfq2 -exec dirname {} \; | head -n1)
  [ -n "$SRC" ] || { echo "!! в архиве не найден nfq2"; exit 1; }
  mkdir -p "$Z"; cp -a "$SRC"/. "$Z"/; rm -rf "$T"
fi

echo "== Сборка nfqws2"
make -C "$Z" systemd >/dev/null
[ -x "$Z/binaries/my/nfqws2" ] || { echo "!! nfqws2 не собрался"; exit 1; }

echo "== Конфиг и списки"
mkdir -p "$Z/ipset"
CONF_DEFAULT="$Z/config.default"
[ -f "$CONF_DEFAULT" ] || { echo "!! нет $CONF_DEFAULT"; exit 1; }
(cd "$REL/backend" && "$PY" -m app.zapret2 render-config "$Z" "$WAN" > "$Z/config.new")
mv "$Z/config.new" "$Z/config"
(cd "$REL/backend" && "$PY" -m app.zapret2 init-lists "$Z")
if getent group netpanel >/dev/null; then chgrp -R netpanel "$Z/ipset"; chmod 775 "$Z/ipset"; fi
chmod 644 "$Z"/ipset/*.txt
# каталог должен проходить для пользователя nobody (nfqws2 сбрасывает права)
chmod 755 "$Z"

echo "== Служба"
install -m 644 "$HERE/zapret2.service" /etc/systemd/system/zapret2.service
systemctl daemon-reload
sh "$HERE/setup-services.sh"
systemctl enable zapret2.service >/dev/null 2>&1
systemctl restart zapret2.service
sleep 2
if pgrep -x nfqws2 >/dev/null; then
  echo "Готово: zapret2 работает. Управление: netctl zapret on|off, либо переключатель в панели."
else
  echo "!! nfqws2 не запущен. Журнал:"; journalctl -u zapret2.service -n 30 --no-pager; exit 1
fi

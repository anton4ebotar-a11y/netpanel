#!/bin/sh
# Эхо-сервис потерь и спидтест для Android-клиента WireGuard. Идемпотентно. Запуск: sudo sh /opt/netpanel/current/deploy/install-wg-probe.sh
# Слушает только 10.66.0.1 (UDP 51821 и TCP 51822) и принимает запросы только из подсети 10.66.0.0/24.
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null || { echo "Нет python3"; exit 1; }
mkdir -p /usr/local/lib/netpanel
install -m 644 "$HERE/wg-probe.py" /usr/local/lib/netpanel/wg-probe.py
install -m 644 "$HERE/netpanel-probe.service" /etc/systemd/system/netpanel-probe.service
systemctl daemon-reload
systemctl enable netpanel-probe.service >/dev/null 2>&1 || true
systemctl restart netpanel-probe.service
sleep 1
if systemctl is-active --quiet netpanel-probe.service; then
  echo "Готово: эхо-сервис UDP 51821 и спидтест TCP 51822 на 10.66.0.1 работают."
else
  echo "!! Сервис не запустился:"; journalctl -u netpanel-probe.service -n 15 --no-pager; exit 1
fi
echo "Если WireGuard-сервер выключен, сервис всё равно ждёт: заработает, как только поднимется wg0."

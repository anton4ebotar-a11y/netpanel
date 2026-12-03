#!/bin/sh
# Включает журнал запросов dnsmasq для раздела «DNS» в панели. Запуск (один раз): sudo sh enable-dns-log.sh
# Внимание: dnsmasq перезапускается — DNS пропадает примерно на секунду.
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
LOG=/var/log/dnsmasq.log
CONF=/etc/dnsmasq.d/netpanel-log.conf
command -v dnsmasq >/dev/null 2>&1 || { echo "dnsmasq не установлен"; exit 1; }
getent group netpanel >/dev/null || { echo "Нет группы netpanel — сначала установите панель (install.sh)"; exit 1; }

touch "$LOG"
chown dnsmasq:netpanel "$LOG"
chmod 640 "$LOG"

cat > "$CONF" <<EOT
log-queries=extra
log-facility=$LOG
log-async=25
EOT

cat > /etc/logrotate.d/netpanel-dnsmasq <<EOT
$LOG {
    size 20M
    rotate 2
    compress
    missingok
    notifempty
    create 640 dnsmasq netpanel
    postrotate
        systemctl kill -s USR2 dnsmasq.service >/dev/null 2>&1 || true
    endscript
}
EOT

if ! dnsmasq --test >/dev/null 2>&1; then
  echo "Конфиг dnsmasq не прошёл проверку — откатываю изменения"
  dnsmasq --test || true
  rm -f "$CONF"
  exit 1
fi
systemctl restart dnsmasq
echo "Готово: журнал запросов пишется в $LOG, панель покажет его в разделе DNS."

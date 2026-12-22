#!/bin/sh
# Установка WireGuard-сервера для удалённого доступа. Идемпотентно. Запуск: sudo sh install-wg-server.sh
# Если выход в интернет не через ppp0:  sudo WAN_IFACE=имя sh install-wg-server.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
WAN=${WAN_IFACE:-ppp0}
getent group netpanel >/dev/null || { echo "Нет группы netpanel — сначала установите панель"; exit 1; }
command -v dnsmasq >/dev/null || { echo "dnsmasq не установлен"; exit 1; }
id netpanel >/dev/null 2>&1 || { echo "Нет пользователя netpanel"; exit 1; }

echo "== Пакеты"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools python3 >/dev/null
modprobe wireguard 2>/dev/null || true
ip link add wgtest type wireguard 2>/dev/null && ip link del wgtest || { echo "!! В ядре нет WireGuard (модуль wireguard не загружается)"; exit 1; }

echo "== Адрес в интернете"
IP=$(ip -4 -o addr show "$WAN" 2>/dev/null | sed -n 's/.* inet \([0-9.]*\).*/\1/p' | head -n1)
case "$IP" in
  "") echo "!! На $WAN нет адреса (поднято ли подключение?). Продолжаю, но проверьте позже." ;;
  10.*|192.168.*|172.1[6-9].*|172.2?.*|172.3[01].*|100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*)
     echo "!! Ваш адрес $IP — серый (NAT провайдера). Подключиться снаружи не получится."
     echo "   Нужен белый IP у провайдера (обычно услуга «статический/белый IP») или промежуточный сервер. Установка продолжается." ;;
  *) echo "Белый адрес: $IP" ;;
esac

echo "== Файлы"
mkdir -p /usr/local/lib/netpanel /var/lib/netpanel/wg
install -m 755 "$HERE/wg-ctl.sh" /usr/local/lib/netpanel/wg-ctl.sh
install -m 755 "$HERE/wg-fw.py" /usr/local/lib/netpanel/wg-fw.py
chown root:root /usr/local/lib/netpanel/wg-ctl.sh /usr/local/lib/netpanel/wg-fw.py
chown netpanel:netpanel /var/lib/netpanel/wg; chmod 700 /var/lib/netpanel/wg
printf 'WAN=%s\n' "$WAN" > /etc/netpanel-wg.env
install -m 644 "$HERE/netpanel-wg.service" /etc/systemd/system/netpanel-wg.service
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/91-netpanel-wg.conf
sysctl -q -p /etc/sysctl.d/91-netpanel-wg.conf

echo "== DNS для клиентов (dnsmasq слушает 10.66.0.1)"
CONF=/etc/dnsmasq.d/netpanel-wg.conf
[ -f "$CONF" ] && cp "$CONF" "$CONF.bak" || true
printf '# NetPanel: DNS для WireGuard-клиентов\ninterface=wg0\nbind-dynamic\nno-dhcp-interface=wg0\n' > "$CONF"
if ! dnsmasq --test >/dev/null 2>&1; then
  dnsmasq --test || true
  if [ -f "$CONF.bak" ]; then mv "$CONF.bak" "$CONF"; else rm -f "$CONF"; fi
  echo "!! dnsmasq не принял настройки для wg0 — откатил. Пришлите вывод 'dnsmasq --test' и 'cat /etc/dnsmasq.conf /etc/dnsmasq.d/*'."
  exit 1
fi
rm -f "$CONF.bak"

echo "== Эхо-сервис и спидтест для Android-клиента"
sh "$HERE/install-wg-probe.sh"

echo "== Права панели"
sh "$HERE/setup-services.sh"
systemctl daemon-reload
systemctl restart dnsmasq.service
echo
echo "Готово. Откройте в панели «Удалённый доступ», проверьте адрес и порт, нажмите «Включить» и добавьте клиента."
echo "Если перед мини-ПК стоит ещё один роутер (не мост), пробросьте на него UDP-порт 51820 на мини-ПК."

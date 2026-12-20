#!/bin/sh
# Права панели на управление службами обхода + команда netctl. Идемпотентно. Запуск: sudo sh setup-services.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SC=$(command -v systemctl)
install -m 755 -o root -g root "$HERE/netctl" /usr/local/bin/netctl
mkdir -p /usr/local/lib/netpanel
install -m 755 -o root -g root "$HERE/zapret-calls.sh" /usr/local/lib/netpanel/zapret-calls.sh
# байты по соединениям в conntrack (вкладка «Соединения»)
echo "net.netfilter.nf_conntrack_acct=1" > /etc/sysctl.d/90-netpanel.conf
sysctl -q -p /etc/sysctl.d/90-netpanel.conf 2>/dev/null || true
# счётчики трафика по устройствам
NFT=$(command -v nft || echo /usr/sbin/nft)
mkdir -p /usr/local/lib/netpanel
install -m 644 "$HERE/netpanel-acct.nft" /usr/local/lib/netpanel/acct.nft
install -m 644 "$HERE/netpanel-acct.service" /etc/systemd/system/netpanel-acct.service
# панель пишет домены VPN в /etc/dnsmasq.d, а ProtectSystem=full делает /etc только для чтения
mkdir -p /etc/dnsmasq.d /etc/systemd/system/netpanel.service.d
printf '[Service]\nReadWritePaths=/etc/dnsmasq.d\n' > /etc/systemd/system/netpanel.service.d/dnsmasq.conf
systemctl daemon-reload
systemctl enable netpanel-acct.service >/dev/null 2>&1
systemctl restart netpanel-acct.service || echo "!! счётчики трафика не запустились (journalctl -u netpanel-acct)"
if "$NFT" list ruleset 2>/dev/null | grep -q flowtable; then
  echo "!! в вашем nftables включён flowtable: ускоренные соединения не видны в счётчиках, скорость устройств может занижаться"
fi
TMP=$(mktemp)
{
  echo "# NetPanel: только управление службами обхода и чтение счётчиков, ничего больше"
  echo "netpanel ALL=(root) NOPASSWD: $NFT -j list table inet netpanel_acct, $NFT list table inet zapret2, /usr/bin/cat /proc/net/nf_conntrack"
  for u in zapret2 sing-box tg-ws-proxy; do
    echo "netpanel ALL=(root) NOPASSWD: $SC start $u.service, $SC stop $u.service, $SC reload $u.service, $SC restart $u.service, $SC enable $u.service, $SC enable --now $u.service, $SC disable --now $u.service"
  done
  echo "netpanel ALL=(root) NOPASSWD: $SC restart dnsmasq.service"
  echo "netpanel ALL=(root) NOPASSWD: $SC restart xray.service, $SC stop xray.service"
  echo "netpanel ALL=(root) NOPASSWD: /usr/local/lib/netpanel/vpn-net.sh tg on, /usr/local/lib/netpanel/vpn-net.sh tg off"
  for c in off c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 c12 c13 c14 c15 c16 c17 c18 c19; do echo "netpanel ALL=(root) NOPASSWD: /usr/local/lib/netpanel/zapret-calls.sh $c"; done
  JC=$(command -v journalctl || echo /usr/bin/journalctl)
  echo "netpanel ALL=(root) NOPASSWD: $JC -u tg-ws-proxy.service -n 30 --no-pager -o cat"
  WG=$(command -v wg || echo /usr/bin/wg)
  echo "netpanel ALL=(root) NOPASSWD: $WG show wg0 dump, $SC reload netpanel-wg.service, $SC enable --now netpanel-wg.service, $SC disable --now netpanel-wg.service"
} > "$TMP"
if visudo -cf "$TMP" >/dev/null; then
  install -m 440 -o root -g root "$TMP" /etc/sudoers.d/netpanel
  echo "Готово: команда netctl и права панели установлены."
else
  echo "!! sudoers не прошёл проверку, не применяю"; rm -f "$TMP"; exit 1
fi
rm -f "$TMP"
systemctl restart --no-block netpanel.service 2>/dev/null || true

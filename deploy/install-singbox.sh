#!/bin/sh
# Установка sing-box и сетевой части VPN. Идемпотентно. Запуск: sudo sh install-singbox.sh
# Версию можно зафиксировать: sudo SINGBOX_VERSION=1.12.4 sh install-singbox.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REL=$(dirname "$HERE")
SB=/var/lib/netpanel/singbox
PY=/opt/netpanel/venv/bin/python
[ -x "$PY" ] || PY=python3
getent group netpanel >/dev/null || { echo "Нет группы netpanel — сначала установите панель (install.sh)"; exit 1; }
command -v dnsmasq >/dev/null || { echo "dnsmasq не установлен"; exit 1; }
command -v nft >/dev/null || { echo "nftables не установлен"; exit 1; }

echo "== Проверка dnsmasq (нужна поддержка nftset)"
PROBE=/etc/dnsmasq.d/netpanel-vpn.conf
[ -f "$PROBE" ] && cp "$PROBE" "$PROBE.bak" || true
echo "nftset=/example.invalid/4#inet#netpanel_vpn#vpn4" > "$PROBE"
if ! dnsmasq --test >/dev/null 2>&1; then
  dnsmasq --test || true
  if [ -f "$PROBE.bak" ]; then mv "$PROBE.bak" "$PROBE"; else rm -f "$PROBE"; fi
  echo "!! Ваш dnsmasq собран без nftset — VPN по доменам через него не заработает. Пришлите вывод 'dnsmasq --version'."
  exit 1
fi
rm -f "$PROBE.bak"
printf '# NetPanel: сюда панель записывает домены VPN\n' > "$PROBE"
chown netpanel:netpanel "$PROBE"; chmod 644 "$PROBE"

echo "== sing-box"
if [ ! -x /usr/local/bin/sing-box ]; then
  case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) echo "Неизвестная архитектура $(uname -m)"; exit 1 ;; esac
  VER=${SINGBOX_VERSION:-}
  if [ -z "$VER" ]; then
    VER=$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))')
  fi
  echo "версия $VER"
  T=$(mktemp -d)
  curl -fsSL -o "$T/sb.tgz" "https://github.com/SagerNet/sing-box/releases/download/v$VER/sing-box-$VER-linux-$ARCH.tar.gz"
  tar -xzf "$T/sb.tgz" -C "$T"
  install -m 755 "$T"/sing-box-*/sing-box /usr/local/bin/sing-box
  rm -rf "$T"
fi
/usr/local/bin/sing-box version | head -1

echo "== Конфиг и сеть"
mkdir -p "$SB" /usr/local/lib/netpanel
chown netpanel:netpanel "$SB"; chmod 755 "$SB"
(cd "$REL/backend" && "$PY" -m app.vpn init-config "$SB")
chown netpanel:netpanel "$SB"/*.json; chmod 600 "$SB/config.json"
/usr/local/bin/sing-box check -c "$SB/config.json"
install -m 755 "$HERE/vpn-net.sh" /usr/local/lib/netpanel/vpn-net.sh
install -m 644 "$HERE/netpanel-vpn-net.service" /etc/systemd/system/netpanel-vpn-net.service
install -m 644 "$HERE/sing-box.service" /etc/systemd/system/sing-box.service
systemctl daemon-reload
systemctl enable --now netpanel-vpn-net.service
sh "$HERE/setup-services.sh"
systemctl enable sing-box.service >/dev/null 2>&1
systemctl restart sing-box.service
sleep 2
systemctl is-active --quiet sing-box.service || { journalctl -u sing-box.service -n 30 --no-pager; echo "!! sing-box не запустился"; exit 1; }
nft list set inet netpanel_vpn vpn4 >/dev/null
echo "Готово. Добавьте узлы в панели (VPN-узлы → Добавить), затем выберите «VPN» в правилах доменов и нажмите «Применить правила»."

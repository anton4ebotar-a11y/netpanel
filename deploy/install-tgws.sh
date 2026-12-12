#!/bin/sh
# Установка tg-ws-proxy (valnesfjord/tg-ws-proxy-rs) для Telegram на роутере. Идемпотентно. Запуск: sudo sh install-tgws.sh
# Включает и настраивает его панель (VPN-узлы → «Telegram через tg-ws-proxy»).
# Версию можно зафиксировать: sudo TGWS_TAG=v1.6.1 sh install-tgws.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
getent group netpanel >/dev/null || { echo "Нет группы netpanel — сначала установите панель (install.sh)"; exit 1; }
command -v nft >/dev/null || { echo "nftables не установлен"; exit 1; }
command -v ip >/dev/null || { echo "iproute2 не установлен"; exit 1; }
case "$(uname -m)" in x86_64) TARGET=x86_64-unknown-linux-musl ;; aarch64) TARGET=aarch64-unknown-linux-musl ;; *) echo "Неизвестная архитектура $(uname -m)"; exit 1 ;; esac

echo "== tg-ws-proxy ($TARGET)"
ASSET="tg-ws-proxy-$TARGET.tar.gz"
BASE="https://github.com/valnesfjord/tg-ws-proxy-rs/releases"
if [ -n "${TGWS_TAG:-}" ]; then URL="$BASE/download/$TGWS_TAG"; else URL="$BASE/latest/download"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL -o "$T/$ASSET" "$URL/$ASSET"
curl -fsSL -o "$T/SHA256SUMS" "$URL/SHA256SUMS"
WANT=$(grep " \*\?$ASSET\$" "$T/SHA256SUMS" | awk '{print $1}' | head -n1)
[ -n "$WANT" ] || { echo "!! В SHA256SUMS нет $ASSET"; exit 1; }
GOT=$(sha256sum "$T/$ASSET" | awk '{print $1}')
[ "$WANT" = "$GOT" ] || { echo "!! Контрольная сумма не совпала — установка отменена"; exit 1; }
echo "SHA-256 совпал"
tar -xzf "$T/$ASSET" -C "$T"
[ -f "$T/tg-ws-proxy" ] || { echo "!! В архиве нет tg-ws-proxy"; ls "$T"; exit 1; }
install -m 755 -o root -g root "$T/tg-ws-proxy" /usr/local/bin/tg-ws-proxy
/usr/local/bin/tg-ws-proxy --version

echo "== Служба"
id tgws >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin tgws
mkdir -p /var/lib/netpanel
[ -f /var/lib/netpanel/tgws.env ] || { printf 'TG_TRANSPARENT=true\nTG_TRANSPARENT_INTERFACE=br-lan\nTG_PORT=1443\n' > /var/lib/netpanel/tgws.env; chown netpanel:netpanel /var/lib/netpanel/tgws.env; chmod 600 /var/lib/netpanel/tgws.env; }
install -m 644 "$HERE/tg-ws-proxy.service" /etc/systemd/system/tg-ws-proxy.service
sh "$HERE/setup-services.sh"
systemctl daemon-reload
echo
echo "Готово. Откройте в панели «VPN-узлы» → «Telegram через tg-ws-proxy», нажмите «Проверить», затем «Включить»."
echo "Прокси в приложении Telegram настраивать не нужно: перехват прозрачный."

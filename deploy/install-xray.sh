#!/bin/sh
# Установка/обновление Xray-core (XTLS/Xray-core) как моста для xhttp-узлов. Идемпотентно. Запуск: sudo sh install-xray.sh
# Нужен только для узлов VLESS с транспортом xhttp: sing-box его не поддерживает, поэтому такие узлы идут через локальный Xray.
# Версию можно зафиксировать: sudo XRAY_TAG=v25.12.8 sh install-xray.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
getent group netpanel >/dev/null || { echo "Нет группы netpanel — сначала установите панель (install.sh)"; exit 1; }
command -v python3 >/dev/null || { echo "python3 не установлен"; exit 1; }
case "$(uname -m)" in x86_64) ASSET=Xray-linux-64.zip ;; aarch64) ASSET=Xray-linux-arm64-v8a.zip ;; *) echo "Неизвестная архитектура $(uname -m)"; exit 1 ;; esac

echo "== Xray ($ASSET)"
BASE="https://github.com/XTLS/Xray-core/releases"
if [ -n "${XRAY_TAG:-}" ]; then URL="$BASE/download/$XRAY_TAG"; else URL="$BASE/latest/download"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL -o "$T/$ASSET" "$URL/$ASSET"
curl -fsSL -o "$T/$ASSET.dgst" "$URL/$ASSET.dgst"
# в .dgst строки вида «SHA2-256= <hex>» (регистр и пробелы у версий отличаются)
WANT=$(grep -i -E '^(sha2-256|sha256)[ =:]' "$T/$ASSET.dgst" | head -n1 | sed 's/.*[= :] *//' | tr -d ' \r' | tr 'A-F' 'a-f')
[ -n "$WANT" ] || { echo "!! В $ASSET.dgst нет SHA-256"; cat "$T/$ASSET.dgst"; exit 1; }
GOT=$(sha256sum "$T/$ASSET" | awk '{print $1}')
[ "$WANT" = "$GOT" ] || { echo "!! Контрольная сумма не совпала — установка отменена"; exit 1; }
echo "SHA-256 совпал"
python3 - "$T/$ASSET" "$T" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    z.extract("xray", sys.argv[2])
PY
[ -f "$T/xray" ] || { echo "!! В архиве нет xray"; exit 1; }
install -m 755 -o root -g root "$T/xray" /usr/local/bin/xray
/usr/local/bin/xray version | head -1

echo "== Служба"
mkdir -p /var/lib/netpanel/xray
chown netpanel:netpanel /var/lib/netpanel/xray; chmod 750 /var/lib/netpanel/xray
install -m 644 "$HERE/xray.service" /etc/systemd/system/xray.service
sh "$HERE/setup-services.sh"
systemctl daemon-reload
systemctl enable xray.service >/dev/null 2>&1
if [ -s /var/lib/netpanel/xray/config.json ]; then
  systemctl restart xray.service
  sleep 1
  systemctl is-active --quiet xray.service && echo "Xray запущен" || { journalctl -u xray.service -n 20 --no-pager; echo "!! Xray не запустился"; exit 1; }
else
  echo "Конфига ещё нет: он появится, когда в панели будет xhttp-узел и вы нажмёте «Применить правила»."
fi
echo "Готово."

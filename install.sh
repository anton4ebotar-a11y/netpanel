#!/bin/sh
# Установка / переустановка панели на мини-ПК (Debian). Запуск: sudo ./install.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo: sudo ./install.sh"; exit 1; }

SRC=$(cd "$(dirname "$0")" && pwd)
BASE=/opt/netpanel
VAR=/var/lib/netpanel
LIB=/usr/local/lib/netpanel
VER=$(cat "$SRC/VERSION")
ENVF=/etc/netpanel.env

echo "==> NetPanel $VER"
if ! python3 -c "import venv, ensurepip" 2>/dev/null; then
  echo "==> ставлю python3-venv"
  apt-get update -qq && apt-get install -y -qq python3-venv python3-pip
fi

id netpanel >/dev/null 2>&1 || useradd --system --home-dir "$VAR" --shell /usr/sbin/nologin netpanel
mkdir -p "$BASE/releases" "$VAR" "$LIB"

echo "==> копирую релиз в $BASE/releases/$VER"
if [ "$SRC" != "$BASE/releases/$VER" ]; then
  rm -rf "$BASE/releases/$VER"
  mkdir -p "$BASE/releases/$VER"
  cp -a "$SRC/." "$BASE/releases/$VER/"
fi

echo "==> окружение Python"
[ -x "$BASE/venv/bin/python" ] || python3 -m venv "$BASE/venv"
"$BASE/venv/bin/pip" install -q --upgrade pip
"$BASE/venv/bin/pip" install -q -r "$BASE/releases/$VER/backend/requirements.txt"

# скрипт запуска лежит вне релизов и принадлежит root: обновление не может его испортить
install -m 755 -o root -g root "$SRC/bin/start.sh" "$LIB/start.sh"

ln -sfn "releases/$VER" "$BASE/.current.new" && mv -T "$BASE/.current.new" "$BASE/current"
chown -R netpanel:netpanel "$BASE" "$VAR"

if [ ! -f "$ENVF" ]; then
  echo "==> создаю $ENVF"
  TOKEN=$("$BASE/venv/bin/python" -c "import secrets;print(secrets.token_urlsafe(24))")
  sed "s/^PANEL_TOKEN=.*/PANEL_TOKEN=$TOKEN/" "$SRC/deploy/netpanel.env.example" > "$ENVF"
  chown root:netpanel "$ENVF"; chmod 640 "$ENVF"
else
  echo "==> $ENVF уже есть — не трогаю"
fi

echo "==> команда netctl и права на управление службами обхода"
sh "$SRC/deploy/setup-services.sh"

if command -v dnsmasq >/dev/null 2>&1; then
  echo "==> журнал DNS (перезапустит dnsmasq, DNS пропадёт на секунду)"
  sh "$SRC/deploy/enable-dns-log.sh" || echo "!! журнал DNS не включён, можно повторить: sudo sh $BASE/current/deploy/enable-dns-log.sh"
fi

install -m 644 "$SRC/deploy/netpanel.service" /etc/systemd/system/netpanel.service
systemctl daemon-reload
systemctl enable --now netpanel.service
systemctl restart netpanel.service
sleep 2

PORT=$(grep -E '^PANEL_PORT=' "$ENVF" | cut -d= -f2); PORT=${PORT:-8787}
if curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
  echo "==> Готово. Панель работает: версия $VER"
else
  echo "!! Панель не отвечает. Смотрите: journalctl -u netpanel -n 50"
fi
echo
echo "Адрес для приложения:  http://192.168.50.1:$PORT   (или http://192.168.99.1:$PORT с аварийного порта)"
echo "Токен:                 $(grep -E '^PANEL_TOKEN=' "$ENVF" | cut -d= -f2)"
echo "Адрес обновлений:      укажите PANEL_UPDATE_URL в $ENVF, затем: sudo systemctl restart netpanel"

#!/bin/sh
# Запуск панели. Лежит вне релизов (/usr/local/lib/netpanel/start.sh), чтобы обновление не могло его сломать.
# Страховка обновления: если сразу после обновления новая версия >3 раз подряд не дожила до «здорового» состояния,
# возвращаем предыдущий релиз.
BASE="${PANEL_BASE:-/opt/netpanel}"
VAR="${PANEL_VAR:-/var/lib/netpanel}"
PY="${PANEL_PY:-$BASE/venv/bin/python}"

if [ -f "$VAR/update-pending" ]; then
  n=$(cat "$VAR/update-starts" 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" > "$VAR/update-starts"
  if [ "$n" -gt 3 ]; then
    prev=$(head -n1 "$VAR/update-pending")
    if [ -d "$BASE/releases/$prev" ]; then
      echo "netpanel: новая версия не запускается, откат на $prev" >&2
      ln -sfn "releases/$prev" "$BASE/.current.new" && mv -T "$BASE/.current.new" "$BASE/current"
    fi
    rm -f "$VAR/update-pending" "$VAR/update-starts"
  fi
fi

cd "$BASE/current/backend" || exit 1
exec "$PY" run.py

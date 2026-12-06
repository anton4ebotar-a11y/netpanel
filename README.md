# NetPanel — каркас

`backend/` — API на мини-ПК (FastAPI + SQLite). `app/` — приложение (React + TS, оболочка Tauri 2).
Сейчас всё работает на **мок-данных** (`PANEL_MODE=mock`); реальные адаптеры (sing-box, AdGuard, zapret) — заглушки в `backend/app/adapters/real.py`.

## Запуск на своём ПК (проверка интерфейса)
```
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt pytest httpx
python -m pytest -q
python run.py
```
Токен по умолчанию — `dev-token`, ничего задавать не нужно. Свой токен (cmd): `set PANEL_TOKEN=мойтокен`,
PowerShell: `$env:PANEL_TOKEN="мойтокен"`, Linux/macOS: `export PANEL_TOKEN=мойтокен`
(команду писать отдельной строкой, без комментариев после неё). Linux/macOS: активация `. .venv/bin/activate`.
Сервер: http://127.0.0.1:8787 (проверка: /api/health, доки: /docs).

Во втором окне терминала:
```
cd app
npm install
npm run dev
```
Открыть http://localhost:1420.
В «Настройках» приложения: адрес `http://127.0.0.1:8787`, токен `dev-token`.

## Приложение (Tauri 2)
Нужны Rust и системные библиотеки: https://tauri.app/start/prerequisites/
```
cd app
npm run tauri dev       # окно приложения
npm run tauri build     # установщик для Windows / пакеты для Linux
```
Android: `npm run tauri android init`, затем `npm run tauri android build` (нужны Android Studio/SDK/NDK).
Для http:// по LAN на Android потребуется разрешить cleartext-трафик (`usesCleartextTraffic`) — лучше ходить по VPN/HTTPS.
**Оболочка Tauri в этой сборке не компилировалась** — проверялись только бэкенд (тесты, curl) и веб-часть (`vite build`, скриншоты).

## Установка на мини-ПК
Пакет `netpanel-<версия>.tar.gz` (собирается `tools/release.py`). С вашего компьютера:
```
scp netpanel-0.3.2.tar.gz demon@192.168.50.1:~
ssh demon@192.168.50.1
mkdir np && tar xzf netpanel-0.3.2.tar.gz -C np && cd np
sudo ./install.sh
```
Установщик создаёт пользователя `netpanel`, окружение Python в `/opt/netpanel`, `/etc/netpanel.env` (случайный токен),
службу `netpanel`, и права на запуск/остановку служб обхода (только `zapret`/`sing-box`). В конце печатает адрес и токен.
Приложение: адрес `http://192.168.50.1:8787`. Тот же адрес открывается в браузере — интерфейс отдаёт сам сервер.
Порт закрыт на стороне интернета правилами nftables; из локальной сети нужен токен.

## Кнопка «Обход» (вверху экрана на любой странице)
Выключатель переводит роутер в «чистую сеть»: службы обхода (`PANEL_BYPASS_SERVICES`, по умолчанию `zapret,sing-box`)
останавливаются, весь трафик идёт напрямую. Автовозврат (настраивается в «Настройках», по умолчанию 1 час) выполняет сам сервер,
даже если приложение закрыто. Если служба ещё не установлена, панель честно сообщает об этом.

## Раздельные выключатели и netctl
В «Обзоре» карточка «Службы обхода»: отдельные выключатели Zapret и VPN. Они работают независимо от кнопки «Обход» вверху
(та останавливает всё сразу и не меняет эти настройки). На самом мини-ПК то же делает команда:
`netctl status`, `netctl zapret on|off`, `netctl vpn on|off`, `netctl all on|off`. Состояние хранится в systemd, панель показывает реальное.
Команда и права для панели ставятся `sudo sh deploy/setup-services.sh` (его вызывает и `install.sh`).

## Проверка сайта «16–32 КБ»
Проверка домена не ограничивается рукопожатием TLS: после него скачивается до 32 КБ. Если данные застревают (типичный признак
блокировки «на ~16 КБ»), панель так и пишет: «данные застряли на N КБ». Короткие ответы помечаются как «32 КБ не проверено».

## Обновление программы одной кнопкой
1. **Один раз, на своём компьютере:** `python tools/genkey.py` → создаёт `release.key` (приватный, хранить только у себя) и печатает публичный ключ.
2. На мини-ПК в `/etc/netpanel.env`:
   ```
   PANEL_UPDATE_URL=https://github.com/ВАШ_ЛОГИН/ВАШ_РЕПО/releases/latest/download/latest.json
   PANEL_UPDATE_PUBKEY=<публичный ключ>
   ```
   и `sudo systemctl restart netpanel`. Репозиторий должен быть публичным (в архиве нет секретов: токен и пароли лежат только на мини-ПК).
3. **Выпуск версии:** поднять номер в `VERSION`, затем `python tools/release.py --repo ВАШ_ЛОГИН/ВАШ_РЕПО --key release.key --notes "что нового"`.
   В `dist/` появятся `netpanel-<версия>.tar.gz` и `latest.json`. На GitHub: Releases → New release, тег `v<версия>`, приложить оба файла.
4. В приложении: Настройки → Обновление → «Проверить» → «Обновить». Панель скачает архив, проверит контрольную сумму и подпись,
   поставит рядом со старой версией, переключится и перезапустится. Интернет при этом не прерывается (перезапускается только панель).

Защита: адрес только `https`; подпись Ed25519 (если задан публичный ключ — релиз без верной подписи не ставится); защита от подмены архива
и от «понижения» версии; хранятся 3 последние версии. Если новая версия не стартует — через 4 попытки сервер сам возвращает прошлую;
вручную: «Откатить» в том же разделе. Хостинг может быть любым (GitHub, свой сервер, облако со ссылкой): нужен лишь https-адрес `latest.json`.
Скрипт запуска `/usr/local/lib/netpanel/start.sh` обновляется только повторным `sudo ./install.sh` (это намеренно).

## Что внутри API
- `/api/system` — CPU/ОЗУ/диск/температура/канал + история для графиков; `/api/overview`
- `/api/mode` — режим «чистая сеть» (обход выключен) с таймером автовозврата
- `/api/routes` (список/PUT/DELETE, проба), `PUT /api/routes/{домен}/dns` — DNS для домена
- `/api/dns/config` (серверы, режим «самый быстрый ответ»), `/api/dns/test`, `/api/dns/queries` (журнал: устройство, IP, ошибки), `/api/dns/stats`
- `/api/zapret` (+ `check`, `update`, `restart`), `/api/devices` (+ политика «без обхода»), `/api/events`, `/api/nodes`
- `POST /api/apply` — пишет в `PANEL_OUT`: rule-set sing-box, hostlist на каждый профиль zapret, upstream-правила и dns.json для AdGuard, список устройств без обхода
- WebSocket `/api/connections?token=…`

## Дальше
1. Реальный адаптер sing-box (Clash API), 2. AdGuard API, 3. zapret: запись hostlist + перезапуск, 4. «мозг»: автопроверка доменов и автопереключение direct → zapret → VPN.

## zapret2 (обход блокировок) — версия 0.5

Установка на мини-ПК (один раз, после обновления панели):

    sudo sh /opt/netpanel/current/deploy/setup-services.sh
    sudo sh /opt/netpanel/current/deploy/install-zapret2.sh

Скрипт ставит зависимости, собирает nfqws2 из `vendor/zapret2-master.zip`, пишет `/opt/zapret2/config` и включает службу `zapret2`.
Отдельно выключить zapret: переключатель в панели или `netctl zapret off` (VPN — `netctl vpn off`).

Подбор стратегии: «Домены → правило → Подобрать автоматически». Панель сначала проверяет сайт без обхода,
затем перебирает стратегии из `deploy/zapret2/strategies.json` (универсальная первой, дальше те, что чаще срабатывали).
Каждая проверяется реальной загрузкой до 32 КБ. Если ничего не помогло, правило не меняется — сайту нужен VPN.

## Автоматический релиз (GitHub Actions)

Один раз: репозиторий → Settings → Secrets and variables → Actions → New repository secret, имя `RELEASE_KEY`,
значение — содержимое файла `release.key` (его вы создали сами `tools/genkey.py`).
Дальше выпуск версии — это тег:

    (поменять VERSION, закоммитить)
    git tag -a v0.5.2 -m "что изменилось"
    git push && git push --tags

Workflow `.github/workflows/release.yml` проверит, что тег совпадает с VERSION, прогонит тесты, соберёт интерфейс,
подпишет архив и создаст релиз с `netpanel-<версия>.tar.gz` и `latest.json`. Мини-ПК увидит обновление сам.

## Скорость и DNS по устройствам

`setup-services.sh` ставит службу `netpanel-acct` — nft-счётчики трафика (ничего не блокируют). Если в вашем nftables
включён flowtable, ускоренные соединения в них не попадают.

## VPN (sing-box) — версия 0.6

Поддержано: **VLESS** (tcp, ws, grpc, httpupgrade, http; TLS и Reality), **WireGuard**, **HTTP(S)-прокси**, **SOCKS5**.
Не поддержано: MTProto (sing-box его не умеет; это прокси только для Telegram) и VLESS xhttp/splithttp (нет в sing-box).

Установка на мини-ПК (один раз, после обновления панели):

    sudo sh /opt/netpanel/current/deploy/install-singbox.sh

Дальше: «VPN-узлы» → вставить ссылку (или текст WireGuard .conf) → Добавить. В правилах доменов выбрать «VPN» и группу, нажать «Применить правила».

Как это работает: dnsmasq кладёт IP доменов из VPN-правил в nft-набор `netpanel_vpn vpn4`; трафик к этим IP перехватывается (TPROXY) и уходит в sing-box,
который по SNI выбирает группу и узел. Всё остальное идёт напрямую на полной скорости. Группа `auto` — самый быстрый узел (urltest), остальные группы — ручной выбор узла.
`netctl vpn off` останавливает sing-box и снимает перехват: весь трафик идёт напрямую.
Ограничения: приложения с собственным DoH (минуя dnsmasq) в набор не попадут; IPv6 не обрабатывается.

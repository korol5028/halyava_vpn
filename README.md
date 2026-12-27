# halyava_vpn

Раз в 30 минут собирает серверы из `config.json -> sources`, отсеивает копии и пишет
`output/halyava_vpn.json`: записи Happ.

Подписка состоит из 30 записей:
- `⚡ ⭐ Автовыбор - Стабильный`: автовыбор по самым быстрым серверам (по ним же сделаны записи ниже)
- 19 самых быстрых обычных серверов, по одному в записи: `🇩🇪 ⭐ Германия - Стабильный`, `🇬🇧 🔥 Великобритания - 2 способ` и т.д. Страна определяется по IP сервера (ip-api.com), подпись — по типу (REALITY/TLS, gRPC, XHTTP, WS)
- 10 самых быстрых LTE-серверов: `📶 ⭐ LTE 1 - Стабильный`, внизу списка

Ссылка для Happ: `https://raw.githubusercontent.com/<user>/<repo>/main/output/halyava_vpn.json`
Название можно задать через `#halyava_vpn` в конце ссылки. Проверьте, что оно подхватывается.

Настройки в `config.json`: `sources`, `lte_count`, `regular_count`, `auto_name`, `regular_name`, `lte_name`, `labels`. В `output/report.txt` видно, сколько серверов скачано и сколько не хватило.

## Название подписки в Happ
Рядом лежат два одинаковых файла: `output/halyava_vpn.json` (чистый JSON) и `output/halyava_vpn_named.json`
(в начале строки `#profile-title: halyava_vpn` и `#profile-update-interval: 1`, по документации Happ их читают из тела подписки).
Сначала добавьте ссылку на `_named`: если подписка называется halyava_vpn и серверы видны, всё работает.
Если Happ не принял файл, используйте обычный `halyava_vpn.json`.

## Пинг как в Happ (с вашей сети)
Happ меряет пинг с вашего устройства, а GitHub находится в другой сети. Поэтому есть `local_ping.py`: он делает такой же
замер (запрос через каждый сервер), но с вашей сети, и пишет `output/ping.json`. Загрузите этот файл в `output/` репозитория:
`updater.py` в Actions возьмёт порядок серверов из него (файл действует `ping_file.max_age_hours`, по умолчанию 72 часа).
1. Отключите VPN на устройстве, где запускаете замер.
2. Скачайте Xray-core для своей системы (github.com/XTLS/Xray-core/releases), положите `xray` (на Windows `xray.exe`) рядом.
3. Запустите: `python3 local_ping.py ./xray` (Windows: `python local_ping.py xray.exe`).
4. Загрузите `output/ping.json` в репозиторий. Через 30 минут подписка пересоберётся уже с вашим пингом.
Телефон: то же самое в Termux (`pkg install python`, Xray-linux-arm64-v8a), не проверялось.

## Проверка пинга через прокси (GitHub)
В workflow скачивается Xray. `pinger.py` поднимает его пачками, для каждого сервера открывает свой локальный
SOCKS-порт и делает GET на `proxy_ping.url` (по умолчанию gstatic generate_204). Живые серверы идут по времени ответа,
мёртвые отбрасываются. Если Xray не найден, остаётся быстрая TCP-проверка порта.
Настройки в `config.json -> proxy_ping`: `enabled`, `xray`, `url`, `timeout`, `batch`, `workers`, `budget_sec`.
Важно: проверка идёт с серверов GitHub, а не с вашего телефона. Она надёжно отсеивает нерабочие серверы,
но реальный выбор лучшего по вашему пингу делает автовыбор в Happ.

## Работа с GitHub
```
git init
git add .
git commit -m "init"
git branch -M main
git remote add origin https://github.com/<user>/<repo>.git
git push -u origin main
```
Запуск вручную: вкладка Actions → halyava_vpn → Run workflow.
Перед своими правками делайте `git pull`, бот коммитит в `output/`.

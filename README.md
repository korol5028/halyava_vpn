# halyava_vpn

Раз в 30 минут собирает серверы из `config.json -> sources`, отсеивает копии и пишет
`output/halyava_vpn.json`: записи Happ.

Все 30 записей одинаковые: внутри один и тот же набор серверов в одном порядке и автовыбор по минимальному пингу.
Отличаются только названия: `⚡ ⭐ Автовыбор - Стабильный`, 19 названий стран из `regular_names` и `📶 ⭐ LTE 1…10 - Стабильный`.

Ссылка для Happ: `https://raw.githubusercontent.com/<user>/<repo>/main/output/halyava_vpn.json`
Название можно задать через `#halyava_vpn` в конце ссылки. Проверьте, что оно подхватывается.

Настройки в `config.json`: `sources`, `max_servers`, `auto_name`, `regular_names`, `lte_name`,
`lte_count`. В `output/report.txt` видно, сколько серверов скачано и сколько не хватило.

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

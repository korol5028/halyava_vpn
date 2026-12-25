# halyava_vpn

Раз в 30 минут собирает серверы из `config.json -> sources`, отсеивает копии и пишет
`output/halyava_vpn.json`: записи Happ.

- `⚡ ⭐ Автовыбор - Стабильный`: один конфиг, в котором все выбранные серверы и выбор по минимальному пингу
- `📶 ⭐ LTE автовыбор - Стабильный`: одна запись со всеми LTE-серверами, стоит в самом низу списка
- `🇳🇱 ⭐ Нидерланды - Стабильный` и т.д.: по одному обычному серверу в записи (до 19)

Ссылка для Happ: `https://raw.githubusercontent.com/<user>/<repo>/main/output/halyava_vpn.json`
Название можно задать через `#halyava_vpn` в конце ссылки. Проверьте, что оно подхватывается.

Настройки в `config.json`: `sources`, `lte_count`, `regular_count`, `auto_name`, `regular_name`,
`country_rules`, `lte_patterns`, `lte_auto_name`. В `output/report.txt` видно, сколько серверов скачано и сколько не хватило.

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

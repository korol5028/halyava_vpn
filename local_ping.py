"""Замер пинга с ВАШЕЙ сети (ПК, телефон с Termux или VPS), как это делает Happ.

Для каждого сервера поднимается Xray, через него делается запрос на proxy_ping.url, время ответа
записывается в output/ping.json. Дальше этот файл нужно загрузить в репозиторий: updater.py в GitHub Actions
берёт порядок серверов оттуда (пока файл не старше ping_file.max_age_hours).

Запуск:  python3 local_ping.py [путь_к_xray]
"""
import json
import shutil
import sys
from datetime import datetime, timezone

import pinger
import updater


def main() -> None:
    pp = updater.CFG.get("proxy_ping", {})
    xray = shutil.which(sys.argv[1] if len(sys.argv) > 1 else pp.get("xray", "xray"))
    if not xray:
        sys.exit("Xray не найден. Скачайте Xray-core и укажите путь: python3 local_ping.py ./xray")
    pairs, _, _, keys = updater.collect()
    print(f"Серверов для проверки: {len(pairs)}")
    ms = pinger.measure(pairs, xray, pp.get("url", "https://www.gstatic.com/generate_204"), pp.get("timeout", 8),
                        pp.get("batch", 40), pp.get("workers", 20), pp.get("local_budget_sec", 3600))
    data = {"updated": datetime.now(timezone.utc).isoformat(),
            "ms": {keys[id(p[1])]: (round(ms[id(p)]) if ms[id(p)] is not None else None)
                   for p in pairs if id(p) in ms}}
    updater.OUT.mkdir(exist_ok=True)
    (updater.OUT / "ping.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    alive = sum(1 for v in data["ms"].values() if v is not None)
    print(f"Готово: ответили {alive} из {len(data['ms'])}. Загрузите output/ping.json в репозиторий.")


if __name__ == "__main__":
    main()
